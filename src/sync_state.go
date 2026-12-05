package apm

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SyncState is this device's APM Sync account and progress. It lives in the
// encrypted vault, in the `sync` block, and is never uploaded: records only
// carry items and spaces.
type SyncState struct {
	// DeviceID is this install's random device id.
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"`
	Platform   string `json:"platform,omitempty"`

	Email   string `json:"email,omitempty"`
	UserID  string `json:"user_id,omitempty"`
	AuthURL string `json:"auth_url,omitempty"`
	Server  string `json:"server,omitempty"`

	// AuthSecret is the Neon Auth password (derived from the master
	// password). Keeping it lets the engine sign in again when the session
	// ends without asking for the master password.
	AuthSecret string `json:"auth_secret,omitempty"`
	// SessionToken is the Neon Auth (Better Auth) session token.
	SessionToken string `json:"session_token,omitempty"`
	// SessionCookie is the session cookie name, when the server handed the
	// session out as a cookie instead of a bearer token.
	SessionCookie string `json:"session_cookie,omitempty"`

	// ProfileName and ProfileImage cache the account's Neon Auth name and
	// avatar (a data URL), so account.status needs no network.
	ProfileName  string `json:"profile_name,omitempty"`
	ProfileImage string `json:"profile_image,omitempty"`

	// EmailVerified is false between sign-up and the verification code.
	EmailVerified bool `json:"email_verified,omitempty"`

	// AccountKey is the account's key (see the protocol's Keys section).
	AccountKey  []byte `json:"account_key,omitempty"`
	KeysVersion int64  `json:"keys_version,omitempty"`
	// KeysUploaded is false while a new account's wrapped key still has to
	// be stored on the server.
	KeysUploaded bool `json:"keys_uploaded,omitempty"`
	// KeysChanged is set when another device changed the master password:
	// this device needs the new one (account.updatePassword).
	KeysChanged bool `json:"keys_changed,omitempty"`

	DeviceStatus string   `json:"device_status,omitempty"` // pending, approved
	Words        []string `json:"words,omitempty"`

	// Enabled is the sync on/off switch. Signing in turns it on.
	Enabled bool `json:"enabled,omitempty"`
	// CloudOnly removes the local vault.dat after the first sync: the device
	// then keeps cloud.json (the account pointer) and cloud-cache.dat (an
	// offline copy). Every account is cloud-only; vaults signed in before
	// that have it false until they convert on unlock.
	CloudOnly bool `json:"cloud_only,omitempty"`
	// Notice is a one-time message for the app (after auto-conversion).
	Notice string `json:"notice,omitempty"`
	// MediaDeletes are object storage deletes that failed, retried after
	// the next sync.
	MediaDeletes []string `json:"media_deletes,omitempty"`

	Cursor   int64                      `json:"cursor,omitempty"`
	Records  map[string]SyncRecordState `json:"records,omitempty"`
	LastSync time.Time                  `json:"last_sync,omitempty"`
}

// SyncRecordState is what this device last synced for one record.
type SyncRecordState struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash,omitempty"`
}

const (
	DeviceStatusPending  = "pending"
	DeviceStatusApproved = "approved"
	DeviceStatusRevoked  = "revoked"
)

// SignedIn reports whether the vault has an APM Sync account.
func (s *SyncState) SignedIn() bool {
	return s != nil && strings.TrimSpace(s.Email) != "" && (s.SessionToken != "" || s.AuthSecret != "")
}

// Approved reports whether this device may sync.
func (s *SyncState) Approved() bool {
	return s.SignedIn() && s.DeviceStatus == DeviceStatusApproved && len(s.AccountKey) == 32
}

// Active reports whether the sync loop should run.
func (s *SyncState) Active() bool {
	return s.Approved() && s.Enabled && s.EmailVerified
}

func (s *SyncState) record(id string) SyncRecordState {
	if s.Records == nil {
		return SyncRecordState{}
	}
	return s.Records[id]
}

func (s *SyncState) setRecord(id string, r SyncRecordState) {
	if s.Records == nil {
		s.Records = map[string]SyncRecordState{}
	}
	s.Records[id] = r
}

// resetProgress forgets what was synced, so the next sync starts over.
func (s *SyncState) resetProgress() {
	s.Cursor = 0
	s.Records = nil
	s.LastSync = time.Time{}
}

// SyncMarkerPath is a small file next to the vault's state that exists while
// sync is on. It holds nothing secret. The CLI checks it after a save to know
// whether to start a background sync without opening the vault, so a vault
// without an account never starts anything.
func SyncMarkerPath() string {
	return filepath.Join(apmStateDir(), "sync-on")
}

// UpdateSyncMarker creates or removes the marker to match the vault.
func UpdateSyncMarker(v *Vault) {
	path := SyncMarkerPath()
	if v != nil && v.Sync.Active() {
		if _, err := os.Stat(path); err != nil {
			_ = os.MkdirAll(filepath.Dir(path), 0700)
			_ = os.WriteFile(path, []byte("1\n"), 0600)
		}
		return
	}
	_ = os.Remove(path)
}

// SyncMarkerOn reports whether the marker is there.
func SyncMarkerOn() bool {
	_, err := os.Stat(SyncMarkerPath())
	return err == nil
}
