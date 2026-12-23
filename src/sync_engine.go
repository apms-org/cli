package apm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// The APM Sync engine: account operations and the sync loop
// (PROTOCOL.md, "Client sync loop"). It is optional: nothing here runs, and
// nothing touches the network, until the vault has a sync block.
//
// The engine never holds the host's lock while it waits on the network, so
// sync never blocks unlocking or saving.

var (
	ErrSyncLocked        = errors.New("the vault is locked")
	ErrSyncNotSignedIn   = errors.New("this vault is not signed in to APM Sync")
	ErrSyncSignedIn      = errors.New("this vault is already signed in to APM Sync. Sign out first.")
	ErrSyncOff           = errors.New("sync is off")
	ErrSyncPending       = errors.New("this device is waiting for approval")
	ErrDifferentPassword = errors.New("This account uses a different master password.")
	ErrSyncWrongPassword = errors.New("That is not the account's new master password.")
	ErrSyncNoAccount     = errors.New("No APM account matches this email and master password. If the account exists, it uses a different master password.")
	ErrSyncDenied        = errors.New("This device was not approved. Sign in again to ask once more.")
)

// SyncHost gives the engine the unlocked vault.
type SyncHost interface {
	// UseVault runs fn under the host's lock with the unlocked vault and its
	// master password. When fn returns save=true the host saves the vault
	// (without starting another sync) before it releases the lock. It
	// returns ErrSyncLocked when the vault is locked.
	UseVault(fn func(v *Vault, password string) (save bool, err error)) error
}

// Sync loop states.
const (
	SyncStateOff     = "off"
	SyncStateIdle    = "idle"
	SyncStateSyncing = "syncing"
	SyncStateOffline = "offline"
	SyncStateError   = "error"
)

// SyncStatus is account.status.
type SyncStatus struct {
	SignedIn               bool              `json:"signedIn"`
	Email                  string            `json:"email,omitempty"`
	Device                 *SyncStatusDevice `json:"device,omitempty"`
	Sync                   SyncLoopStatus    `json:"sync"`
	Server                 string            `json:"server"`
	NeedsEmailVerification bool              `json:"needsEmailVerification,omitempty"`
	KeysChanged            bool              `json:"keysChanged,omitempty"`
	Locked                 bool              `json:"locked,omitempty"`
	CloudOnly              bool              `json:"cloudOnly,omitempty"`
	Profile                *SyncProfile      `json:"profile,omitempty"`
	// Storage is where the Vault's files go: "cloud" with an account,
	// "local" without.
	Storage string `json:"storage"`
	// OfflineCopy is set when this device has cloud-cache.dat (the host
	// fills it in: it knows the path).
	OfflineCopy bool `json:"offlineCopy"`
	// ConvertedNotice is the one-time message after this device moved to
	// cloud-only, until account.dismissNotice.
	ConvertedNotice *string `json:"convertedNotice"`
}

// SyncProfile is the account's name and avatar. Image is a data URL, or
// null for none.
type SyncProfile struct {
	Name  string  `json:"name"`
	Image *string `json:"image"`
}

type SyncStatusDevice struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Words  []string `json:"words,omitempty"`
}

type SyncLoopStatus struct {
	Enabled  bool          `json:"enabled"`
	State    string        `json:"state"`
	LastSync int64         `json:"lastSync,omitempty"` // Unix ms
	Error    string        `json:"error,omitempty"`
	Progress *SyncProgress `json:"progress,omitempty"`
}

// SyncProgress is how far a running sync is. Total 0 means unknown (a
// server too old to say how much there is to pull).
type SyncProgress struct {
	Phase string `json:"phase"` // "pull" or "push"
	Done  int    `json:"done"`
	Total int    `json:"total"`
}

// Syncer runs APM Sync for one host.
type Syncer struct {
	host SyncHost
	// Emit receives "account.changed", "sync.changed", "vault.changed",
	// "device.pending" ({device, locked}), "device.decided" ({id, status})
	// and "keys.changed" ({version}). It is never called while the host's
	// lock is held.
	Emit func(event string, data map[string]any)
	// DeviceName and Platform describe this device when it registers.
	DeviceName string
	Platform   string
	// WatchWhileLocked keeps the event listener running after Stop (lock),
	// so a sign-in request from a new device still reaches the app. While
	// locked the listener holds only the Neon Auth session and the device
	// id: never the master password, the auth secret or the account key.
	// It then only reports device events; everything else waits for unlock.
	WatchWhileLocked bool
	// OnCloudSynced runs after a successful sync cycle on a cloud-only
	// device so the host can persist cloud.json and remove local vault.dat.
	OnCloudSynced func(st *SyncState)
	// OnWipe runs when the account was cancelled with wipeDevices=true and
	// this device is told to remove its local vault copy.
	OnWipe func()
	// OnCloudRevoked runs instead of a local sign-out when a cloud-only
	// device was removed from the account: the host drops the vault and its
	// cloud files, as nothing on this device should keep a copy.
	OnCloudRevoked func()

	mu       sync.Mutex
	state    string
	lastErr  string
	lastSync time.Time
	running  bool
	cancel   context.CancelFunc
	kick     chan time.Duration
	wake     chan struct{}

	// The event listener outlives Stop when WatchWhileLocked is set.
	lisCancel    context.CancelFunc
	locked       bool               // Stop was called and Start not since
	watch        *syncConfig        // the listener's credentials while locked
	streamCancel context.CancelFunc // ends the open stream (to reconnect)
	streamOpen   bool               // the event stream is connected

	cycleMu sync.Mutex

	progress     *SyncProgress
	progressSent time.Time

	tokMu     sync.Mutex
	tokFor    string
	jwt       string
	jwtExpiry time.Time
}

// NewSyncer makes a syncer for host.
func NewSyncer(host SyncHost) *Syncer {
	return &Syncer{host: host, state: SyncStateIdle, DeviceName: defaultSyncDeviceName(), Platform: defaultSyncPlatform()}
}

func defaultSyncDeviceName() string {
	return DeviceNameFrom(os.Getenv("APM_DEVICE_NAME"), osDeviceName(), hostnameDeviceName())
}

// genericDeviceName is the name when nothing better is known.
const genericDeviceName = "APM device"

// DeviceNameFrom picks this device's name: the app's (APM_DEVICE_NAME, set
// by the Android app from the phone's name), then the OS's own name for the
// computer (macOS: "Aarav's MacBook Air"), then the hostname. A placeholder
// hostname such as "localhost" is never used while anything better exists.
func DeviceNameFrom(candidates ...string) string {
	for _, c := range candidates {
		c = cleanDeviceName(c)
		if c != "" && !poorDeviceName(c) {
			return c
		}
	}
	return genericDeviceName
}

func cleanDeviceName(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > 100 {
		s = strings.TrimSpace(string(r[:100]))
	}
	return s
}

// poorDeviceName reports a name that says nothing about the device.
func poorDeviceName(s string) bool {
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) {
	case "", "localhost", "localhost.localdomain", "localdomain", "android", "ios", "iphone", "ipad", "unknown", "(none)", "apm device":
		return true
	}
	return false
}

// BetterDeviceName reports whether next should replace the stored name:
// only when the stored one is a placeholder or the bare hostname (which
// pm used before it knew better), and next is a real name.
func BetterDeviceName(stored, next string) bool {
	next = cleanDeviceName(next)
	if next == "" || poorDeviceName(next) || next == stored {
		return false
	}
	return poorDeviceName(stored) || stored == genericDeviceName || stored == hostnameDeviceName()
}

func hostnameDeviceName() string {
	host, _ := os.Hostname()
	return strings.TrimSuffix(strings.TrimSpace(host), ".local")
}

// osDeviceName is the user-facing computer name, where the OS keeps one
// apart from the hostname.
func osDeviceName() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--get", "ComputerName").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func defaultSyncPlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	default:
		return runtime.GOOS
	}
}

func (s *Syncer) emit(event string, data map[string]any) {
	if s.Emit != nil {
		s.Emit(event, data)
	}
}

// syncConfig is a copy of what a network call needs, taken under the lock.
type syncConfig struct {
	st       SyncState
	password string
}

func (s *Syncer) config() (*syncConfig, error) {
	var cfg *syncConfig
	err := s.host.UseVault(func(v *Vault, password string) (bool, error) {
		if !v.Sync.SignedIn() {
			return false, ErrSyncNotSignedIn
		}
		cfg = &syncConfig{st: *v.Sync, password: password}
		cfg.st.AccountKey = append([]byte(nil), v.Sync.AccountKey...)
		cfg.st.Records = nil
		return false, nil
	})
	return cfg, err
}

// update changes the sync block under the lock and saves it. fn sees the
// block only while it still belongs to the same device.
func (s *Syncer) update(deviceID string, fn func(v *Vault, st *SyncState) error) error {
	return s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync == nil || (deviceID != "" && v.Sync.DeviceID != deviceID) {
			return false, ErrSyncNotSignedIn
		}
		if err := fn(v, v.Sync); err != nil {
			return false, err
		}
		UpdateSyncMarker(v)
		return true, nil
	})
}

func (c *syncConfig) session() *AuthSession {
	return &AuthSession{Token: c.st.SessionToken, Cookie: c.st.SessionCookie, Email: c.st.Email}
}

func (c *syncConfig) auth() *NeonAuth {
	u := c.st.AuthURL
	if u == "" {
		u = SyncAuthURL()
	}
	return NewNeonAuth(u)
}

func (c *syncConfig) server() string {
	if c.st.Server != "" {
		return c.st.Server
	}
	return SyncServerURL()
}

// tokens returns the JWT source for cfg. A session that ended is replaced
// by signing in again with the stored auth_secret.
func (s *Syncer) tokens(cfg *syncConfig) TokenFunc {
	return func(ctx context.Context, force bool) (string, error) {
		s.tokMu.Lock()
		defer s.tokMu.Unlock()
		if !force && s.tokFor == cfg.st.SessionToken && s.jwt != "" && time.Until(s.jwtExpiry) > time.Minute {
			return s.jwt, nil
		}
		auth := cfg.auth()
		jwt, exp, err := auth.Token(ctx, cfg.session())
		if errors.Is(err, ErrAuthSessionExpired) && cfg.st.AuthSecret != "" {
			sess, serr := auth.SignIn(ctx, cfg.st.Email, cfg.st.AuthSecret)
			if serr != nil {
				if errors.Is(serr, ErrAuthInvalidCredentials) {
					return "", ErrAuthSessionExpired
				}
				return "", serr
			}
			cfg.st.SessionToken, cfg.st.SessionCookie = sess.Token, sess.Cookie
			_ = s.update(cfg.st.DeviceID, func(_ *Vault, st *SyncState) error {
				st.SessionToken, st.SessionCookie = sess.Token, sess.Cookie
				return nil
			})
			jwt, exp, err = auth.Token(ctx, sess)
		}
		if err != nil {
			return "", err
		}
		s.tokFor, s.jwt, s.jwtExpiry = cfg.st.SessionToken, jwt, exp
		return jwt, nil
	}
}

func (s *Syncer) forgetTokens() {
	s.tokMu.Lock()
	s.tokFor, s.jwt, s.jwtExpiry = "", "", time.Time{}
	s.tokMu.Unlock()
}

func (s *Syncer) api(cfg *syncConfig) *SyncAPI {
	return NewSyncAPI(cfg.server(), cfg.st.DeviceID, s.tokens(cfg))
}

// ---- status ----

// StatusOf builds account.status from an unlocked vault. Call it under the
// host's lock.
func (s *Syncer) StatusOf(v *Vault) SyncStatus {
	out := SyncStatus{Server: SyncServerURL(), Sync: SyncLoopStatus{State: SyncStateOff}, Storage: "local"}
	if v == nil {
		out.Locked = true
		return out
	}
	st := v.Sync
	if st == nil || !st.SignedIn() {
		return out
	}
	out.Storage = "cloud"
	if st.Notice != "" {
		n := st.Notice
		out.ConvertedNotice = &n
	}
	out.Server = st.Server
	if out.Server == "" {
		out.Server = SyncServerURL()
	}
	out.SignedIn = true
	out.Email = st.Email
	out.CloudOnly = st.CloudOnly
	out.NeedsEmailVerification = !st.EmailVerified
	out.KeysChanged = st.KeysChanged
	status := st.DeviceStatus
	if status == "" {
		status = DeviceStatusPending
	}
	out.Device = &SyncStatusDevice{ID: st.DeviceID, Name: st.DeviceName, Status: status, Words: st.Words}
	out.Profile = &SyncProfile{Name: st.ProfileName}
	if st.ProfileImage != "" {
		img := st.ProfileImage
		out.Profile.Image = &img
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out.Sync.Enabled = st.Enabled
	last := st.LastSync
	if s.lastSync.After(last) {
		last = s.lastSync
	}
	if !last.IsZero() {
		out.Sync.LastSync = last.UnixMilli()
	}
	if st.Active() {
		out.Sync.State = s.state
		if out.Sync.State == "" || out.Sync.State == SyncStateOff {
			out.Sync.State = SyncStateIdle
		}
		if out.Sync.State == SyncStateError || out.Sync.State == SyncStateOffline {
			out.Sync.Error = s.lastErr
		}
		if out.Sync.State == SyncStateSyncing && s.progress != nil {
			p := *s.progress
			out.Sync.Progress = &p
		}
	}
	return out
}

// Status is account.status, taken under the host's lock.
func (s *Syncer) Status() SyncStatus {
	var out SyncStatus
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		out = s.StatusOf(v)
		return false, nil
	})
	if err != nil {
		out = s.StatusOf(nil)
	}
	return out
}

// progressInterval keeps progress events to about five a second.
const progressInterval = 200 * time.Millisecond

// setProgress records a running sync's progress and sends sync.changed:
// always for the first and last step of a phase (force), otherwise at most
// every progressInterval.
func (s *Syncer) setProgress(phase string, done, total int, force bool) {
	s.mu.Lock()
	s.progress = &SyncProgress{Phase: phase, Done: done, Total: total}
	send := force || time.Since(s.progressSent) >= progressInterval
	if send {
		s.progressSent = time.Now()
	}
	s.mu.Unlock()
	if send {
		s.emit("sync.changed", nil)
	}
}

func (s *Syncer) setState(state, errText string) {
	s.mu.Lock()
	changed := s.state != state || s.lastErr != errText
	s.state, s.lastErr = state, errText
	if state != SyncStateSyncing {
		changed = changed || s.progress != nil
		s.progress = nil
	}
	s.mu.Unlock()
	if changed {
		s.emit("sync.changed", nil)
	}
}

// ---- the loop ----

// Start runs the sync loop and the event listener in the background. Call it
// after unlock; it returns at once. It does nothing on the network while the
// vault has no account.
func (s *Syncer) Start() {
	s.mu.Lock()
	s.locked = false
	if s.running {
		s.mu.Unlock()
		s.Kick(0)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.running = true
	s.kick = make(chan time.Duration, 16)
	kick := s.kick
	var lctx context.Context
	if s.lisCancel == nil {
		var lcancel context.CancelFunc
		lctx, lcancel = context.WithCancel(context.Background())
		s.lisCancel = lcancel
		s.wake = make(chan struct{}, 1)
	}
	wake := s.wake
	s.mu.Unlock()
	go s.loop(ctx, kick)
	if lctx != nil {
		go s.listen(lctx, wake)
	}
	s.Kick(0)
}

// Stop ends the loop (on lock). With WatchWhileLocked the event listener
// keeps going on the session alone; otherwise it stops too.
func (s *Syncer) Stop() {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.cancel = nil
	s.running = false
	s.locked = true
	s.state, s.lastErr = SyncStateIdle, ""
	if !s.WatchWhileLocked {
		s.stopListenerLocked()
	} else if s.streamCancel != nil {
		// Reconnect on the locked credentials, so the open stream's token
		// source (which can sign in again with the auth secret) goes away.
		s.streamCancel()
	}
	s.mu.Unlock()
	s.forgetTokens()
}

// Close stops everything, the listener included.
func (s *Syncer) Close() {
	s.Stop()
	s.mu.Lock()
	s.stopListenerLocked()
	s.mu.Unlock()
}

func (s *Syncer) stopListenerLocked() {
	if s.lisCancel != nil {
		s.lisCancel()
	}
	s.lisCancel, s.wake, s.watch, s.streamCancel = nil, nil, nil, nil
}

// Kick asks for a sync after delay (0 = now). After a local save, pass about
// two seconds; repeated kicks push the sync back so a burst of saves syncs
// once.
func (s *Syncer) Kick(delay time.Duration) {
	s.mu.Lock()
	kick, wake := s.kick, s.wake
	s.mu.Unlock()
	if kick == nil {
		return
	}
	select {
	case kick <- delay:
	default:
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

const (
	// syncFallbackInterval is how often to sync without an event stream.
	syncFallbackInterval = 5 * time.Minute
	// syncConnectedInterval is how often to sync while the event stream is
	// connected and announces every change. Each sync wakes the server's
	// database, so this stays rare.
	syncConnectedInterval = 3 * time.Hour
	syncMaxBackoff        = 5 * time.Minute
)

// fallbackDue reports whether a fallback tick should sync.
func (s *Syncer) fallbackDue(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.streamOpen || now.Sub(s.lastSync) >= syncConnectedInterval
}

func (s *Syncer) loop(ctx context.Context, kick chan time.Duration) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	fallback := time.NewTicker(syncFallbackInterval)
	defer fallback.Stop()
	backoff := 5 * time.Second
	// On unlock: this device's status and the key version (a master-password
	// change made while this device was away). Nothing without an account.
	_ = s.RefreshDevice(ctx)
	run := func() {
		err := s.SyncNow(ctx)
		switch {
		case err == nil, errors.Is(err, ErrSyncOff), errors.Is(err, ErrSyncNotSignedIn), errors.Is(err, ErrSyncLocked), errors.Is(err, ErrSyncPending):
			backoff = 5 * time.Second
		case ctx.Err() != nil:
		default:
			timer.Reset(backoff)
			backoff *= 2
			if backoff > syncMaxBackoff {
				backoff = syncMaxBackoff
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case d := <-kick:
			if d <= 0 {
				timer.Stop()
				run()
			} else {
				timer.Reset(d)
			}
		case <-timer.C:
			run()
		case now := <-fallback.C:
			if s.fallbackDue(now) {
				run()
			}
		}
	}
}

// classify turns a sync error into a loop state and a message for the user.
func (s *Syncer) classify(err error) (string, string) {
	var ne net.Error
	var ue *url.Error
	var ae *APIError
	switch {
	case errors.As(err, &ae):
		if ae.Status >= 500 || ae.Status == http.StatusTooManyRequests {
			return SyncStateError, "APM Sync is having trouble. It will try again."
		}
		return SyncStateError, ae.Error()
	case errors.Is(err, ErrAuthSessionExpired):
		return SyncStateError, "The APM Sync session ended. Sign in again."
	case errors.As(err, &ne), errors.As(err, &ue):
		return SyncStateOffline, "Can't reach APM Sync. It will try again."
	}
	return SyncStateError, err.Error()
}

// handleAccountError reacts to the errors that change the account: a
// revoked device signs out, a pending one stops syncing. It reports whether
// it handled err.
func (s *Syncer) handleAccountError(deviceID string, err error) bool {
	switch APIErrorCode(err) {
	case "device_revoked", "device_not_registered":
		// Revoked, denied, or the account was deleted: sign out. The next
		// sign-in uses a new device id.
		s.signOutLocal(deviceID)
		return true
	case "device_pending":
		_ = s.update(deviceID, func(_ *Vault, st *SyncState) error {
			st.DeviceStatus = DeviceStatusPending
			return nil
		})
		s.emit("account.changed", nil)
		return true
	}
	return false
}

// SyncNow runs one sync: pull, merge, push, save. It returns ErrSyncOff when
// sync is off or the device isn't approved yet.
func (s *Syncer) SyncNow(ctx context.Context) error {
	s.cycleMu.Lock()
	defer s.cycleMu.Unlock()
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if !cfg.st.Active() {
		if cfg.st.Approved() && cfg.st.EmailVerified {
			return ErrSyncOff
		}
		return ErrSyncPending
	}
	s.setState(SyncStateSyncing, "")
	err = s.cycle(ctx, cfg)
	if err != nil {
		if s.handleAccountError(cfg.st.DeviceID, err) {
			s.setState(SyncStateIdle, "")
			return ErrSyncPending
		}
		if errors.Is(err, ErrSyncNotSignedIn) || errors.Is(err, ErrSyncLocked) {
			s.setState(SyncStateIdle, "")
			return err
		}
		state, msg := s.classify(err)
		s.setState(state, msg)
		return err
	}
	s.mu.Lock()
	s.lastSync = time.Now()
	s.mu.Unlock()
	s.setState(SyncStateIdle, "")
	if len(cfg.st.MediaDeletes) > 0 {
		s.flushMediaDeletes(ctx)
	}
	if cfg.st.CloudOnly && s.OnCloudSynced != nil {
		s.OnCloudSynced(&cfg.st)
	}
	return nil
}

const (
	pushMaxChanges = 500
	pushMaxBytes   = 64 << 20 // raw bytes per request; base64 makes it ~85 MiB, under the 100 MiB limit
)

func decryptServerRecord(recordKey []byte, r ServerRecord) RemoteRecord {
	out := RemoteRecord{ID: r.ID, Seq: r.Seq, Deleted: r.Deleted, UpdatedAt: r.UpdatedAt.Time}
	if r.Deleted {
		return out
	}
	plain, err := OpenRecord(recordKey, r.ID, r.Blob)
	if err != nil {
		return out
	}
	if p, err := DecodeRecordPlain(plain); err == nil {
		out.Plain = p
	}
	return out
}

func (s *Syncer) cycle(ctx context.Context, cfg *syncConfig) error {
	api := s.api(cfg)
	if !cfg.st.KeysUploaded {
		// A new account whose first device was approved after sign-in.
		wrapKey := DeriveSyncSecrets(cfg.password, cfg.st.Email).WrapKey
		st := cfg.st
		err := uploadKeys(ctx, api, &st, wrapKey)
		Wipe(wrapKey)
		if err != nil {
			return err
		}
		if err := s.update(cfg.st.DeviceID, func(v *Vault, cur *SyncState) error {
			cur.AccountKey, cur.KeysVersion, cur.KeysUploaded = st.AccountKey, st.KeysVersion, true
			return nil
		}); err != nil {
			return err
		}
		cfg.st = st
	}
	for pass := 0; pass < 3; pass++ {
		again, err := s.cyclePass(ctx, cfg, api)
		if err != nil || !again {
			return err
		}
		// A conflict came back without the server's copy: pull it.
		fresh, err := s.config()
		if err != nil {
			return err
		}
		cfg.st.Cursor = fresh.st.Cursor
	}
	return nil
}

// cyclePass pulls, merges and pushes once. It reports whether it should run
// again because a conflict needs a pull.
func (s *Syncer) cyclePass(ctx context.Context, cfg *syncConfig, api *SyncAPI) (bool, error) {
	recordKey := SyncRecordKey(cfg.st.AccountKey)
	defer Wipe(recordKey)

	// Pull. The first page says how much there is (remaining), when the
	// server is new enough.
	since := cfg.st.Cursor
	var pulled []RemoteRecord
	total := 0
	s.setProgress("pull", 0, 0, true)
	for first := true; ; first = false {
		page, err := api.Changes(ctx, since, 1000)
		if err != nil {
			return false, err
		}
		if first && page.Remaining != nil {
			total = int(*page.Remaining)
		}
		for _, r := range page.Records {
			pulled = append(pulled, decryptServerRecord(recordKey, r))
		}
		if total > 0 && len(pulled) > total {
			total = len(pulled)
		}
		if page.Cursor > since {
			since = page.Cursor
		}
		if !page.More || len(page.Records) == 0 {
			break
		}
		s.setProgress("pull", len(pulled), total, false)
	}
	if total > 0 {
		total = len(pulled)
	}
	s.setProgress("pull", len(pulled), total, true)

	// Merge, then work out what to push.
	var pushes []pendingPush
	applied := false
	undecryptable := 0
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync == nil || v.Sync.DeviceID != cfg.st.DeviceID || !v.Sync.Active() {
			return false, ErrSyncNotSignedIn
		}
		save := false
		if v.firstSync() && v.adoptRemoteIDs(pulled) > 0 {
			save = true
		}
		for _, r := range pulled {
			out, err := v.mergeRemoteRecord(r)
			if err != nil {
				undecryptable++
				continue
			}
			applied = applied || out.Applied
			save = true
		}
		if since != v.Sync.Cursor {
			v.Sync.Cursor = since
			save = true
		}
		pushes = v.pendingPushes()
		if save {
			v.Sync.LastSync = time.Now()
		}
		return save, nil
	})
	if err != nil {
		return false, err
	}
	if applied {
		s.emit("vault.changed", nil)
	}

	// Push. A conflict merges with the server's copy and pushes again.
	needPull := false
	pushTotal, pushDone := len(pushes), 0
	if pushTotal > 0 {
		s.setProgress("push", 0, pushTotal, true)
	}
	for round := 0; round < 5 && len(pushes) > 0 && !needPull; round++ {
		if round > 0 {
			pushTotal += len(pushes)
		}
		var results []PushResult
		pushedHash := map[string]string{}
		for _, batch := range pushBatches(pushes) {
			changes := make([]SyncChange, 0, len(batch))
			for _, p := range batch {
				// A tombstone's blob is empty (""), never null.
				c := SyncChange{ID: p.ID, BaseSeq: p.BaseSeq, Deleted: p.Deleted, Blob: []byte{}}
				if !p.Deleted {
					blob, err := SealRecord(recordKey, p.ID, p.Plain)
					if err != nil {
						return false, err
					}
					c.Blob = blob
				}
				changes = append(changes, c)
				pushedHash[p.ID] = p.Hash
			}
			// The push cursor is the account's highest seq, not a pull
			// cursor: other devices' writes can sit below it.
			res, _, err := api.Push(ctx, changes)
			if err != nil {
				return false, err
			}
			results = append(results, res...)
			pushDone += len(batch)
			s.setProgress("push", pushDone, pushTotal, pushDone == pushTotal)
		}
		applied = false
		err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
			if v.Sync == nil || v.Sync.DeviceID != cfg.st.DeviceID {
				return false, ErrSyncNotSignedIn
			}
			for _, r := range results {
				switch r.Status {
				case "ok":
					v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: pushedHash[r.ID]})
				case "conflict":
					if r.Current == nil {
						if r.Seq == 0 {
							// The record is gone from the server: create it.
							st := v.Sync.record(r.ID)
							v.Sync.setRecord(r.ID, SyncRecordState{Seq: 0, Hash: st.Hash})
						} else {
							needPull = true
						}
						continue
					}
					out, err := v.mergeRemoteRecord(decryptServerRecord(recordKey, *r.Current))
					if err != nil {
						undecryptable++
						continue
					}
					applied = applied || out.Applied
				}
			}
			pushes = v.pendingPushes()
			v.Sync.LastSync = time.Now()
			return true, nil
		})
		if err != nil {
			return false, err
		}
		if applied {
			s.emit("vault.changed", nil)
		}
	}
	if undecryptable > 0 {
		return false, fmt.Errorf("%d synced item(s) could not be decrypted", undecryptable)
	}
	return needPull, nil
}

func pushBatches(pushes []pendingPush) [][]pendingPush {
	var out [][]pendingPush
	var cur []pendingPush
	size := 0
	for _, p := range pushes {
		n := len(p.Plain) + 64
		if len(cur) > 0 && (len(cur) >= pushMaxChanges || size+n > pushMaxBytes) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, p)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// ---- events ----

const (
	listenMinBackoff = 2 * time.Second
	// listenMaxBackoff is short: a sign-in request should reach this device
	// within seconds of the network coming back.
	listenMaxBackoff = 30 * time.Second
)

// listenConfig is what the listener connects with: the unlocked vault's
// account (without the password or account key), or, while locked, the
// copy kept from the last unlocked look. locked reports which.
func (s *Syncer) listenConfig() (cfg *syncConfig, locked bool) {
	full, err := s.config()
	switch {
	case err == nil:
		if !full.st.EmailVerified || full.st.SessionToken == "" {
			s.setWatch(nil)
			return nil, false
		}
		cfg = &syncConfig{st: full.st}
		cfg.st.AccountKey, cfg.st.Records = nil, nil
		w := &syncConfig{st: cfg.st}
		w.st.AuthSecret = ""
		s.setWatch(w)
		return cfg, false
	case errors.Is(err, ErrSyncLocked):
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.WatchWhileLocked || s.watch == nil {
			return nil, true
		}
		return s.watch, true
	default:
		s.setWatch(nil)
		return nil, false
	}
}

// relisten drops the listener's credentials and ends its open stream, so it
// reconnects for whatever account the vault holds now (after sign-in,
// sign-out or a revoke).
func (s *Syncer) relisten() {
	s.mu.Lock()
	s.watch = nil
	if s.streamCancel != nil {
		s.streamCancel()
	}
	s.mu.Unlock()
}

func (s *Syncer) setWatch(w *syncConfig) {
	s.mu.Lock()
	s.watch = w
	s.mu.Unlock()
}

func (s *Syncer) setStreamOpen(open bool) {
	s.mu.Lock()
	s.streamOpen = open
	s.mu.Unlock()
}

func (s *Syncer) isLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked
}

func (s *Syncer) listen(ctx context.Context, wake chan struct{}) {
	backoff := listenMinBackoff
	for ctx.Err() == nil {
		cfg, locked := s.listenConfig()
		if cfg == nil {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-time.After(time.Minute):
			}
			continue
		}
		deviceID := cfg.st.DeviceID
		sctx, scancel := context.WithCancel(ctx)
		s.mu.Lock()
		s.streamCancel = scancel
		s.mu.Unlock()
		api := s.api(cfg)
		opened := false
		err := api.EventsOpen(sctx, func() {
			opened = true
			s.setStreamOpen(true)
			// Catch up on changes and sign-in requests made while this
			// device wasn't listening (asleep, locked, closed, or a dropped
			// stream).
			if !locked {
				s.Kick(0)
			}
			go s.catchUpPending(sctx, api, deviceID)
		}, func(ev SyncEvent) { s.onServerEvent(deviceID, ev) })
		s.setStreamOpen(false)
		ended := sctx.Err() != nil
		scancel()
		s.mu.Lock()
		s.streamCancel = nil
		s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if ended {
			continue // lock or unlock asked for a fresh stream
		}
		if opened {
			backoff = listenMinBackoff
		}
		code := APIErrorCode(err)
		if locked {
			// Nothing can be fixed without the vault: wait for unlock.
			if code == "device_revoked" || code == "device_not_registered" || errors.Is(err, ErrAuthSessionExpired) {
				s.setWatch(nil)
				continue
			}
		} else if s.handleAccountError(deviceID, err) && code == "device_revoked" {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, listenMaxBackoff)
	}
}

// catchUpPending reports every device waiting for approval, as
// device.pending. It runs whenever the stream (re)connects and on unlock;
// the app shows each device once however often it is told.
func (s *Syncer) catchUpPending(ctx context.Context, api *SyncAPI, deviceID string) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	devices, err := api.Devices(cctx)
	if err != nil {
		return // a pending device can't list; nothing to catch up on
	}
	s.reportPending(deviceID, devices)
}

func (s *Syncer) reportPending(deviceID string, devices []SyncDevice) {
	for _, d := range devices {
		if d.Status == DeviceStatusPending && d.ID != deviceID {
			s.emitPending(d)
		}
	}
}

func (s *Syncer) emitPending(d SyncDevice) {
	s.emit("device.pending", map[string]any{"device": DeviceView(d), "locked": s.isLocked()})
}

func (s *Syncer) onServerEvent(deviceID string, ev SyncEvent) {
	var body struct {
		Device  *SyncDevice `json:"device"`
		Version int64       `json:"version"`
		Cursor  int64       `json:"cursor"`
		Wipe    bool        `json:"wipe"`
	}
	_ = json.Unmarshal(ev.Data, &body)
	locked := s.isLocked()
	switch ev.Name {
	case "changes":
		if !locked {
			s.Kick(0)
		}
	case "device.pending":
		if body.Device != nil && body.Device.ID != deviceID {
			s.emitPending(*body.Device)
		}
	case "device.approved":
		if body.Device != nil && body.Device.ID == deviceID {
			if locked {
				return // unlock reads this device's status
			}
			_ = s.update(deviceID, func(_ *Vault, st *SyncState) error {
				st.DeviceStatus = DeviceStatusApproved
				st.Words = nil
				return nil
			})
			s.Kick(0)
		} else if body.Device != nil {
			s.emit("device.decided", map[string]any{"id": body.Device.ID, "status": DeviceStatusApproved})
		}
		s.emit("account.changed", nil)
	case "device.revoked":
		if body.Device != nil && body.Device.ID == deviceID {
			if body.Wipe && s.OnWipe != nil {
				s.forgetTokens()
				s.relisten()
				s.setState(SyncStateIdle, "")
				s.OnWipe()
				return
			}
			if locked {
				s.setWatch(nil) // unlock signs out (RefreshDevice)
				return
			}
			s.signOutLocal(deviceID)
			return
		}
		if body.Device != nil {
			s.emit("device.decided", map[string]any{"id": body.Device.ID, "status": "revoked"})
		}
		s.emit("account.changed", nil)
	case "keys.changed":
		if !locked {
			s.noteKeysVersion(deviceID, body.Version)
		}
	}
}

// noteKeysVersion flags a master-password change made on another device.
func (s *Syncer) noteKeysVersion(deviceID string, version int64) {
	flagged := false
	_ = s.update(deviceID, func(_ *Vault, st *SyncState) error {
		if version > st.KeysVersion && !st.KeysChanged {
			st.KeysChanged = true
			flagged = true
		}
		return nil
	})
	if flagged {
		s.emit("keys.changed", map[string]any{"version": version})
		s.emit("account.changed", nil)
	}
}

// signOutLocal forgets the account on this device (after a revoke). A
// cloud-only device hands over to OnCloudRevoked instead.
func (s *Syncer) signOutLocal(deviceID string) {
	cloud := false
	_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync == nil || v.Sync.DeviceID != deviceID {
			return false, nil
		}
		if v.Sync.CloudOnly && s.OnCloudRevoked != nil {
			cloud = true
			return false, nil
		}
		v.Sync = nil
		UpdateSyncMarker(v)
		return true, nil
	})
	s.forgetTokens()
	s.relisten()
	s.setState(SyncStateIdle, "")
	if cloud {
		s.OnCloudRevoked()
	}
	s.emit("account.changed", nil)
}

// DeviceView is a device as the desktop app and pm show it.
func DeviceView(d SyncDevice) map[string]any {
	out := map[string]any{"id": d.ID, "name": d.Name, "platform": d.Platform, "status": d.Status}
	if len(d.Words) > 0 {
		out["words"] = d.Words
	}
	if !d.CreatedAt.IsZero() {
		out["createdAt"] = d.CreatedAt.UTC().Format(time.RFC3339)
	}
	if !d.LastSeen.IsZero() {
		out["lastSeen"] = d.LastSeen.UTC().Format(time.RFC3339)
	}
	return out
}

// ---- link codes ----

const linkPayloadPrefix = "apm-link:1:"

// LinkPayload is the QR payload for a link code.
func LinkPayload(email, code string) string {
	return linkPayloadPrefix + base64.RawURLEncoding.EncodeToString([]byte(NormalizeSyncEmail(email))) + ":" + code
}

// ParseLinkPayload reads a QR payload, or a bare code (email is then "").
func ParseLinkPayload(s string) (email, code string, err error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "apm-link:") {
		if s == "" {
			return "", "", errors.New("enter the link code")
		}
		return "", s, nil
	}
	if !strings.HasPrefix(s, linkPayloadPrefix) {
		return "", "", errors.New("this link code is from a newer APM. Update APM to use it.")
	}
	rest := strings.TrimPrefix(s, linkPayloadPrefix)
	i := strings.LastIndex(rest, ":")
	if i <= 0 || i == len(rest)-1 {
		return "", "", errors.New("that is not an APM link code")
	}
	enc := strings.TrimRight(rest[:i], "=")
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", "", errors.New("that is not an APM link code")
	}
	return string(b), rest[i+1:], nil
}
