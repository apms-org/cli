package apm

import (
	"context"
	"errors"
	"strings"
	"time"
)

// APM Sync account operations. Each one copies what it needs under the
// host's lock, does its network work without the lock, and writes the
// result back.

func validSyncEmail(email string) bool {
	at := strings.LastIndex(email, "@")
	return at > 0 && at < len(email)-1 && !strings.ContainsAny(email, " \t\n")
}

func syncDisplayName(email string) string {
	if at := strings.Index(email, "@"); at > 0 {
		return email[:at]
	}
	return "APM user"
}

// newSyncState starts a sync block for email.
func (s *Syncer) newSyncState(email, deviceID string) *SyncState {
	if deviceID == "" {
		deviceID = NewItemID()
	}
	return &SyncState{
		DeviceID:   deviceID,
		DeviceName: s.DeviceName,
		Platform:   s.Platform,
		Email:      email,
		AuthURL:    SyncAuthURL(),
		Server:     SyncServerURL(),
		Enabled:    true,
		CloudOnly:  true,
	}
}

// setupDevice registers this device and gets the account key: it stores a
// new one for a new account, or unwraps the account's with wrapKey.
func (s *Syncer) setupDevice(ctx context.Context, st *SyncState, wrapKey []byte) error {
	cfg := &syncConfig{st: *st}
	api := s.api(cfg)
	dev, err := api.RegisterDevice(ctx, st.DeviceName, st.Platform)
	if err != nil {
		return err
	}
	st.DeviceStatus, st.Words = dev.Status, dev.Words
	if dev.Status == DeviceStatusApproved {
		st.Words = nil
	}
	keys, err := api.Keys(ctx)
	switch {
	case APIErrorCode(err) == "no_keys":
		if len(st.AccountKey) != 32 {
			if st.AccountKey, err = NewAccountKey(); err != nil {
				return err
			}
		}
		if st.DeviceStatus != DeviceStatusApproved {
			// Only an approved device may store the key; it goes up after
			// approval (see uploadKeys).
			st.KeysUploaded = false
			return nil
		}
		return uploadKeys(ctx, api, st, wrapKey)
	case err != nil:
		return err
	default:
		ak, err := UnwrapAccountKey(wrapKey, keys.WrappedAccountKey)
		if err != nil {
			return ErrDifferentPassword
		}
		st.AccountKey, st.KeysVersion, st.KeysUploaded = ak, keys.Version, true
	}
	st.KeysChanged = false
	return nil
}

// uploadKeys stores a new account's wrapped key. When another device stored
// one first, that key is used instead.
func uploadKeys(ctx context.Context, api *SyncAPI, st *SyncState, wrapKey []byte) error {
	wrapped, err := WrapAccountKey(wrapKey, st.AccountKey)
	if err != nil {
		return err
	}
	ver, err := api.PutKeys(ctx, wrapped, 0)
	if APIErrorCode(err) == "version_conflict" {
		keys, kerr := api.Keys(ctx)
		if kerr != nil {
			return kerr
		}
		ak, uerr := UnwrapAccountKey(wrapKey, keys.WrappedAccountKey)
		if uerr != nil {
			return ErrDifferentPassword
		}
		st.AccountKey, st.KeysVersion, st.KeysUploaded = ak, keys.Version, true
		return nil
	}
	if err != nil {
		return err
	}
	st.KeysVersion, st.KeysUploaded = ver, true
	return nil
}

// vaultPassword returns the unlocked vault's password and its device id,
// refusing a vault that is already signed in.
func (s *Syncer) vaultPassword() (string, string, error) {
	var password, deviceID string
	err := s.host.UseVault(func(v *Vault, pw string) (bool, error) {
		if v.Sync.SignedIn() {
			return false, ErrSyncSignedIn
		}
		password = pw
		if v.Sync != nil {
			deviceID = v.Sync.DeviceID
		}
		return false, nil
	})
	return password, deviceID, err
}

func (s *Syncer) install(st *SyncState) error {
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync.SignedIn() && v.Sync.DeviceID != st.DeviceID {
			return false, ErrSyncSignedIn
		}
		st.resetProgress()
		v.Sync = st
		UpdateSyncMarker(v)
		return true, nil
	})
	if err == nil {
		s.forgetTokens()
		s.relisten()
		if st.SessionToken != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.RefreshProfile(ctx)
			cancel()
		}
		s.emit("account.changed", nil)
		s.Kick(0)
	}
	return err
}

// SignUp creates an APM account with the unlocked vault's master password.
// Every account is cloud-only: the local vault.dat is removed after the
// first sync, leaving cloud.json and the offline copy. The old cloudOnly
// argument is ignored. When the email has to be verified first, the account
// waits for the code (VerifyEmail).
func (s *Syncer) SignUp(ctx context.Context, email string, _ ...bool) error {
	email = strings.TrimSpace(email)
	if !validSyncEmail(email) {
		return errors.New("enter a valid email address")
	}
	password, deviceID, err := s.vaultPassword()
	if err != nil {
		return err
	}
	secrets := DeriveSyncSecrets(password, email)
	defer Wipe(secrets.WrapKey)
	st := s.newSyncState(email, deviceID)
	st.AuthSecret = secrets.AuthSecret
	sess, err := NewNeonAuth(st.AuthURL).SignUp(ctx, email, secrets.AuthSecret, syncDisplayName(email))
	if err != nil {
		if errors.Is(err, ErrAuthUserExists) {
			return errors.New("an APM account with this email already exists. Sign in instead.")
		}
		return err
	}
	st.UserID = sess.UserID
	if st.AccountKey, err = NewAccountKey(); err != nil {
		return err
	}
	if sess.Token != "" {
		st.SessionToken, st.SessionCookie = sess.Token, sess.Cookie
		st.EmailVerified = true
		if err := s.setupDevice(ctx, st, secrets.WrapKey); err != nil {
			return err
		}
	}
	return s.install(st)
}

// ResendVerification emails a new sign-up verification code.
func (s *Syncer) ResendVerification(ctx context.Context) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if cfg.st.EmailVerified {
		return nil
	}
	return cfg.auth().SendVerificationCode(ctx, cfg.st.Email)
}

// VerifyEmail finishes sign-up with the emailed code.
func (s *Syncer) VerifyEmail(ctx context.Context, code string) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if cfg.st.EmailVerified {
		return nil
	}
	auth := cfg.auth()
	sess, err := auth.VerifyEmail(ctx, cfg.st.Email, code)
	if err != nil {
		// The code may already have been accepted by an earlier try that
		// failed afterwards (the code is then used up). If the account is
		// verified, a plain sign-in finishes the job.
		retry, serr := auth.SignIn(ctx, cfg.st.Email, cfg.st.AuthSecret)
		if serr != nil || retry.Token == "" {
			return err
		}
		sess = retry
	}
	if sess.Token == "" {
		if sess, err = auth.SignIn(ctx, cfg.st.Email, cfg.st.AuthSecret); err != nil {
			return err
		}
	}
	st := cfg.st
	st.SessionToken, st.SessionCookie, st.EmailVerified = sess.Token, sess.Cookie, true
	if sess.UserID != "" {
		st.UserID = sess.UserID
	}
	wrapKey := DeriveSyncSecrets(cfg.password, st.Email).WrapKey
	defer Wipe(wrapKey)
	if err := s.setupDevice(ctx, &st, wrapKey); err != nil {
		return err
	}
	return s.install(&st)
}

// signIn signs in to an existing account with a master password and returns
// the new sync block. It does not touch any vault.
func (s *Syncer) signIn(ctx context.Context, email, password, deviceID string) (*SyncState, error) {
	email = strings.TrimSpace(email)
	if !validSyncEmail(email) {
		return nil, errors.New("enter a valid email address")
	}
	secrets := DeriveSyncSecrets(password, email)
	defer Wipe(secrets.WrapKey)
	st := s.newSyncState(email, deviceID)
	st.AuthSecret = secrets.AuthSecret
	auth := NewNeonAuth(st.AuthURL)
	sess, err := auth.SignIn(ctx, email, secrets.AuthSecret)
	switch {
	case errors.Is(err, ErrAuthEmailNotVerified):
		// The account exists but its email was never verified: wait for the
		// code, like after sign-up.
		_ = auth.SendVerificationCode(ctx, email)
		return st, nil
	case errors.Is(err, ErrAuthInvalidCredentials):
		return nil, ErrSyncNoAccount
	case err != nil:
		return nil, err
	}
	st.SessionToken, st.SessionCookie, st.UserID, st.EmailVerified = sess.Token, sess.Cookie, sess.UserID, true
	if err := s.setupDevice(ctx, st, secrets.WrapKey); err != nil {
		if errors.Is(err, ErrDifferentPassword) {
			_ = auth.SignOut(ctx, sess)
		}
		return nil, err
	}
	return st, nil
}

// SignIn signs this vault in to an existing account with the vault's master
// password. A device other than the account's first waits for approval.
func (s *Syncer) SignIn(ctx context.Context, email string) error {
	password, deviceID, err := s.vaultPassword()
	if err != nil {
		return err
	}
	st, err := s.signIn(ctx, email, password, deviceID)
	if err != nil {
		return err
	}
	return s.install(st)
}

// SignInNew signs in on a device with no vault yet. The caller creates the
// vault with the same master password and puts the returned block in it.
func (s *Syncer) SignInNew(ctx context.Context, email, password string) (*SyncState, error) {
	return s.signIn(ctx, email, password, "")
}

// UnlockCloud authenticates a cloud-only device from its local CloudPointer
// and master password, returning a SyncState with CloudOnly=true ready to
// pull into an in-memory vault.
func (s *Syncer) UnlockCloud(ctx context.Context, ptr *CloudPointer, password string) (*SyncState, error) {
	if ptr == nil || strings.TrimSpace(ptr.Email) == "" {
		return nil, ErrSyncNotSignedIn
	}
	st, err := s.signIn(ctx, ptr.Email, password, ptr.DeviceID)
	if err != nil {
		return nil, err
	}
	if ptr.AuthURL != "" {
		st.AuthURL = ptr.AuthURL
	}
	if ptr.Server != "" {
		st.Server = ptr.Server
	}
	st.CloudOnly = true
	return st, nil
}

// SignOut forgets the account on this device and keeps the vault. It also
// removes the device from the account and ends the session, when it can.
func (s *Syncer) SignOut(ctx context.Context) error {
	cfg, err := s.config()
	if err == nil && cfg.st.SessionToken != "" {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = s.api(cfg).DeleteDevice(ctx, cfg.st.DeviceID)
		_ = cfg.auth().SignOut(ctx, cfg.session())
	}
	if errors.Is(err, ErrSyncLocked) {
		return err
	}
	err = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync == nil {
			return false, nil
		}
		v.Sync = nil
		UpdateSyncMarker(v)
		return true, nil
	})
	s.forgetTokens()
	s.relisten()
	s.setState(SyncStateIdle, "")
	s.emit("account.changed", nil)
	return err
}

// DeleteAccount deletes the account: its devices, keys, records and media
// on APM Sync, then the Neon Auth user. Every file in object storage is
// first brought back into the vault, which stays on this device (the host
// writes it as a normal vault.dat). Every other device is told to remove
// its copy.
func (s *Syncer) DeleteAccount(ctx context.Context, progress MediaProgress) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if cfg.st.Approved() {
		if err := s.DownloadRemoteMedia(ctx, progress); err != nil {
			return err
		}
	}
	if err := s.api(cfg).DeleteAccount(ctx, true); err != nil {
		return err
	}
	authErr := cfg.auth().DeleteUser(ctx, cfg.session(), cfg.st.AuthSecret)
	err = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		v.dropRemoteRefs()
		v.Sync = nil
		UpdateSyncMarker(v)
		return true, nil
	})
	s.forgetTokens()
	s.relisten()
	s.setState(SyncStateIdle, "")
	s.emit("account.changed", nil)
	if err == nil && authErr != nil {
		return errors.New("APM Sync data was deleted, but the sign-in account could not be removed: " + authErr.Error())
	}
	return err
}

// SetEnabled turns syncing on or off. The account stays signed in.
func (s *Syncer) SetEnabled(on bool) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	err = s.update(cfg.st.DeviceID, func(_ *Vault, st *SyncState) error {
		st.Enabled = on
		return nil
	})
	if err != nil {
		return err
	}
	if on {
		s.Kick(0)
	} else {
		s.setState(SyncStateIdle, "")
	}
	s.emit("sync.changed", nil)
	return nil
}

// RefreshDevice asks the server for this device's status and the account's
// key version. It runs on unlock.
func (s *Syncer) RefreshDevice(ctx context.Context) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if !cfg.st.EmailVerified || cfg.st.SessionToken == "" {
		return nil
	}
	api := s.api(cfg)
	// A device first named after a poor hostname ("localhost" on Android)
	// takes the better name it has now. Registering again renames it and
	// keeps its status and words.
	name := cfg.st.DeviceName
	rename := BetterDeviceName(name, s.DeviceName)
	if rename {
		name = s.DeviceName
	}
	devices, err := api.Devices(ctx)
	status := ""
	var words []string
	switch {
	case err == nil:
		status = DeviceStatusApproved
		for _, d := range devices {
			if d.ID == cfg.st.DeviceID && d.Status != "" {
				status = d.Status
			}
		}
		if rename {
			if _, rerr := api.RegisterDevice(ctx, name, cfg.st.Platform); rerr != nil {
				rename = false
			}
		}
		// Sign-in requests made while this device was locked or closed.
		s.reportPending(cfg.st.DeviceID, devices)
	case APIErrorCode(err) == "device_pending":
		status = DeviceStatusPending
		// Registering again is how a pending device reads its words.
		if dev, rerr := api.RegisterDevice(ctx, name, cfg.st.Platform); rerr == nil {
			status, words = dev.Status, dev.Words
		} else {
			rename = false
		}
	case APIErrorCode(err) == "device_revoked":
		s.signOutLocal(cfg.st.DeviceID)
		return nil
	default:
		return err
	}
	keys, kerr := api.Keys(ctx)
	changed := false
	_ = s.update(cfg.st.DeviceID, func(_ *Vault, st *SyncState) error {
		if st.DeviceStatus != status {
			st.DeviceStatus = status
			changed = true
		}
		if rename && st.DeviceName != name {
			st.DeviceName = name
			changed = true
		}
		if status == DeviceStatusApproved {
			st.Words = nil
		} else if words != nil {
			st.Words = words
		}
		return nil
	})
	if kerr == nil {
		s.noteKeysVersion(cfg.st.DeviceID, keys.Version)
	}
	_ = s.RefreshProfile(ctx)
	if changed {
		s.emit("account.changed", nil)
		s.Kick(0)
	}
	return nil
}

// Devices lists the account's devices (approved devices only).
func (s *Syncer) Devices(ctx context.Context) ([]SyncDevice, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	devices, err := s.api(cfg).Devices(ctx)
	if err != nil {
		s.handleAccountError(cfg.st.DeviceID, err)
	}
	return devices, err
}

// ApproveDevice lets a pending device sync.
func (s *Syncer) ApproveDevice(ctx context.Context, id string) (SyncDevice, error) {
	cfg, err := s.config()
	if err != nil {
		return SyncDevice{}, err
	}
	d, err := s.api(cfg).ApproveDevice(ctx, strings.TrimSpace(id))
	if err == nil {
		s.emit("account.changed", nil)
	}
	return d, err
}

// DenyDevice turns a pending device away.
func (s *Syncer) DenyDevice(ctx context.Context, id string) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	err = s.api(cfg).DenyDevice(ctx, strings.TrimSpace(id))
	if err == nil {
		s.emit("account.changed", nil)
	}
	return err
}

// RevokeDevice removes a device from the account. Revoking this device signs
// it out.
func (s *Syncer) RevokeDevice(ctx context.Context, id string) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == cfg.st.DeviceID || id == "self" {
		return s.SignOut(ctx)
	}
	err = s.api(cfg).DeleteDevice(ctx, id)
	if err == nil {
		s.emit("account.changed", nil)
	}
	return err
}

// CreateLink makes a link code that approves a new device. It returns the QR
// payload, the code and when it expires.
func (s *Syncer) CreateLink(ctx context.Context) (string, string, time.Time, error) {
	cfg, err := s.config()
	if err != nil {
		return "", "", time.Time{}, err
	}
	code, exp, err := s.api(cfg).CreateLink(ctx)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return LinkPayload(cfg.st.Email, code), code, exp, nil
}

func (s *Syncer) afterApproval(deviceID string, d SyncDevice) {
	_ = s.update(deviceID, func(_ *Vault, st *SyncState) error {
		if d.Status != "" {
			st.DeviceStatus = d.Status
		}
		if st.DeviceStatus == DeviceStatusApproved {
			st.Words = nil
		}
		return nil
	})
	s.emit("account.changed", nil)
	s.Kick(0)
}

// RedeemLink approves this pending device with a link code or its QR payload.
func (s *Syncer) RedeemLink(ctx context.Context, payloadOrCode string) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	email, code, err := ParseLinkPayload(payloadOrCode)
	if err != nil {
		return err
	}
	if email != "" && NormalizeSyncEmail(email) != NormalizeSyncEmail(cfg.st.Email) {
		return errors.New("this link code is for " + email + ", not " + cfg.st.Email + ".")
	}
	d, err := s.api(cfg).RedeemLink(ctx, code)
	if err != nil {
		return err
	}
	s.afterApproval(cfg.st.DeviceID, d)
	return nil
}

// SendDeviceCode emails this pending device a 6-digit approval code.
func (s *Syncer) SendDeviceCode(ctx context.Context) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	return s.api(cfg).SendEmailCode(ctx)
}

// VerifyDeviceCode approves this pending device with the emailed code.
func (s *Syncer) VerifyDeviceCode(ctx context.Context, code string) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	d, err := s.api(cfg).VerifyEmailCode(ctx, strings.TrimSpace(code))
	if err != nil {
		return err
	}
	s.afterApproval(cfg.st.DeviceID, d)
	return nil
}

// ChangeSyncPassword moves a signed-in account to a new master password:
// it changes the Neon Auth password, then re-wraps the account key and
// stores it with the current key version. It returns the updated sync
// block; the caller saves the vault with the new password. On failure
// nothing changes. st must be a copy of the vault's block.
func (s *Syncer) ChangeSyncPassword(ctx context.Context, st SyncState, newPassword string) (*SyncState, error) {
	if !st.SignedIn() || !st.EmailVerified || len(st.AccountKey) != 32 {
		return nil, errors.New("finish setting up APM Sync before changing the master password, or sign out first")
	}
	next := DeriveSyncSecrets(newPassword, st.Email)
	defer Wipe(next.WrapKey)
	cfg := &syncConfig{st: st}
	auth := cfg.auth()
	sess, err := auth.ChangePassword(ctx, cfg.session(), st.AuthSecret, next.AuthSecret)
	if err != nil {
		return nil, err
	}
	wrapped, err := WrapAccountKey(next.WrapKey, st.AccountKey)
	if err != nil {
		return nil, err
	}
	api := s.api(cfg)
	ver, err := api.PutKeys(ctx, wrapped, st.KeysVersion)
	if APIErrorCode(err) == "version_conflict" {
		// Another device changed the key's version: if that copy still opens
		// with the old password nothing else changed, so store over it.
		if keys, kerr := api.Keys(ctx); kerr == nil {
			ver, err = api.PutKeys(ctx, wrapped, keys.Version)
		}
	}
	if err != nil {
		// Put the Neon Auth password back so the account stays consistent.
		_, _ = auth.ChangePassword(ctx, sess, next.AuthSecret, st.AuthSecret)
		return nil, err
	}
	out := st
	out.AuthSecret = next.AuthSecret
	out.SessionToken, out.SessionCookie = sess.Token, sess.Cookie
	out.KeysVersion = ver
	out.KeysChanged = false
	return &out, nil
}

// CheckNewPassword is account.updatePassword's check after keys.changed: the
// new master password must unwrap the account's key. It returns the updated
// sync block; the caller re-encrypts the vault with the new password.
func (s *Syncer) CheckNewPassword(ctx context.Context, newPassword string) (*SyncState, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	keys, err := s.api(cfg).Keys(ctx)
	if err != nil {
		return nil, err
	}
	next := DeriveSyncSecrets(newPassword, cfg.st.Email)
	defer Wipe(next.WrapKey)
	ak, err := UnwrapAccountKey(next.WrapKey, keys.WrappedAccountKey)
	if err != nil {
		return nil, ErrSyncWrongPassword
	}
	if len(cfg.st.AccountKey) == 32 && string(ak) != string(cfg.st.AccountKey) {
		return nil, errors.New("the account's key changed. Sign out and sign in again.")
	}
	out := cfg.st
	out.AccountKey = ak
	out.AuthSecret = next.AuthSecret
	out.KeysVersion = keys.Version
	out.KeysChanged = false
	return &out, nil
}

// AdoptState writes an updated sync block (from ChangeSyncPassword or
// CheckNewPassword) into v, keeping the sync progress. Call it under the
// host's lock, before saving the vault with the new password.
func AdoptSyncState(v *Vault, st *SyncState) {
	if v.Sync == nil || st == nil || v.Sync.DeviceID != st.DeviceID {
		return
	}
	records, cursor, last := v.Sync.Records, v.Sync.Cursor, v.Sync.LastSync
	*v.Sync = *st
	v.Sync.Records, v.Sync.Cursor, v.Sync.LastSync = records, cursor, last
}

// SyncConfigCopy returns a copy of the vault's sync block for
// ChangeSyncPassword, or nil without an account.
func SyncConfigCopy(v *Vault) *SyncState {
	if v == nil || !v.Sync.SignedIn() {
		return nil
	}
	c := *v.Sync
	c.AccountKey = append([]byte(nil), v.Sync.AccountKey...)
	c.Records = nil
	return &c
}

// CheckApproved asks whether this pending device has been approved, without
// registering it again. It returns ErrSyncDenied when the device was turned
// away or removed.
func (s *Syncer) CheckApproved(ctx context.Context) (bool, error) {
	cfg, err := s.config()
	if err != nil {
		return false, err
	}
	if cfg.st.DeviceStatus == DeviceStatusApproved {
		return true, nil
	}
	_, err = s.api(cfg).Devices(ctx)
	switch code := APIErrorCode(err); {
	case err == nil:
		s.afterApproval(cfg.st.DeviceID, SyncDevice{Status: DeviceStatusApproved})
		return true, nil
	case code == "device_pending":
		return false, nil
	case code == "device_revoked", code == "device_not_registered":
		return false, ErrSyncDenied
	}
	return false, err
}

// RecheckEmail is for a sign-up still waiting on its email: when the email
// has been verified some other way (a link), it finishes the setup. It does
// nothing, and makes no call, once the email is verified.
func (s *Syncer) RecheckEmail(ctx context.Context) error {
	cfg, err := s.config()
	if err != nil || cfg.st.EmailVerified {
		return nil
	}
	sess, err := cfg.auth().SignIn(ctx, cfg.st.Email, cfg.st.AuthSecret)
	if errors.Is(err, ErrAuthEmailNotVerified) {
		return nil
	}
	if err != nil {
		return err
	}
	st := cfg.st
	st.SessionToken, st.SessionCookie, st.EmailVerified = sess.Token, sess.Cookie, true
	if sess.UserID != "" {
		st.UserID = sess.UserID
	}
	wrapKey := DeriveSyncSecrets(cfg.password, st.Email).WrapKey
	defer Wipe(wrapKey)
	if err := s.setupDevice(ctx, &st, wrapKey); err != nil {
		return err
	}
	return s.install(&st)
}
