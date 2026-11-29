package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// APM Sync over the desktop RPC (PROTOCOL.md, "Desktop RPC"). Sync is
// optional: without an account none of this touches the network.
//
// Every handler that talks to the network is "long": it runs without s.mu,
// so the app stays responsive and the engine can take the lock itself.

func init() {
	for name, m := range map[string]desktopMethod{
		"account.status":             {fn: hAccountStatus, long: true},
		"account.signUp":             {fn: hAccountSignUp, long: true},
		"account.signIn":             {fn: hAccountSignIn, long: true},
		"account.signInNew":          {fn: hAccountSignInNew, long: true},
		"account.signOut":            {fn: hAccountSignOut, long: true},
		"account.delete":             {fn: hAccountDelete, long: true},
		"account.updatePassword":     {fn: hAccountUpdatePassword, long: true},
		"account.verifyEmail":        {fn: hAccountVerifyEmail, long: true},
		"account.resendVerification": {fn: hAccountResendVerification, long: true},
		"account.updateProfile":      {fn: hAccountUpdateProfile, long: true},
		"devices.list":               {fn: hDevicesList, long: true},
		"devices.approve":            {fn: hDevicesApprove, long: true},
		"devices.deny":               {fn: hDevicesDeny, long: true},
		"devices.revoke":             {fn: hDevicesRevoke, long: true},
		"link.create":                {fn: hLinkCreate, long: true},
		"link.redeem":                {fn: hLinkRedeem, long: true},
		"device.emailCode":           {fn: hDeviceEmailCode, long: true},
		"device.verify":              {fn: hDeviceVerify, long: true},
		"sync.now":                   {fn: hSyncNow, long: true},
		"sync.setEnabled":            {fn: hSyncSetEnabled, long: true},
	} {
		desktopMethods[name] = m
	}
}

// desktopSyncHost gives the sync engine the desktop server's vault.
type desktopSyncHost struct{ s *desktopServer }

func (h desktopSyncHost) UseVault(fn func(v *src.Vault, password string) (bool, error)) error {
	s := h.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked() {
		return src.ErrSyncLocked
	}
	save, err := fn(s.vault, s.password)
	// During account.signInNew the vault is only in memory until the device
	// is approved and has pulled; it is written once, at the end.
	inMemory := s.syncRun.signInNew != nil
	if save && !inMemory && !s.vaultNewer() && !s.isReadonly() {
		// Written without a sync kick: this save is the sync's own.
		data, serr := src.EncryptVault(s.vault, s.password)
		if serr != nil {
			return serr
		}
		if werr := s.writeVault(data, false, ""); werr != nil {
			return werr
		}
	}
	return err
}

func newDesktopSyncer(s *desktopServer) *src.Syncer {
	sy := src.NewSyncer(desktopSyncHost{s})
	switch {
	case onIOS():
		sy.Platform = "ios"
	case onAndroid():
		sy.Platform = "android"
	}
	sy.Emit = s.onSyncEvent
	// The app keeps running while locked; a new device's sign-in request
	// should still reach it (see Syncer.WatchWhileLocked).
	sy.WatchWhileLocked = true
	sy.OnCloudSynced = s.onCloudSynced
	sy.OnWipe = s.onRemoteWipe
	return sy
}

// onCloudSynced persists cloud.json and removes the local vault.dat once a
// cloud-only vault has synced safely to the cloud.
func (s *desktopServer) onCloudSynced(st *src.SyncState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isCloudOnly() {
		return
	}
	name := ""
	if s.vault != nil && s.vault.Desktop != nil {
		name = s.vault.Desktop.Name
	}
	if err := src.SaveCloudPointer(s.vaultPath, src.CloudPointerFromSync(st, name)); err != nil {
		return
	}
	_ = os.Remove(s.vaultPath)
	s.lastWriteHash = ""
}

// onRemoteWipe runs when the account was cancelled with wipeDevices=true.
// It locks this device and deletes its local vault.dat and cloud.json.
func (s *desktopServer) onRemoteWipe() {
	s.mu.Lock()
	path := s.vaultPath
	if s.unlocked() {
		s.dropKey()
	}
	_ = os.Remove(path)
	_ = src.RemoveCloudPointer(path)
	s.lastWriteHash = ""
	s.mu.Unlock()
	src.LogAction("SYNC_WIPED", "Local vault removed after cloud cancellation")
	s.emit("vault.wiped", map[string]any{"reason": "Cloud sync was cancelled and this device's local copy was removed."})
	s.onSyncEvent("account.changed", nil)
}

// onSyncEvent turns an engine event into the app's event. It is never called
// with s.mu held.
func (s *desktopServer) onSyncEvent(event string, data map[string]any) {
	switch event {
	case "account.changed", "sync.changed":
		s.emit(event, map[string]any{"status": s.lockedSyncStatus()})
	case "vault.changed":
		s.mu.Lock()
		if !s.unlocked() {
			s.mu.Unlock()
			return
		}
		snap := s.snapshot()
		s.mu.Unlock()
		s.emit("vault.changed", map[string]any{"snapshot": snap})
	default:
		if data == nil {
			data = map[string]any{}
		}
		s.emit(event, data)
	}
}

// syncStatus is account.status. Call it with s.mu held.
func (s *desktopServer) syncStatus() src.SyncStatus {
	if !s.unlocked() {
		return s.syncer.StatusOf(nil)
	}
	return s.syncer.StatusOf(s.vault)
}

func (s *desktopServer) lockedSyncStatus() src.SyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.syncStatus()
}

// startSync starts the engine after unlock. It returns at once.
func (s *desktopServer) startSync() {
	if s.syncer != nil {
		s.syncer.Start()
	}
}

// syncKick asks for a sync about two seconds after a local save.
func (s *desktopServer) syncKick() {
	if s.syncer != nil && s.vault != nil && s.vault.Sync.Active() {
		s.syncer.Kick(2 * time.Second)
	}
}

// syncRPCError turns an engine error into an RPC error.
func syncRPCError(err error) error {
	if err == nil {
		return nil
	}
	var re *rpcError
	if errors.As(err, &re) {
		return err
	}
	var ae *src.APIError
	var authErr *src.AuthError
	var ne net.Error
	var ue *url.Error
	switch {
	case errors.Is(err, src.ErrSyncLocked):
		return rpcErr("locked", "The vault is locked.")
	case errors.Is(err, src.ErrSyncNotSignedIn):
		return rpcErr("not_signed_in", "This vault is not signed in to APM Sync.")
	case errors.Is(err, src.ErrSyncSignedIn):
		return rpcErr("signed_in", err.Error())
	case errors.Is(err, src.ErrDifferentPassword), errors.Is(err, src.ErrSyncWrongPassword), errors.Is(err, src.ErrSyncNoAccount):
		return rpcErr("wrong_password", err.Error())
	case errors.Is(err, src.ErrAuthNotConfigured):
		return rpcErr("unsupported", err.Error())
	case errors.Is(err, src.ErrProfileInvalid):
		return rpcErr("invalid", err.Error())
	case errors.Is(err, src.ErrSyncDenied):
		return rpcErr("denied", err.Error())
	case errors.Is(err, context.Canceled):
		return rpcErr("cancelled", "Sign-in was cancelled.")
	case errors.Is(err, src.ErrSyncPending):
		return rpcErr("device_pending", "This device is waiting for approval.")
	case errors.As(err, &ae):
		code := ae.Code
		switch {
		case ae.Status == 404:
			code = "not_found"
		case code == "":
			code = "server"
		}
		data := map[string]any{"status": ae.Status}
		if ae.RetryAfter > 0 {
			data["retryAfter"] = int(ae.RetryAfter.Seconds())
		}
		return rpcErrData(code, sentence(ae.Error()), data)
	case errors.As(err, &authErr):
		return rpcErrData("auth", sentence(authErr.Error()), map[string]any{"status": authErr.Status, "authCode": authErr.Code})
	case errors.As(err, &ne), errors.As(err, &ue):
		return rpcErr("offline", "Can't reach APM Sync. Check your connection and try again.")
	}
	return rpcErr("sync_failed", sentence(err.Error()))
}

func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += "."
	}
	return s
}

func syncCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// statusResult returns account.status, or err.
func (s *desktopServer) statusResult(err error) (any, error) {
	if err != nil {
		return nil, syncRPCError(err)
	}
	return s.lockedSyncStatus(), nil
}

func (s *desktopServer) requireUnlockedLocked() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requireWritable()
}

// hAccountStatus is cheap and makes no network call, except while a sign-up
// waits on its email: then it checks with Neon Auth (at most every few
// seconds) whether the email was verified.
func hAccountStatus(s *desktopServer, p json.RawMessage) (any, error) {
	st := s.lockedSyncStatus()
	if st.SignedIn && st.NeedsEmailVerification && s.claimEmailRecheck() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		err := s.syncer.RecheckEmail(ctx)
		cancel()
		if err == nil {
			st = s.lockedSyncStatus()
		}
	}
	return st, nil
}

func (s *desktopServer) claimEmailRecheck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.syncRun.lastRecheck) < 3*time.Second {
		return false
	}
	s.syncRun.lastRecheck = time.Now()
	return true
}

func hAccountSignUp(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Email     string `json:"email"`
		CloudOnly bool   `json:"cloudOnly"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	err := s.syncer.SignUp(ctx, in.Email, in.CloudOnly)
	if err == nil {
		src.LogAction("SYNC_SIGNED_UP", "APM Sync account created")
		if in.CloudOnly {
			st := s.lockedSyncStatus()
			if !st.NeedsEmailVerification {
				_ = s.syncer.SyncNow(ctx)
			}
		}
	}
	return s.statusResult(err)
}

func hAccountVerifyEmail(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Code string `json:"code"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	err := s.syncer.VerifyEmail(ctx, in.Code)
	if err == nil {
		st := s.lockedSyncStatus()
		if st.CloudOnly {
			_ = s.syncer.SyncNow(ctx)
		}
	}
	return s.statusResult(err)
}

func hAccountResendVerification(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	if err := s.syncer.ResendVerification(ctx); err != nil {
		return nil, syncRPCError(err)
	}
	return map[string]any{}, nil
}

func hAccountSignIn(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	exists := src.VaultExists(s.vaultPath)
	s.mu.Unlock()
	if !exists {
		if in.Password == "" {
			return nil, rpcErr("no_vault", "There is no vault on this device yet. Sign in with your master password.")
		}
		return hAccountSignInNew(s, p)
	}
	// On a device with a vault, the vault's own password is used.
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	err := s.syncer.SignIn(ctx, in.Email)
	if err == nil {
		src.LogAction("SYNC_SIGNED_IN", "Signed in to APM Sync")
	}
	return s.statusResult(err)
}

// syncRunState is the desktop server's sync bookkeeping.
type syncRunState struct {
	lastRecheck time.Time
	// signInNew is the account.signInNew in progress, if any. While it runs
	// the vault is in memory only and nothing may be written, except its
	// own final write (finishing).
	signInNew     *signInNewRun
	finishing     bool
	droppingCloud bool
}

type signInNewRun struct {
	cancel   context.CancelFunc
	done     chan struct{}
	prevPath string // the vault path before signInNew switched to a new file
}

// freeVaultPath is a vault file next to path that doesn't exist yet:
// vault-2.dat, vault-3.dat, ...
func freeVaultPath(path string) string {
	dir, base := filepath.Split(path)
	ext := filepath.Ext(base)
	if ext == "" {
		ext = ".dat"
	}
	name := strings.TrimSuffix(base, filepath.Ext(base))
	for n := 2; ; n++ {
		p := filepath.Join(dir, fmt.Sprintf("%s-%d%s", name, n, ext))
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
}

// setVaultPath points the running backend at another vault file.
func (s *desktopServer) setVaultPath(path string) {
	s.vaultPath = path
	vaultPath = path
	s.lastWriteHash = ""
}

// hAccountSignInNew is sign-in from Welcome on a device with no vault. It
// blocks until it is done: it signs in, waits for this device to be approved
// (link code, email code or another device), pulls the account's items and
// only then creates the local vault with the same master password, unlocked.
// Meanwhile the vault lives in memory only. account.signOut cancels it.
func hAccountSignInNew(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
		Path     string `json:"path"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := src.ValidateMasterPassword(in.Password); err != nil {
		return nil, rpcErr("invalid", err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	run := &signInNewRun{cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	if s.syncRun.signInNew != nil {
		s.mu.Unlock()
		cancel()
		return nil, rpcErr("busy", "Sign-in is already in progress.")
	}
	// Where the new vault goes: the given path, or a new file next to the
	// current vault when there is one. An existing vault is never touched.
	target := s.vaultPath
	switch {
	case strings.TrimSpace(in.Path) != "":
		if !filepath.IsAbs(in.Path) {
			s.mu.Unlock()
			cancel()
			return nil, rpcErr("invalid", "Choose an absolute path for the vault file.")
		}
		target = filepath.Clean(in.Path)
		if _, err := os.Lstat(target); err == nil {
			s.mu.Unlock()
			cancel()
			return nil, rpcErrData("vault_exists", "A file already exists at "+target+". Choose another location.", map[string]any{"path": target})
		}
	case src.VaultExists(s.vaultPath):
		target = freeVaultPath(s.vaultPath)
	}
	run.prevPath = s.vaultPath
	if target != s.vaultPath {
		if s.unlocked() {
			s.dropKey()
			src.LogAction("VAULT_LOCKED", "Switched to a new vault to sign in to APM Sync")
		}
		s.setVaultPath(target)
	}
	s.syncRun.signInNew = run
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		if s.syncRun.signInNew == run {
			s.syncRun.signInNew = nil
		}
		s.mu.Unlock()
		close(run.done)
	}()

	res, err := s.signInNew(ctx, in.Email, in.Password, in.Name)
	if err != nil {
		// Nothing is left behind: the vault was never written, and the app
		// is back on the vault it had.
		s.mu.Lock()
		if s.vault != nil {
			s.dropKey()
		}
		s.setVaultPath(run.prevPath)
		s.mu.Unlock()
		if ctx.Err() != nil {
			err = context.Canceled
		}
		s.onSyncEvent("account.changed", nil)
		return nil, syncRPCError(err)
	}
	return res, nil
}

func (s *desktopServer) signInNew(ctx context.Context, email, password, name string) (any, error) {
	st, err := s.syncer.SignInNew(ctx, email, password)
	if err != nil {
		return nil, err
	}
	params, profileName, err := buildCryptoProfile("", nil, "")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	v := &src.Vault{
		Profile:              profileName,
		CurrentProfileParams: &params,
		Spaces:               []string{"default"},
		SecurityLevel:        1,
		Desktop:              &src.DesktopState{Name: strings.TrimSpace(name), Created: now, SpaceCreated: map[string]time.Time{}, SpaceColors: map[string]int{}},
		Sync:                 st,
	}
	s.mu.Lock()
	if src.VaultExists(s.vaultPath) {
		s.mu.Unlock()
		return nil, rpcErr("vault_exists", "A vault already exists at "+s.vaultPath+".")
	}
	s.vault, s.password = v, password
	s.mu.Unlock()
	s.onSyncEvent("account.changed", nil)
	s.syncer.Start()

	// Wait for approval: events from the server, or a link or email code
	// redeemed meanwhile, approve it; a light check runs as a fallback.
	for {
		if st.EmailVerified {
			ok, err := s.syncer.CheckApproved(ctx)
			if errors.Is(err, src.ErrSyncDenied) || errors.Is(err, src.ErrSyncNotSignedIn) {
				return nil, err
			}
			// Other errors (offline, server trouble) just mean: check again.
			if ok {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
		s.mu.Lock()
		if s.vault != v || v.Sync == nil {
			s.mu.Unlock()
			return nil, context.Canceled
		}
		st = v.Sync
		s.mu.Unlock()
	}
	s.onSyncEvent("account.changed", nil)

	// Pull everything, then write the vault and unlock it for real.
	if err := s.syncer.SyncNow(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vault != v || ctx.Err() != nil {
		return nil, context.Canceled
	}
	dir := filepath.Dir(s.vaultPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.MkdirAll(filepath.Join(dir, "policies"), 0750)
	data, err := src.EncryptVault(v, password)
	if err != nil {
		return nil, err
	}
	// Claim the file first (O_EXCL), so a vault that appeared meanwhile is
	// never overwritten.
	f, err := os.OpenFile(s.vaultPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, rpcErr("vault_exists", "A vault already exists at "+s.vaultPath+".")
	}
	f.Close()
	s.syncRun.finishing = true
	defer func() { s.syncRun.finishing = false }()
	if err := s.writeVault(data, true, "Vault created from APM Sync"); err != nil {
		_ = os.Remove(s.vaultPath)
		return nil, err
	}
	src.UpdateSyncMarker(v)
	src.LogAction("SETUP_COMPLETED", "Desktop setup from APM Sync, profile "+profileName)
	src.LogAction("SYNC_SIGNED_IN", "Signed in to APM Sync on a new device")
	res := s.finishUnlock(password, v, "APM Sync", true)
	status := s.syncStatus()
	out := map[string]any{}
	if b, err := json.Marshal(status); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	out["snapshot"] = res["snapshot"]
	out["path"] = s.vaultPath
	go s.onSyncEvent("sync.changed", nil)
	return out, nil
}

// cancelSignInNew stops a running account.signInNew and waits for it.
func (s *desktopServer) cancelSignInNew() bool {
	s.mu.Lock()
	run := s.syncRun.signInNew
	s.mu.Unlock()
	if run == nil {
		return false
	}
	run.cancel()
	select {
	case <-run.done:
	case <-time.After(10 * time.Second):
	}
	return true
}

func hAccountSignOut(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s.mu.Lock()
	inSignIn := s.syncRun.signInNew != nil
	wasCloudOnly := s.isCloudOnly()
	if wasCloudOnly {
		s.syncRun.droppingCloud = true
	}
	s.mu.Unlock()
	defer func() {
		if wasCloudOnly {
			s.mu.Lock()
			s.syncRun.droppingCloud = false
			s.mu.Unlock()
		}
	}()
	err := s.syncer.SignOut(ctx)
	if inSignIn {
		// Cancelling Welcome sign-in: the device is gone from the account,
		// and nothing was written on this device.
		s.cancelSignInNew()
		return s.lockedSyncStatus(), nil
	}
	if err == nil && wasCloudOnly {
		s.mu.Lock()
		_ = src.RemoveCloudPointer(s.vaultPath)
		_ = os.Remove(s.vaultPath)
		s.dropKey()
		s.mu.Unlock()
		s.emit("vault.locked", map[string]any{"reason": "signed_out"})
	}
	if err == nil {
		src.LogAction("SYNC_SIGNED_OUT", "Signed out of APM Sync")
	}
	return s.statusResult(err)
}

func hAccountDelete(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		WipeOtherDevices bool `json:"wipeOtherDevices"`
	}
	_ = decodeParams(p, &in)
	ctx, cancel := syncCtx()
	defer cancel()
	err := s.syncer.DeleteAccount(ctx, in.WipeOtherDevices)
	if err == nil {
		s.mu.Lock()
		_ = src.RemoveCloudPointer(s.vaultPath)
		s.mu.Unlock()
		src.LogAction("SYNC_ACCOUNT_DELETED", "APM Sync account deleted")
	}
	return s.statusResult(err)
}

// unlockCloudWithPassword unlocks a cloud-only device using cloud.json and
// the user's master password. Called with s.mu held; unlocks s.mu during
// network calls and re-locks before returning.
func (s *desktopServer) unlockCloudWithPassword(password string) (map[string]any, error) {
	ptr, ok := src.LoadCloudPointer(s.vaultPath)
	if !ok {
		return nil, rpcErr("no_vault", "No vault found at "+s.vaultPath+".")
	}
	s.mu.Unlock()
	ctx, cancel := syncCtx()
	st, err := s.syncer.UnlockCloud(ctx, ptr, password)
	if err != nil {
		cancel()
		s.mu.Lock()
		if errors.Is(err, src.ErrDifferentPassword) || errors.Is(err, src.ErrSyncWrongPassword) || errors.Is(err, src.ErrSyncNoAccount) {
			return nil, s.registerFailure(nil)
		}
		if src.APIErrorCode(err) == "device_revoked" {
			_ = src.RemoveCloudPointer(s.vaultPath)
			return nil, rpcErr("device_revoked", "This device was removed from your APM account.")
		}
		return nil, syncRPCError(err)
	}
	params, profileName, perr := buildCryptoProfile("", nil, "")
	if perr != nil {
		cancel()
		s.mu.Lock()
		return nil, perr
	}
	now := time.Now()
	v := &src.Vault{
		Profile:              profileName,
		CurrentProfileParams: &params,
		Spaces:               []string{"default"},
		SecurityLevel:        1,
		Desktop:              &src.DesktopState{Name: ptr.VaultName, Created: now, SpaceCreated: map[string]time.Time{}, SpaceColors: map[string]int{}},
		Sync:                 st,
	}
	s.mu.Lock()
	s.vault, s.password = v, password
	s.mu.Unlock()

	err = s.syncer.SyncNow(ctx)
	cancel()
	s.mu.Lock()
	if err != nil {
		s.dropKey()
		if src.APIErrorCode(err) == "device_revoked" {
			_ = src.RemoveCloudPointer(s.vaultPath)
			return nil, rpcErr("device_revoked", "This device was removed from your APM account.")
		}
		return nil, syncRPCError(err)
	}
	return s.finishUnlock(password, v, "APM Sync", true), nil
}

// hAccountUpdatePassword follows keys.changed: another device changed the
// master password. The new one must unwrap the account key; then the local
// vault is re-encrypted with it.
func hAccountUpdatePassword(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	upd, err := s.syncer.CheckNewPassword(ctx, in.Password)
	if err != nil {
		return nil, syncRPCError(err)
	}
	s.mu.Lock()
	res, err := func() (map[string]any, error) {
		if err := s.requireWritable(); err != nil {
			return nil, err
		}
		src.AdoptSyncState(s.vault, upd)
		data, err := src.UpdateMasterPassword(s.vault, s.password, in.Password)
		if err != nil {
			return nil, err
		}
		if err := s.writeVault(data, true, "Master password changed on another device"); err != nil {
			return nil, err
		}
		s.password = in.Password
		_ = src.KillSession()
		_ = lockPolicyOf(s.vault).startSession(in.Password, false)
		src.LogAction("MASTER_PASSWORD_CHANGED", "Changed on another APM Sync device")
		return map[string]any{}, nil
	}()
	touch := err == nil && s.touchIDConfigured()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if touch {
		_ = storeTouchID(in.Password)
	}
	s.onSyncEvent("account.changed", nil)
	_ = res
	return s.lockedSyncStatus(), nil
}

// hAccountUpdateProfile is {name?, image?}: a missing key is left as it
// is, and image null removes the avatar.
func hAccountUpdateProfile(s *desktopServer, p json.RawMessage) (any, error) {
	var in map[string]json.RawMessage
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	var name, image *string
	clearImage := false
	if raw, ok := in["name"]; ok {
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, rpcErr("invalid", "The name must be text.")
		}
		name = &v
	}
	if raw, ok := in["image"]; ok {
		if string(raw) == "null" {
			clearImage = true
		} else {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, rpcErr("invalid", "The picture must be a data URL or null.")
			}
			image = &v
		}
	}
	ctx, cancel := syncCtx()
	defer cancel()
	return s.statusResult(s.syncer.UpdateProfile(ctx, name, image, clearImage))
}

func hDevicesList(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	devices, err := s.syncer.Devices(ctx)
	if err != nil {
		return nil, syncRPCError(err)
	}
	out := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		out = append(out, src.DeviceView(d))
	}
	return map[string]any{"devices": out}, nil
}

type deviceIDParams struct {
	ID string `json:"id"`
}

func hDevicesApprove(s *desktopServer, p json.RawMessage) (any, error) {
	var in deviceIDParams
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	d, err := s.syncer.ApproveDevice(ctx, in.ID)
	if err != nil {
		return nil, decidedElsewhere(err)
	}
	src.LogAction("SYNC_DEVICE_APPROVED", d.Name)
	return map[string]any{"device": src.DeviceView(d)}, nil
}

func hDevicesDeny(s *desktopServer, p json.RawMessage) (any, error) {
	var in deviceIDParams
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	if err := s.syncer.DenyDevice(ctx, in.ID); err != nil {
		return nil, decidedElsewhere(err)
	}
	src.LogAction("SYNC_DEVICE_DENIED", in.ID)
	return map[string]any{}, nil
}

// decidedElsewhere reports a device another device already approved or
// denied as not_found, which the app treats as "nothing left to decide".
func decidedElsewhere(err error) error {
	var ae *src.APIError
	if errors.As(err, &ae) && (ae.Status == 404 || ae.Status == 409) {
		return rpcErr("not_found", "Another device already approved or denied this device.")
	}
	return syncRPCError(err)
}

func hDevicesRevoke(s *desktopServer, p json.RawMessage) (any, error) {
	var in deviceIDParams
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	if err := s.syncer.RevokeDevice(ctx, in.ID); err != nil {
		return nil, syncRPCError(err)
	}
	src.LogAction("SYNC_DEVICE_REVOKED", in.ID)
	return map[string]any{}, nil
}

func hLinkCreate(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	payload, code, exp, err := s.syncer.CreateLink(ctx)
	if err != nil {
		return nil, syncRPCError(err)
	}
	return map[string]any{"payload": payload, "code": code, "expiresAt": ms(exp)}, nil
}

func hLinkRedeem(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Payload string `json:"payload"`
		Code    string `json:"code"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	value := in.Payload
	if strings.TrimSpace(value) == "" {
		value = in.Code
	}
	ctx, cancel := syncCtx()
	defer cancel()
	return s.statusResult(s.syncer.RedeemLink(ctx, value))
}

func hDeviceEmailCode(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	if err := s.syncer.SendDeviceCode(ctx); err != nil {
		return nil, syncRPCError(err)
	}
	return map[string]any{}, nil
}

func hDeviceVerify(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Code string `json:"code"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	ctx, cancel := syncCtx()
	defer cancel()
	return s.statusResult(s.syncer.VerifyDeviceCode(ctx, in.Code))
}

// hSyncNow syncs and returns the status. A failed sync is reported in
// status.sync.error rather than as an RPC error.
func hSyncNow(s *desktopServer, p json.RawMessage) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	err := s.syncer.SyncNow(ctx)
	if errors.Is(err, src.ErrSyncLocked) || errors.Is(err, src.ErrSyncNotSignedIn) {
		return nil, syncRPCError(err)
	}
	return s.lockedSyncStatus(), nil
}

func hSyncSetEnabled(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	return s.statusResult(s.syncer.SetEnabled(in.Enabled))
}

// changeSyncPassword moves the APM Sync account to a new master password
// before the vault is re-encrypted with it. It runs with s.mu held and lets
// go of it while it waits on the network. Without an account it does
// nothing.
func (s *desktopServer) changeSyncPassword(next string) error {
	st := src.SyncConfigCopy(s.vault)
	if st == nil {
		return nil
	}
	vault := s.vault
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	upd, err := s.syncer.ChangeSyncPassword(ctx, *st, next)
	cancel()
	s.mu.Lock()
	if err != nil {
		return rpcErr("sync_password", "APM Sync could not change the account's password, so the master password was not changed: "+syncRPCError(err).Error())
	}
	if s.vault != vault {
		return rpcErr("locked", "The vault was locked while the password was changing. Unlock it and try again.")
	}
	src.AdoptSyncState(s.vault, upd)
	return nil
}
