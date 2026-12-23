package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aaravmaloo/apm/internal/syncfake"
	src "github.com/aaravmaloo/apm/src"
)

func syncTestEnv(t *testing.T) string {
	dir := t.TempDir()
	t.Chdir(dir)
	for k, v := range map[string]string{"HOME": dir, "APM_STATE_DIR": dir, "APM_SESSION_ID": "", "APM_EPHEMERAL_ID": "", "APM_DESKTOP_NO_TOUCHID": "1", "APM_ICONS_OFFLINE": "1"} {
		t.Setenv(k, v)
	}
	prev := vaultPath
	t.Cleanup(func() { vaultPath = prev })
	return dir
}

type eventLog struct {
	mu     sync.Mutex
	events []string
	data   []any
}

func (l *eventLog) add(name string, data any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, name)
	l.data = append(l.data, data)
}

func (l *eventLog) has(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.events {
		if e == name {
			return true
		}
	}
	return false
}

// newSyncDesktop makes a desktop server for a vault in its own folder.
func newSyncDesktop(t *testing.T, dir string) (*desktopServer, *eventLog) {
	t.Helper()
	_ = os.MkdirAll(dir, 0700)
	vaultPath = filepath.Join(dir, "vault.dat")
	s := newDesktopServer(nil)
	log := &eventLog{}
	s.sink = log.add
	t.Cleanup(func() {
		s.mu.Lock()
		s.dropKey()
		s.mu.Unlock()
	})
	return s, log
}

func rpc(t *testing.T, s *desktopServer, method string, params any) (any, error) {
	t.Helper()
	m, ok := desktopMethods[method]
	if !ok {
		t.Fatalf("no RPC method %s", method)
	}
	p, _ := json.Marshal(params)
	if m.long {
		return m.fn(s, p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.fn(s, p)
}

func mustRPC(t *testing.T, s *desktopServer, method string, params any) any {
	t.Helper()
	res, err := rpc(t, s, method, params)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return res
}

func asStatus(t *testing.T, v any) src.SyncStatus {
	t.Helper()
	b, _ := json.Marshal(v)
	var st src.SyncStatus
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestDesktopSyncOffByDefault(t *testing.T) {
	dir := syncTestEnv(t)
	fake := syncfake.New(t)
	s, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": "ValidPass123!x"})
	mustRPC(t, s, "item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "password": "pw"}})
	st := asStatus(t, mustRPC(t, s, "account.status", nil))
	if st.SignedIn || st.Sync.State != src.SyncStateOff || st.Sync.Enabled || st.Server != src.DefaultSyncURL && st.Server != fake.URL {
		t.Fatalf("no account: %+v", st)
	}
	time.Sleep(200 * time.Millisecond)
	if n := fake.Calls(); n != 0 {
		t.Fatalf("without an account the app made %d network calls", n)
	}
	if _, err := rpc(t, s, "sync.now", nil); rpcCode(err) != "not_signed_in" {
		t.Fatalf("sync.now without an account: %v", err)
	}
	if src.SyncMarkerOn() {
		t.Fatal("no sync marker without an account")
	}
}

func TestDesktopSyncFlow(t *testing.T) {
	dir := syncTestEnv(t)
	syncfake.New(t)
	const email = "owner@example.com"
	const pw = "ValidPass123!sync"

	// Device A: a vault, then sign-up.
	a, aLog := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, a, "vault.setup", map[string]any{"password": pw})
	mustRPC(t, a, "item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "password": "gh"}})
	st := asStatus(t, mustRPC(t, a, "account.signUp", map[string]any{"email": email}))
	if !st.SignedIn || st.Device == nil || st.Device.Status != "approved" || !st.Sync.Enabled {
		t.Fatalf("after sign-up: %+v", st)
	}
	if !aLog.has("account.changed") {
		t.Fatal("account.changed not emitted")
	}
	st = asStatus(t, mustRPC(t, a, "sync.now", nil))
	// Sign-up also starts a background cycle, which may still be running.
	for end := time.Now().Add(10 * time.Second); st.Sync.State == src.SyncStateSyncing && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
		st = asStatus(t, mustRPC(t, a, "account.status", nil))
	}
	if st.Sync.State != src.SyncStateIdle || st.Sync.LastSync == 0 {
		t.Fatalf("after sync.now: %+v", st.Sync)
	}
	link := mustRPC(t, a, "link.create", nil).(map[string]any)
	payload, _ := link["payload"].(string)
	if !strings.HasPrefix(payload, "apm-link:1:") || link["code"] == "" || link["expiresAt"] == nil {
		t.Fatalf("link.create: %+v", link)
	}

	// Device B: Welcome sign-in on a device with no vault. It blocks until
	// approved; a link code approves it.
	b, bLog := newSyncDesktop(t, filepath.Join(dir, "b"))
	type result struct {
		res any
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := rpc(t, b, "account.signInNew", map[string]any{"email": email, "password": pw})
		done <- result{res, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := asStatus(t, mustRPC(t, b, "account.status", nil))
		if st.Device != nil && st.Device.Status == "pending" {
			if len(st.Device.Words) != 4 {
				t.Fatalf("pending device needs 4 words: %+v", st.Device)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("signInNew never reached pending")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if src.VaultExists(filepath.Join(dir, "b", "vault.dat")) || src.HasCloudCache(filepath.Join(dir, "b", "vault.dat")) {
		t.Fatal("the vault must not be written before approval")
	}
	devs := mustRPC(t, a, "devices.list", nil).(map[string]any)["devices"].([]map[string]any)
	if len(devs) != 2 {
		t.Fatalf("devices.list: %+v", devs)
	}
	for _, d := range devs {
		if _, err := time.Parse(time.RFC3339, d["createdAt"].(string)); err != nil {
			t.Fatalf("createdAt is not RFC 3339: %v", d["createdAt"])
		}
	}
	mustRPC(t, b, "link.redeem", map[string]any{"payload": payload})
	var r result
	select {
	case r = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("signInNew did not finish after approval")
	}
	if r.err != nil {
		t.Fatalf("signInNew: %v", r.err)
	}
	st = asStatus(t, r.res)
	if st.Device.Status != "approved" || !st.SignedIn {
		t.Fatalf("signInNew result: %+v", st)
	}
	b.mu.Lock()
	unlocked := b.unlocked()
	found := false
	if unlocked {
		for _, e := range b.vault.Entries {
			found = found || e.Account == "GitHub"
		}
	}
	b.mu.Unlock()
	// Every account is cloud-only: B keeps cloud.json and the offline copy.
	bPath := filepath.Join(dir, "b", "vault.dat")
	if !unlocked || !found || src.VaultExists(bPath) || !src.HasCloudPointer(bPath) || !src.HasCloudCache(bPath) {
		t.Fatalf("B should be unlocked with A's items in its offline copy: unlocked=%v found=%v", unlocked, found)
	}
	if !bLog.has("account.changed") {
		t.Fatal("signInNew should emit account.changed")
	}

	// Approving a device twice, or one that's gone, is not_found for deny.
	if _, err := rpc(t, a, "devices.deny", map[string]any{"id": st.Device.ID}); rpcCode(err) != "not_found" {
		t.Fatalf("deny of an approved device: %v", err)
	}

	// A third device cancels Welcome sign-in: nothing is left behind.
	c, _ := newSyncDesktop(t, filepath.Join(dir, "c"))
	done = make(chan result, 1)
	go func() {
		res, err := rpc(t, c, "account.signInNew", map[string]any{"email": email, "password": pw})
		done <- result{res, err}
	}()
	for i := 0; i < 200; i++ {
		if st := asStatus(t, mustRPC(t, c, "account.status", nil)); st.Device != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mustRPC(t, c, "account.signOut", nil)
	select {
	case r = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("signOut did not cancel signInNew")
	}
	if cPath := filepath.Join(dir, "c", "vault.dat"); r.err == nil || src.VaultExists(cPath) || src.HasCloudPointer(cPath) || src.HasCloudCache(cPath) {
		t.Fatalf("cancelled signInNew should fail and leave no vault: %v", r.err)
	}

	// A vault with another master password can't join: wrong_password.
	d, _ := newSyncDesktop(t, filepath.Join(dir, "d"))
	mustRPC(t, d, "vault.setup", map[string]any{"password": "OtherPass123!x"})
	if _, err := rpc(t, d, "account.signIn", map[string]any{"email": email}); rpcCode(err) != "wrong_password" {
		t.Fatalf("sign-in with another master password: %v", err)
	}

	// Sign-out on a cloud-only device erases its offline copy; the vault
	// stays in APM Sync (B still has it).
	aPath := filepath.Join(dir, "a", "vault.dat")
	if src.VaultExists(aPath) || !src.HasCloudCache(aPath) {
		t.Fatal("A should have moved to cloud-only after its first sync")
	}
	st = asStatus(t, mustRPC(t, a, "account.signOut", nil))
	if st.SignedIn {
		t.Fatal("still signed in after signOut")
	}
	a.mu.Lock()
	aUnlocked := a.unlocked()
	a.mu.Unlock()
	if aUnlocked || src.HasCloudPointer(aPath) || src.HasCloudCache(aPath) || src.VaultExists(aPath) {
		t.Fatal("signOut on a cloud-only device must lock and erase its copy")
	}
}

func TestDesktopChangePasswordUpdatesAccount(t *testing.T) {
	dir := syncTestEnv(t)
	syncfake.New(t)
	const email = "pw@example.com"
	const pw = "ValidPass123!first"
	const next = "ValidPass123!second"
	a, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, a, "vault.setup", map[string]any{"password": pw})
	mustRPC(t, a, "account.signUp", map[string]any{"email": email})
	mustRPC(t, a, "security.changePassword", map[string]any{"current": pw, "next": next})

	// The account now opens with the new password only.
	b, _ := newSyncDesktop(t, filepath.Join(dir, "b"))
	mustRPC(t, b, "vault.setup", map[string]any{"password": pw})
	if _, err := rpc(t, b, "account.signIn", map[string]any{"email": email}); rpcCode(err) != "wrong_password" {
		t.Fatalf("old password should not sign in: %v", err)
	}
	c, _ := newSyncDesktop(t, filepath.Join(dir, "c"))
	mustRPC(t, c, "vault.setup", map[string]any{"password": next})
	st := asStatus(t, mustRPC(t, c, "account.signIn", map[string]any{"email": email}))
	if st.Device.Status != "pending" {
		t.Fatalf("new password should sign in (pending): %+v", st)
	}
}

func TestDesktopUpdateProfile(t *testing.T) {
	dir := syncTestEnv(t)
	syncfake.New(t)
	a, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, a, "vault.setup", map[string]any{"password": "ValidPass123!face"})
	mustRPC(t, a, "account.signUp", map[string]any{"email": "face@example.com"})
	img := "data:image/webp;base64,UklGRg=="
	st := asStatus(t, mustRPC(t, a, "account.updateProfile", map[string]any{"name": " Aarav ", "image": img}))
	if st.Profile == nil || st.Profile.Name != "Aarav" || st.Profile.Image == nil || *st.Profile.Image != img {
		t.Fatalf("after update: %+v", st.Profile)
	}
	// A missing key is left as it is; image null removes the picture.
	st = asStatus(t, mustRPC(t, a, "account.updateProfile", map[string]any{"image": nil}))
	if st.Profile.Name != "Aarav" || st.Profile.Image != nil {
		t.Fatalf("after removing the picture: %+v", st.Profile)
	}
	raw := mustRPC(t, a, "account.status", nil)
	b, _ := json.Marshal(raw)
	if !strings.Contains(string(b), `"profile":{"name":"Aarav","image":null}`) {
		t.Fatalf("profile shape: %s", b)
	}
	for _, bad := range []map[string]any{{"name": ""}, {"image": "data:image/gif;base64,AA=="}, {"image": 5}} {
		if _, err := rpc(t, a, "account.updateProfile", bad); rpcCode(err) != "invalid" {
			t.Fatalf("%v should be invalid, got %v", bad, err)
		}
	}
}

func TestDesktopSignInNewBesideExistingVault(t *testing.T) {
	dir := syncTestEnv(t)
	syncfake.New(t)
	const email = "beside@example.com"
	const pw = "ValidPass123!beside"

	// The account, from device A.
	a, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, a, "vault.setup", map[string]any{"password": pw})
	mustRPC(t, a, "item.add", map[string]any{"type": "note", "f": map[string]any{"name": "From A", "content": "x"}})
	mustRPC(t, a, "account.signUp", map[string]any{"email": email})
	mustRPC(t, a, "sync.now", nil)

	// Device B already has its own "Personal vault" (another password).
	bDir := filepath.Join(dir, "b")
	b, _ := newSyncDesktop(t, bDir)
	mustRPC(t, b, "vault.setup", map[string]any{"password": "OtherPass123!mine"})
	mustRPC(t, b, "vault.lock", nil)
	personal := filepath.Join(bDir, "vault.dat")
	before, _ := os.ReadFile(personal)

	// An explicit path that exists is refused, before any network call.
	if _, err := rpc(t, b, "account.signInNew", map[string]any{"email": email, "password": pw, "path": personal}); rpcCode(err) != "vault_exists" {
		t.Fatalf("an existing path must be refused: %v", err)
	}
	if _, err := rpc(t, b, "account.signInNew", map[string]any{"email": email, "password": pw, "path": "relative.dat"}); rpcCode(err) != "invalid" {
		t.Fatalf("a relative path must be refused: %v", err)
	}

	// Cancelling puts the app back on the personal vault.
	done := make(chan error, 1)
	go func() {
		_, err := rpc(t, b, "account.signInNew", map[string]any{"email": email, "password": pw})
		done <- err
	}()
	for i := 0; i < 200; i++ {
		if st := asStatus(t, mustRPC(t, b, "account.status", nil)); st.Device != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	b.mu.Lock()
	during := b.vaultPath
	b.mu.Unlock()
	if during != filepath.Join(bDir, "vault-2.dat") {
		t.Fatalf("signInNew should work on a new file next to the vault, got %s", during)
	}
	mustRPC(t, b, "account.signOut", nil)
	if err := <-done; err == nil {
		t.Fatal("cancelled signInNew should fail")
	}
	b.mu.Lock()
	after := b.vaultPath
	b.mu.Unlock()
	if after != personal || src.VaultExists(during) || src.HasCloudPointer(during) {
		t.Fatalf("cancel should go back to %s and leave nothing: now %s", personal, after)
	}

	// Signing in for real, approved with a link code.
	link := mustRPC(t, a, "link.create", nil).(map[string]any)
	type result struct {
		res any
		err error
	}
	got := make(chan result, 1)
	go func() {
		res, err := rpc(t, b, "account.signInNew", map[string]any{"email": email, "password": pw})
		got <- result{res, err}
	}()
	for i := 0; i < 400; i++ {
		if st := asStatus(t, mustRPC(t, b, "account.status", nil)); st.Device != nil && st.Device.Status == "pending" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mustRPC(t, b, "link.redeem", map[string]any{"payload": link["payload"]})
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	res := r.res.(map[string]any)
	if res["path"] != filepath.Join(bDir, "vault-2.dat") {
		t.Fatalf("result path = %v", res["path"])
	}
	if now, _ := os.ReadFile(personal); string(now) != string(before) {
		t.Fatal("the personal vault must never be touched")
	}
	if !src.HasCloudCache(filepath.Join(bDir, "vault-2.dat")) || src.HasCloudCache(personal) {
		t.Fatal("the new vault's offline copy was not written beside it")
	}

	// The app's own flow: it switches the backend to the new file first,
	// then passes that same (still empty) path.
	d, _ := newSyncDesktop(t, filepath.Join(dir, "d"))
	own := filepath.Join(dir, "d", "apm-sync-vault.dat")
	d.mu.Lock()
	d.setVaultPath(own)
	d.mu.Unlock()
	link = mustRPC(t, a, "link.create", nil).(map[string]any)
	go func() {
		res, err := rpc(t, d, "account.signInNew", map[string]any{"email": email, "password": pw, "path": own})
		got <- result{res, err}
	}()
	for i := 0; i < 400; i++ {
		if st := asStatus(t, mustRPC(t, d, "account.status", nil)); st.Device != nil && st.Device.Status == "pending" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mustRPC(t, d, "link.redeem", map[string]any{"payload": link["payload"]})
	if r = <-got; r.err != nil || r.res.(map[string]any)["path"] != own || !src.HasCloudPointer(own) {
		t.Fatalf("path = current, empty path: %v %v", r.err, r.res)
	}
	// And now that it exists, the same call is refused.
	if _, err := rpc(t, d, "account.signInNew", map[string]any{"email": email, "password": pw, "path": own}); rpcCode(err) != "vault_exists" {
		t.Fatalf("an existing vault at path must be refused: %v", err)
	}

	// An explicit new path is used as given.
	c, _ := newSyncDesktop(t, filepath.Join(dir, "c"))
	mustRPC(t, c, "vault.setup", map[string]any{"password": "OtherPass123!c"})
	chosen := filepath.Join(dir, "elsewhere", "work.dat")
	link = mustRPC(t, a, "link.create", nil).(map[string]any)
	go func() {
		res, err := rpc(t, c, "account.signInNew", map[string]any{"email": email, "password": pw, "path": chosen})
		got <- result{res, err}
	}()
	for i := 0; i < 400; i++ {
		if st := asStatus(t, mustRPC(t, c, "account.status", nil)); st.Device != nil && st.Device.Status == "pending" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mustRPC(t, c, "link.redeem", map[string]any{"payload": link["payload"]})
	if r = <-got; r.err != nil || r.res.(map[string]any)["path"] != chosen || !src.HasCloudCache(chosen) {
		t.Fatalf("explicit path: %v %v", r.err, r.res)
	}
}

func TestDesktopRecoveryPasskeyCancel(t *testing.T) {
	dir := syncTestEnv(t)
	opened := make(chan string, 1)
	prev := src.OpenPasskeyPage
	src.OpenPasskeyPage = func(url string) error { opened <- url; return nil }
	t.Cleanup(func() { src.OpenPasskeyPage = prev })

	s, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": "ValidPass123!pk"})
	if res := mustRPC(t, s, "recovery.passkeyCancel", nil).(map[string]any); res["cancelled"] != false {
		t.Fatalf("nothing to cancel: %v", res)
	}
	done := make(chan error, 1)
	go func() {
		_, err := rpc(t, s, "recovery.passkey.register", nil)
		done <- err
	}()
	var url string
	select {
	case url = <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("the passkey page was never opened")
	}
	if resp, err := http.Get(url); err != nil {
		t.Fatalf("the passkey page should be up: %v", err)
	} else {
		resp.Body.Close()
	}
	if _, err := rpc(t, s, "recovery.passkey.register", nil); rpcCode(err) != "busy" {
		t.Fatalf("a second setup while one waits should be busy: %v", err)
	}
	if res := mustRPC(t, s, "recovery.passkey.cancel", nil).(map[string]any); res["cancelled"] != true {
		t.Fatalf("cancel: %v", res)
	}
	select {
	case err := <-done:
		if rpcCode(err) != "cancelled" {
			t.Fatalf("the waiting call should return cancelled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting call did not return")
	}
	client := &http.Client{Timeout: time.Second}
	if resp, err := client.Get(url); err == nil {
		resp.Body.Close()
		t.Fatal("the local page should be closed after cancel")
	}
	s.mu.Lock()
	enabled := s.vault.RecoveryPasskeyEnabled
	s.mu.Unlock()
	if enabled {
		t.Fatal("a cancelled setup must not enable the passkey")
	}
}
