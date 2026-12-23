package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaravmaloo/apm/internal/syncfake"
	src "github.com/aaravmaloo/apm/src"
)

func TestDesktopSyncCloudOnlyLifecycleAndCancel(t *testing.T) {
	dir := syncTestEnv(t)
	_ = syncfake.New(t)

	const pass = "Correct-Horse-Battery-42!"
	const email = "cloudonly@example.com"

	// 1. Create a local vault with one item.
	dirA := filepath.Join(dir, "a")
	sA, logA := newSyncDesktop(t, dirA)
	mustRPC(t, sA, "vault.setup", map[string]any{"password": pass, "name": "Cloud Vault"})
	mustRPC(t, sA, "item.add", map[string]any{
		"type":  "password",
		"space": "default",
		"f":     map[string]any{"account": "GitHub", "username": "octocat", "password": "secret-password-1"},
	})
	if !src.VaultExists(sA.vaultPath) {
		t.Fatal("expected local vault.dat before cloud signup")
	}

	// 2. Initiate cloud sync with cloudOnly=true -> syncs, writes cloud.json, removes local vault.dat.
	st := asStatus(t, mustRPC(t, sA, "account.signUp", map[string]any{"email": email, "cloudOnly": true}))
	if !st.SignedIn || !st.CloudOnly {
		t.Fatalf("expected signedIn + cloudOnly, got %+v", st)
	}
	if src.VaultExists(sA.vaultPath) {
		t.Fatal("expected local vault.dat to be removed in cloud-only mode")
	}
	ptr, ok := src.LoadCloudPointer(sA.vaultPath)
	if !ok || ptr.Email != email {
		t.Fatalf("expected cloud.json pointer for %s, got %+v (ok=%v)", email, ptr, ok)
	}

	// 3. Lock and check vault.status -> exists=true, cloudOnly=true, still no local vault.dat.
	mustRPC(t, sA, "vault.lock", map[string]any{})
	status := mustRPC(t, sA, "vault.status", map[string]any{}).(map[string]any)
	if status["exists"] != true || status["cloudOnly"] != true || status["cloudEmail"] != email {
		t.Fatalf("unexpected locked cloud-only status: %+v", status)
	}
	sA.mu.Lock()
	bridgeExists := sA.bridgeStatusView()["exists"]
	sA.mu.Unlock()
	if bridgeExists != true {
		t.Fatal("extension bridge status must report a cloud-only vault as existing")
	}

	// 4. Unlock from cloud with master password -> item pulled into memory, still no local vault.dat.
	mustRPC(t, sA, "vault.unlock", map[string]any{"password": pass})
	if src.VaultExists(sA.vaultPath) {
		t.Fatal("cloud-only unlock must not write local vault.dat")
	}
	sA.mu.Lock()
	if sA.vault == nil || len(sA.vault.Entries) != 1 || sA.vault.Entries[0].Account != "GitHub" {
		sA.mu.Unlock()
		t.Fatalf("expected GitHub item restored from cloud, got %+v", sA.vault)
	}
	sA.mu.Unlock()

	// 5. Add a second device (it is cloud-only too: pointer + offline copy).
	dirB := filepath.Join(dir, "b")
	sB, logB := newSyncDesktop(t, dirB)
	doneB := make(chan error, 1)
	go func() {
		_, err := rpc(t, sB, "account.signInNew", map[string]any{"email": email, "password": pass})
		doneB <- err
	}()
	// Approve device B from device A.
	var devBID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res := mustRPC(t, sA, "devices.list", map[string]any{}).(map[string]any)
		for _, raw := range res["devices"].([]map[string]any) {
			if raw["status"] == src.DeviceStatusPending {
				devBID = raw["id"].(string)
			}
		}
		if devBID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if devBID == "" {
		t.Fatal("device B never appeared as pending")
	}
	mustRPC(t, sA, "devices.approve", map[string]any{"id": devBID})
	if err := <-doneB; err != nil {
		t.Fatalf("device B signInNew failed: %v", err)
	}
	if src.VaultExists(sB.vaultPath) || !src.HasCloudPointer(sB.vaultPath) || !src.HasCloudCache(sB.vaultPath) {
		t.Fatal("expected device B to keep cloud.json and an offline copy, not vault.dat")
	}

	// 6. Delete the account from device A (always wipes other devices):
	//    - Device A gets vault.dat written back and its cloud files removed.
	//    - Device B receives vault.wiped and its offline copy is erased.
	mustRPC(t, sA, "account.delete", map[string]any{})
	if !src.VaultExists(sA.vaultPath) {
		t.Fatal("expected local vault.dat to be restored on the device that cancelled cloud")
	}
	if src.HasCloudPointer(sA.vaultPath) || src.HasCloudCache(sA.vaultPath) {
		t.Fatal("expected cloud.json and the offline copy to be removed after deleting the account")
	}
	data, err := os.ReadFile(sA.vaultPath)
	if err != nil {
		t.Fatalf("read restored vault.dat: %v", err)
	}
	restored, err := src.DecryptVault(data, pass, 1)
	if err != nil || len(restored.Entries) != 1 || restored.Entries[0].Account != "GitHub" {
		t.Fatalf("restored vault.dat did not decrypt cleanly with GitHub item: err=%v, vault=%+v", err, restored)
	}

	// Wait briefly for SSE wipe event on device B.
	wipeDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(wipeDeadline) {
		if logB.has("vault.wiped") && !src.HasCloudCache(sB.vaultPath) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !logB.has("vault.wiped") || src.HasCloudCache(sB.vaultPath) || src.HasCloudPointer(sB.vaultPath) {
		t.Fatalf("expected device B to erase its offline copy (wipedEvent=%v, cache=%v)", logB.has("vault.wiped"), src.HasCloudCache(sB.vaultPath))
	}
	if !logA.has("account.delete.progress") {
		t.Fatal("account.delete should report progress")
	}
}

// pm resolves a cloud-only vault to its offline copy before a command runs.
// The app's server must still get vault.dat, or it takes the copy for a local
// vault, deletes it on sync and rebuilds from the server on the next start.
func TestDesktopServerKeepsVaultPathOnCloudOnlyDevice(t *testing.T) {
	dir := syncTestEnv(t)
	home := filepath.Join(dir, "vault.dat")
	if err := src.SaveCloudPointer(home, &src.CloudPointer{Email: "path@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := src.WriteCloudCache(home, []byte("offline copy")); err != nil {
		t.Fatal(err)
	}
	oldPath, oldHome := vaultPath, homeVaultPath
	t.Cleanup(func() { vaultPath, homeVaultPath = oldPath, oldHome })
	homeVaultPath, vaultPath = home, src.ResolveVaultPath(home)

	s := newDesktopServer(nil)
	if s.vaultPath != home || s.storagePath() != src.CloudCachePath(home) {
		t.Fatalf("vault %s, stored in %s", s.vaultPath, s.storagePath())
	}
}
