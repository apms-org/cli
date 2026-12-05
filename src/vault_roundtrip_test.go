package apm

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestVaultEncryptDecryptRoundTrip(t *testing.T) {
	masterPassword := "ValidPass123!"
	v := &Vault{
		Profile: "standard",
		Spaces:  []string{"default"},
	}

	if err := v.AddEntry("github", "alice", "s3cret"); err != nil {
		t.Fatalf("AddEntry failed: %v", err)
	}
	if err := v.AddSecureNote("note-1", "hello world"); err != nil {
		t.Fatalf("AddSecureNote failed: %v", err)
	}

	data, err := EncryptVault(v, masterPassword)
	if err != nil {
		t.Fatalf("EncryptVault failed: %v", err)
	}

	profile, version, err := GetVaultParams(data)
	if err != nil {
		t.Fatalf("GetVaultParams failed: %v", err)
	}
	if version != int(CurrentVersion) {
		t.Fatalf("expected version %d, got %d", CurrentVersion, version)
	}
	if profile.Name == "" {
		t.Fatal("expected profile name in vault header")
	}

	roundTrip, err := DecryptVault(data, masterPassword, 1)
	if err != nil {
		t.Fatalf("DecryptVault failed: %v", err)
	}

	entry, ok := roundTrip.GetEntry("github")
	if !ok {
		t.Fatal("expected entry to exist after decryption")
	}
	if entry.Username != "alice" || entry.Password != "s3cret" {
		t.Fatalf("unexpected entry after decryption: %+v", entry)
	}

	results := roundTrip.SearchAll("git")
	if len(results) == 0 {
		t.Fatal("expected search results after decryption")
	}
}

func TestVaultDecryptWrongPasswordFails(t *testing.T) {
	v := &Vault{Profile: "standard"}
	data, err := EncryptVault(v, "ValidPass123!")
	if err != nil {
		t.Fatalf("EncryptVault failed: %v", err)
	}

	if _, err := DecryptVault(data, "WrongPass123!", 1); err == nil {
		t.Fatal("expected decryption failure with wrong password")
	}
}

func TestVaultEncryptDecryptRoundTripXChaCha(t *testing.T) {
	masterPassword := "ValidPass123!"
	profile := NormalizeCryptoProfile(CryptoProfile{
		Name:        "xchacha-test",
		KDF:         "argon2id",
		Cipher:      CipherXChaCha20Poly1305,
		Time:        1,
		Memory:      8 * 1024,
		Parallelism: 1,
		SaltLen:     16,
		NonceLen:    24,
	})

	v := &Vault{
		Profile:              profile.Name,
		CurrentProfileParams: &profile,
		Spaces:               []string{"default"},
	}
	if err := v.AddEntry("mail", "alice", "topsecret"); err != nil {
		t.Fatalf("AddEntry failed: %v", err)
	}

	data, err := EncryptVault(v, masterPassword)
	if err != nil {
		t.Fatalf("EncryptVault failed: %v", err)
	}

	roundTrip, err := DecryptVault(data, masterPassword, 1)
	if err != nil {
		t.Fatalf("DecryptVault failed: %v", err)
	}
	entry, ok := roundTrip.GetEntry("mail")
	if !ok {
		t.Fatal("expected entry to exist after xchacha decryption")
	}
	if entry.Password != "topsecret" {
		t.Fatalf("unexpected password after xchacha decryption: %+v", entry)
	}
	if got := NormalizeCipherName(roundTrip.CurrentProfileParams.Cipher); got != CipherXChaCha20Poly1305 {
		t.Fatalf("expected xchacha cipher, got %q", got)
	}
}

func TestGetVaultParamsDefaultsCipherToAESGCM(t *testing.T) {
	rawProfile := CryptoProfile{
		Name:        "legacy-custom",
		KDF:         "argon2id",
		Time:        3,
		Memory:      64 * 1024,
		Parallelism: 2,
		SaltLen:     16,
		NonceLen:    12,
	}
	encoded, err := json.Marshal(rawProfile)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	data := append([]byte(VaultHeader), byte(CurrentVersion), byte(len(encoded)>>8), byte(len(encoded)))
	data = append(data, encoded...)

	profile, _, err := GetVaultParams(data)
	if err != nil {
		t.Fatalf("GetVaultParams failed: %v", err)
	}
	if profile.Cipher != CipherAESGCM {
		t.Fatalf("expected missing cipher to default to %q, got %q", CipherAESGCM, profile.Cipher)
	}
}

func TestStorageSaveLoadExists(t *testing.T) {
	tempDir := t.TempDir()
	vaultPath := filepath.Join(tempDir, "vault.dat")
	payload := []byte("vault-bytes")

	if VaultExists(vaultPath) {
		t.Fatal("vault should not exist before save")
	}
	if err := SaveVault(vaultPath, payload); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	if !VaultExists(vaultPath) {
		t.Fatal("vault should exist after save")
	}

	loaded, err := LoadVault(vaultPath)
	if err != nil {
		t.Fatalf("LoadVault failed: %v", err)
	}
	if !bytes.Equal(loaded, payload) {
		t.Fatalf("loaded payload mismatch: got=%q want=%q", loaded, payload)
	}
}

func TestVaultSpaceIsolation(t *testing.T) {
	v := &Vault{
		Profile: "standard",
		Spaces:  []string{"default", "work"},
	}

	if err := v.AddEntry("account", "default-user", "default-pass"); err != nil {
		t.Fatalf("AddEntry(default) failed: %v", err)
	}

	v.CurrentSpace = "work"
	if err := v.AddEntry("account", "work-user", "work-pass"); err != nil {
		t.Fatalf("AddEntry(work) failed: %v", err)
	}

	v.CurrentSpace = ""
	eDefault, ok := v.GetEntry("account")
	if !ok || eDefault.Username != "default-user" {
		t.Fatalf("expected default-space entry, got %+v, ok=%v", eDefault, ok)
	}

	v.CurrentSpace = "work"
	eWork, ok := v.GetEntry("account")
	if !ok || eWork.Username != "work-user" {
		t.Fatalf("expected work-space entry, got %+v, ok=%v", eWork, ok)
	}

	if got := len(v.SearchAll("account")); got != 1 {
		t.Fatalf("expected exactly 1 result in active space, got %d", got)
	}
}

// Vaults saved before the old sync settings and the password policy were
// removed still carry their keys. They must open as before and lose those keys on the next save.
func TestVaultWithRetiredKeysOpensAndDropsThem(t *testing.T) {
	retired := []string{"retrieval_key", "cloud_file_id", "cloud_credentials", "cloud_token", "last_cloud_provider",
		"drive_sync_mode", "drive_key_metadata_consent", "github_token", "github_repo", "dropbox_token",
		"dropbox_sync_mode", "dropbox_key_metadata_consent", "dropbox_file_id", "active_policy", "policy"}
	old := []byte(`{"profile":"standard","spaces":["default"],
		"entries":[{"account":"github","username":"alice","password":"s3cret"}],
		"retrieval_key":"k","cloud_file_id":"f","cloud_credentials":"e30=","cloud_token":"e30=",
		"last_cloud_provider":"x","drive_sync_mode":"apm_public","drive_key_metadata_consent":true,
		"github_token":"t","github_repo":"o/r","dropbox_token":"e30=","dropbox_sync_mode":"apm_public",
		"dropbox_key_metadata_consent":true,"dropbox_file_id":"/v.dat",
		"active_policy":{"Name":"corp","PasswordPolicy":{"MinLength":12,"RequireUpper":true}},
		"watchtower":{"settings":{"alerts":false,"profile":1,"policy":"corp","touch_id":false}},
		"desktop":{"name":"Home","policy":"corp","sync_auto":true,"sync_last":{"x":"2025-01-01T00:00:00Z"},"sync_error":{"x":"e"}}}`)
	var v Vault
	if err := json.Unmarshal(old, &v); err != nil {
		t.Fatalf("old vault JSON did not decode: %v", err)
	}
	if e, ok := v.GetEntry("github"); !ok || e.Password != "s3cret" {
		t.Fatalf("entry lost: %+v", e)
	}
	data, err := EncryptVault(&v, "ValidPass123!")
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecryptVault(data, "ValidPass123!", 1)
	if err != nil {
		t.Fatal(err)
	}
	if back.Desktop == nil || back.Desktop.Name != "Home" {
		t.Fatalf("desktop state lost: %+v", back.Desktop)
	}
	out, err := json.Marshal(back)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range append(retired, "sync_auto", "sync_last", "sync_error") {
		if bytes.Contains(out, []byte(`"`+k+`"`)) {
			t.Errorf("saved vault still has %q", k)
		}
	}
}
