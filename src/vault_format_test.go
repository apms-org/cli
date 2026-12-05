package apm

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const formatTestPassword = "ValidPass123!"

// linkedTOTPVault holds a login and its standalone code, which decrypt-time
// repair would normally fold together.
func linkedTOTPVault(t *testing.T) *Vault {
	t.Helper()
	v := &Vault{Profile: "standard", Spaces: []string{"default"}}
	if err := v.AddEntry("github", "alice", "s3cret"); err != nil {
		t.Fatal(err)
	}
	if err := v.AddTOTPEntry("github", testTOTP); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNewerVaultIsNotSavedOrRepaired(t *testing.T) {
	v := linkedTOTPVault(t)
	v.FormatRevision = VaultFormatRevision + 1
	// Seal it the way a newer engine would, bypassing this engine's guard.
	data, err := encryptVaultPayload(v, formatTestPassword)
	if err != nil {
		t.Fatal(err)
	}

	out, err := DecryptVault(data, formatTestPassword, 1)
	if err != nil {
		t.Fatalf("a newer vault must still open: %v", err)
	}
	if !out.IsNewerFormat() || out.FormatRevision != VaultFormatRevision+1 {
		t.Fatalf("expected a newer vault, got revision %d", out.FormatRevision)
	}
	if out.NeedsRepair {
		t.Fatal("a newer vault must not be flagged for repair")
	}
	if len(out.TOTPEntries) != 1 || out.Entries[0].TOTP != "" {
		t.Fatal("decrypt-time repair must not modify a newer vault")
	}

	if _, err := EncryptVault(out, formatTestPassword); !errors.Is(err, ErrVaultNewer) {
		t.Fatalf("expected ErrVaultNewer, got %v", err)
	}
	if out.FormatRevision != VaultFormatRevision+1 {
		t.Fatal("a refused save must not restamp the revision")
	}

	// Callers that drop the EncryptVault error must not truncate the file.
	path := filepath.Join(t.TempDir(), "vault.dat")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	enc, _ := EncryptVault(out, formatTestPassword)
	if err := SaveVault(path, enc); err == nil {
		t.Fatal("saving an empty vault should fail")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatal("vault file changed after a refused save")
	}
}

func TestOlderVaultSavesAndIsStamped(t *testing.T) {
	v := linkedTOTPVault(t)
	if v.FormatRevision != 0 {
		t.Fatalf("new vault should start unrevisioned, got %d", v.FormatRevision)
	}
	data, err := EncryptVault(v, formatTestPassword)
	if err != nil {
		t.Fatalf("an older vault must save: %v", err)
	}
	// Without an APM Sync account the vault keeps the pre-sync revision.
	if v.FormatRevision != vaultRevisionWithoutSync {
		t.Fatalf("save should stamp revision %d, got %d", vaultRevisionWithoutSync, v.FormatRevision)
	}
	out, err := DecryptVault(data, formatTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	if out.FormatRevision != vaultRevisionWithoutSync || out.IsNewerFormat() {
		t.Fatalf("stamped revision not stored in the payload: %d", out.FormatRevision)
	}
	if !out.NeedsRepair || out.Entries[0].TOTP != testTOTP {
		t.Fatal("repair should still run on a vault this engine can write")
	}
	if _, err := EncryptVault(out, formatTestPassword); err != nil {
		t.Fatalf("a current vault must save again: %v", err)
	}
}

func TestSyncVaultIsStampedWithSyncRevision(t *testing.T) {
	v := linkedTOTPVault(t)
	v.Sync = &SyncState{DeviceID: NewItemID(), Email: "a@example.com", SessionToken: "t"}
	data, err := EncryptVault(v, formatTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if v.FormatRevision != vaultRevisionWithSync {
		t.Fatalf("a vault with a sync account should be stamped %d, got %d", vaultRevisionWithSync, v.FormatRevision)
	}
	out, err := DecryptVault(data, formatTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	// An engine that only knows revision 2 opens it read-only.
	if out.FormatRevision <= vaultRevisionWithoutSync {
		t.Fatalf("older engines must see a newer vault, got %d", out.FormatRevision)
	}
	out.Sync = nil
	if _, err := EncryptVault(out, formatTestPassword); err != nil || out.FormatRevision != vaultRevisionWithoutSync {
		t.Fatalf("signing out should drop back to revision %d, got %d (%v)", vaultRevisionWithoutSync, out.FormatRevision, err)
	}
}

func TestIdentityVaultIsStampedWithIdentityRevision(t *testing.T) {
	v := linkedTOTPVault(t)
	if _, err := v.AddItem("identity", "", map[string]any{"name": "Home", "city": "London"}); err != nil {
		t.Fatal(err)
	}
	data, err := EncryptVault(v, formatTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if v.FormatRevision != vaultRevisionWithIdentities {
		t.Fatalf("a vault with an identity should be stamped %d, got %d", vaultRevisionWithIdentities, v.FormatRevision)
	}
	out, err := DecryptVault(data, formatTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	// An engine that only knows the sync revision opens it read-only, so it
	// cannot save the vault and drop the identity.
	if out.FormatRevision <= vaultRevisionWithSync {
		t.Fatalf("older engines must see a newer vault, got %d", out.FormatRevision)
	}
	if len(out.Identities) != 1 || out.Identities[0].City != "London" {
		t.Fatalf("identity not kept: %+v", out.Identities)
	}
	ref, ok := out.FindItem(ItemID("identity", "", "Home"))
	if !ok {
		t.Fatal("identity not found by id")
	}
	if _, err := out.RemoveItem(ref.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptVault(out, formatTestPassword); err != nil || out.FormatRevision != vaultRevisionWithoutSync {
		t.Fatalf("removing the last identity should drop back to revision %d, got %d (%v)", vaultRevisionWithoutSync, out.FormatRevision, err)
	}
}
