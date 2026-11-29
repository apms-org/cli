package apm

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"
)

const identityTestPassword = "identity-test-password-1"

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func identityRoundTrip(t *testing.T, v *Vault) *Vault {
	t.Helper()
	data, err := EncryptVault(v, identityTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecryptVault(data, identityTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// legacyVaultBytes writes a vault the way pm did before item ids existed.
func legacyVaultBytes(t *testing.T) []byte {
	t.Helper()
	v := &Vault{Spaces: []string{"default"}, Profile: "standard"}
	v.Entries = []Entry{{Account: "GitHub", Username: "me", Password: "pw1"}}
	v.SecureNotes = []SecureNoteEntry{{Name: "Note", Content: "hello"}}
	v.WiFiCredentials = []WiFiEntry{{SSID: "Home", Password: "wifi"}}
	v.Desktop = &DesktopState{Trash: []TrashedItem{{ID: "t1", Type: "token", Title: "Old", Data: json.RawMessage(`{"name":"Old","token":"x","type":"pat"}`)}}}
	// Seal without the identity pass, as an older engine would.
	v.FormatRevision = 2
	data, err := encryptVaultPayload(v, identityTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestIdentityMigrationOnOpen(t *testing.T) {
	v, err := DecryptVault(legacyVaultBytes(t), identityTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	slots := v.itemSlots()
	if len(slots) != 4 {
		t.Fatalf("expected 4 items (3 live, 1 trashed), got %d", len(slots))
	}
	for _, s := range slots {
		if !uuidV4.MatchString(s.ID()) {
			t.Fatalf("item %s got id %q, want a UUID v4", s.Spec.ID, s.ID())
		}
		if seen[s.ID()] {
			t.Fatalf("duplicate id %s", s.ID())
		}
		seen[s.ID()] = true
		if _, err := time.Parse(time.RFC3339Nano, s.UpdatedAt()); err != nil {
			t.Fatalf("item %s has no updatedAt: %q", s.Spec.ID, s.UpdatedAt())
		}
	}
	// The ids are kept once saved.
	out := identityRoundTrip(t, v)
	for _, s := range out.itemSlots() {
		if !seen[s.ID()] {
			t.Fatalf("id %s changed across a save", s.ID())
		}
	}
}

func TestIdentityDuplicateIDsAreSplit(t *testing.T) {
	v := &Vault{}
	v.Entries = []Entry{{Account: "a", ID: "SAME"}, {Account: "b", ID: "same"}}
	v.EnsureItemIdentity(time.Now())
	if v.Entries[0].ID != "same" || v.Entries[1].ID == "same" || v.Entries[1].ID == "" {
		t.Fatalf("ids not normalised and split: %q %q", v.Entries[0].ID, v.Entries[1].ID)
	}
}

func TestIdentityKeptAcrossEditAndRename(t *testing.T) {
	v, err := DecryptVault(legacyVaultBytes(t), identityTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	v = identityRoundTrip(t, v)
	id := v.Entries[0].ID
	ref, ok := v.RefBySyncID(id)
	if !ok {
		t.Fatal("item not found by sync id")
	}
	// The field map can't overwrite the identity either.
	newRef, _, err := v.UpdateItem(ref.ID, map[string]any{"account": "GitHub (work)", "password": "pw2", "id": "evil", "updatedAt": "x"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if newRef.ID == ref.ID {
		t.Fatal("rename should change the desktop ref id")
	}
	space := "Work"
	if _, _, err := v.UpdateItem(newRef.ID, map[string]any{}, &space); err != nil {
		t.Fatal(err)
	}
	out := identityRoundTrip(t, v)
	if out.Entries[0].ID != id || out.Entries[0].Account != "GitHub (work)" || out.Entries[0].Space != "Work" {
		t.Fatalf("id not kept across edit/rename/move: %+v", out.Entries[0])
	}
	if len(out.Tombstones) != 0 {
		t.Fatalf("an edit must not leave a tombstone: %+v", out.Tombstones)
	}
}

func TestIdentityStampsOnlyChangedItems(t *testing.T) {
	v, err := DecryptVault(legacyVaultBytes(t), identityTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	v = identityRoundTrip(t, v)
	before := map[string]string{}
	for _, s := range v.itemSlots() {
		before[s.ID()] = s.UpdatedAt()
	}
	time.Sleep(2 * time.Millisecond)
	// A save with no changes stamps nothing.
	v = identityRoundTrip(t, v)
	for _, s := range v.itemSlots() {
		if before[s.ID()] != s.UpdatedAt() {
			t.Fatalf("%s re-stamped without a change", s.Spec.ID)
		}
	}
	// Telemetry and history are not content.
	ref, _ := v.RefBySyncID(v.Entries[0].ID)
	v.RecordItemAccess(ref)
	v.SecureNotes[0].Content = "changed"
	time.Sleep(2 * time.Millisecond)
	v = identityRoundTrip(t, v)
	for _, s := range v.itemSlots() {
		changed := before[s.ID()] != s.UpdatedAt()
		if changed != (s.Spec.ID == "note") {
			t.Fatalf("%s: stamped=%v", s.Spec.ID, changed)
		}
		if changed && s.UpdatedAt() <= before[s.ID()] {
			t.Fatalf("updatedAt went backwards: %s -> %s", before[s.ID()], s.UpdatedAt())
		}
	}
}

func TestIdentityTombstonesOnDeleteAndEmptyTrash(t *testing.T) {
	v, err := DecryptVault(legacyVaultBytes(t), identityTestPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	v = identityRoundTrip(t, v)
	wifiID := v.WiFiCredentials[0].ID
	noteID := v.SecureNotes[0].ID
	noteStamp := v.SecureNotes[0].UpdatedAt

	// A plain delete (pm del) leaves a tombstone.
	if !v.DeleteWiFi("Home") {
		t.Fatal("delete failed")
	}
	// Moving to the Trash is an edit, not a delete.
	ref, _ := v.RefBySyncID(noteID)
	tr, err := v.RemoveItem(ref.ID)
	if err != nil {
		t.Fatal(err)
	}
	v.Desktop.Trash = append([]TrashedItem{tr}, v.Desktop.Trash...)
	time.Sleep(2 * time.Millisecond)
	v = identityRoundTrip(t, v)
	if _, ok := v.tombstone(wifiID); !ok {
		t.Fatal("deleted item has no tombstone")
	}
	if _, ok := v.tombstone(noteID); ok {
		t.Fatal("trashing must not leave a tombstone")
	}
	slot, ok := v.findItemSlot(noteID)
	if !ok || !slot.Trash {
		t.Fatal("trashed item lost its id")
	}
	if slot.UpdatedAt() <= noteStamp {
		t.Fatal("moving to the Trash should stamp updatedAt")
	}

	// Restoring keeps the id.
	restored, err := v.RestoreTrashedItem(v.Desktop.Trash[0])
	if err != nil {
		t.Fatal(err)
	}
	if v.ItemSyncID(restored) != noteID {
		t.Fatal("restore changed the id")
	}
	v.Desktop.Trash = v.Desktop.Trash[1:]
	v = identityRoundTrip(t, v)

	// Emptying the Trash is a delete.
	trashedID := v.itemSlots()[len(v.itemSlots())-1].ID()
	v.Desktop.Trash = nil
	v = identityRoundTrip(t, v)
	if _, ok := v.tombstone(trashedID); !ok {
		t.Fatal("emptying the Trash should leave a tombstone")
	}
	if len(v.Tombstones) != 2 {
		t.Fatalf("want 2 tombstones, got %+v", v.Tombstones)
	}
}
