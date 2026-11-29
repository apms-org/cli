package apm

import (
	"encoding/json"
	"testing"
	"time"
)

// fullVault has one item in every collection, an item in the Trash, a linked
// authenticator, item history and an extra space.
func fullVault(t *testing.T) *Vault {
	t.Helper()
	v := &Vault{Spaces: []string{"default", "Work"}, Profile: "standard"}
	for _, spec := range ItemTypes {
		f := map[string]any{spec.TitleKey: "My " + spec.ID}
		if spec.Secret != "" {
			f[spec.Secret] = "secret-" + spec.ID
		}
		switch spec.ID {
		case "totp":
			f["secret"] = "JBSWY3DPEHPK3PXP"
			f["domain"] = "example.com"
		case "password":
			f["urls"] = []any{"https://a.example", "https://b.example"}
			f["fields"] = []any{map[string]any{"label": "PIN", "value": "1234", "hidden": true}}
		case "certificate":
			f["expiry"] = "2030-01-02"
		case "contact":
			f["emergency"] = true
		case "recovery":
			f["codes"] = []any{"a1", "b2"}
		}
		if spec.Media {
			f["file"] = map[string]any{"name": spec.ID + ".bin", "data": "aGVsbG8="}
		}
		space := ""
		if spec.ID == "note" {
			space = "Work"
		}
		if _, err := v.AddItem(spec.ID, space, f); err != nil {
			t.Fatalf("add %s: %v", spec.ID, err)
		}
	}
	v.EnsureItemIdentity(time.Now())
	v.Entries[0].Passkeys = []Passkey{{ID: "pk1", RPID: "example.com", UserName: "me", CredentialID: "cred"}}
	ref, _ := v.RefBySyncID(v.Entries[0].ID)
	v.ensureDesktop().Versions = map[string][]ItemVersion{ref.ID: {{F: map[string]any{"account": "Old name", "password": "old"}, TS: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}}
	v.Desktop.Favorites = []string{ref.ID}
	// Trash an API key.
	akRef, _ := v.RefBySyncID(v.APIKeys[0].ID)
	tr, err := v.RemoveItem(akRef.ID)
	if err != nil {
		t.Fatal(err)
	}
	v.Desktop.Trash = []TrashedItem{tr}
	v.stampItemIdentity(time.Now())
	return v
}

func syncedVault() *Vault {
	return &Vault{Spaces: []string{"default"}, Sync: &SyncState{DeviceID: "device-b", Email: "a@b.c", SessionToken: "x"}}
}

func toRemote(v *Vault) []RemoteRecord {
	var out []RemoteRecord
	seq := int64(0)
	for _, p := range v.pendingPushes() {
		seq++
		plain, _ := DecodeRecordPlain(p.Plain)
		out = append(out, RemoteRecord{ID: p.ID, Seq: seq, Deleted: p.Deleted, Plain: plain})
	}
	return out
}

func TestRecordsRoundTripEveryCollection(t *testing.T) {
	a := fullVault(t)
	a.Sync = &SyncState{DeviceID: "device-a", Email: "a@b.c", SessionToken: "x"}
	recs := toRemote(a)
	if len(recs) != len(ItemTypes)+1 {
		t.Fatalf("want %d records (every type and the space list), got %d", len(ItemTypes)+1, len(recs))
	}
	types := map[string]bool{}
	for _, r := range recs {
		if r.ID == SpacesRecordID {
			if r.Plain.Kind != recordKindSpaces || len(r.Plain.Spaces) != 2 {
				t.Fatalf("bad spaces record: %+v", r.Plain)
			}
			continue
		}
		if !uuidV4.MatchString(r.ID) || r.Plain.Kind != recordKindItem || r.Plain.Device != "device-a" || r.Plain.UpdatedAt == "" {
			t.Fatalf("bad item record %s: %+v", r.ID, r.Plain)
		}
		types[r.Plain.Type] = true
	}
	if len(types) != len(ItemTypes) {
		t.Fatalf("not every type was mapped: %v", types)
	}

	b := syncedVault()
	for _, r := range recs {
		if _, err := b.mergeRemoteRecord(r); err != nil {
			t.Fatalf("merge %s: %v", r.ID, err)
		}
	}
	la, lb := a.localSyncRecords(), b.localSyncRecords()
	for id, ra := range la {
		rb, ok := lb[id]
		if !ok {
			t.Fatalf("record %s missing after round trip", id)
		}
		if ra.Hash != rb.Hash {
			ja, _ := json.Marshal(ra.Plain)
			jb, _ := json.Marshal(rb.Plain)
			t.Fatalf("record %s differs after round trip:\n%s\n%s", id, ja, jb)
		}
	}
	// Nothing to push back: b matches what it pulled.
	if p := b.pendingPushes(); len(p) != 0 {
		t.Fatalf("a fresh copy should have nothing to push, got %d", len(p))
	}
	// State that stays on the device did not travel.
	if len(b.Desktop.Favorites) != 0 {
		t.Fatal("favorites must stay on the device")
	}
	// Synced items keep the updatedAt they came with when saved.
	before := b.Entries[0].UpdatedAt
	b.stampItemIdentity(time.Now().Add(time.Hour))
	if b.Entries[0].UpdatedAt != before {
		t.Fatal("a synced item was re-stamped on save")
	}
	if b.Entries[0].Passkeys[0].CredentialID != "cred" || len(b.Desktop.Trash) != 1 || b.totpDomainFor("My totp") != "example.com" {
		t.Fatal("passkeys, trash or authenticator link lost")
	}
	ref, _ := b.RefBySyncID(b.Entries[0].ID)
	if len(b.Desktop.Versions[ref.ID]) != 1 {
		t.Fatal("history lost")
	}
}

func TestMergeRules(t *testing.T) {
	a := fullVault(t)
	a.Sync = &SyncState{DeviceID: "device-a", Email: "a@b.c", SessionToken: "x"}
	b := syncedVault()
	recs := toRemote(a)
	for _, r := range recs {
		_, _ = b.mergeRemoteRecord(r)
	}
	id := b.Entries[0].ID
	seq := b.Sync.record(id).Seq

	remote := func(password string, at time.Time, device string, seq int64) RemoteRecord {
		elem := b.Entries[0]
		elem.Password = password
		elem.UpdatedAt = syncTimestamp(at)
		item, _ := json.Marshal(elem)
		return RemoteRecord{ID: id, Seq: seq, Plain: &SyncRecordPlain{V: 1, Kind: recordKindItem, Type: "password", Item: item, UpdatedAt: syncTimestamp(at), Device: device}}
	}

	// Unchanged locally: the remote copy is taken.
	now := time.Now().UTC()
	if out, _ := b.mergeRemoteRecord(remote("r1", now, "device-a", seq+1)); !out.Applied || out.Conflict || b.Entries[0].Password != "r1" {
		t.Fatalf("remote not taken: %+v %q", out, b.Entries[0].Password)
	}
	// An older or equal seq is ignored.
	if out, _ := b.mergeRemoteRecord(remote("stale", now, "device-a", seq+1)); out.Applied || b.Entries[0].Password != "r1" {
		t.Fatal("a seen seq was applied again")
	}

	// Both changed, remote newer: remote wins, local goes to history.
	b.Entries[0].Password = "local"
	b.Entries[0].UpdatedAt = syncTimestamp(now.Add(time.Second))
	if out, _ := b.mergeRemoteRecord(remote("r2", now.Add(2*time.Second), "device-a", seq+2)); !out.Conflict || b.Entries[0].Password != "r2" {
		t.Fatal("newer remote should win")
	}
	ref, _ := b.RefBySyncID(id)
	hist := b.Desktop.Versions[ref.ID]
	if len(hist) == 0 || hist[0].F["password"] != "local" {
		t.Fatalf("losing local version not in history: %+v", hist)
	}
	if len(b.pendingPushes()) == 0 {
		t.Fatal("the history change should go up")
	}

	// Both changed, local newer: local stays, remote goes to history, and
	// the push is based on the remote seq.
	b.Entries[0].Password = "local2"
	b.Entries[0].UpdatedAt = syncTimestamp(now.Add(10 * time.Second))
	if out, _ := b.mergeRemoteRecord(remote("r3", now.Add(5*time.Second), "device-a", seq+3)); !out.Conflict || b.Entries[0].Password != "local2" {
		t.Fatal("newer local should win")
	}
	ref, _ = b.RefBySyncID(id)
	if b.Desktop.Versions[ref.ID][0].F["password"] != "r3" {
		t.Fatal("losing remote version not in history")
	}
	found := false
	for _, p := range b.pendingPushes() {
		if p.ID == id {
			found = p.BaseSeq == seq+3
		}
	}
	if !found {
		t.Fatal("winning local version should be pushed on the remote seq")
	}

	// A tie goes to the higher device id.
	tie := now.Add(20 * time.Second)
	b.Entries[0].Password = "local-tie"
	b.Entries[0].UpdatedAt = syncTimestamp(tie)
	_, _ = b.mergeRemoteRecord(remote("remote-tie", tie, "device-z", seq+4))
	if b.Entries[0].Password != "remote-tie" {
		t.Fatal("tie should go to the higher device id (device-z > device-b)")
	}

	// A remote tombstone deletes an unchanged item and leaves a tombstone.
	b.Sync.setRecord(id, SyncRecordState{Seq: seq + 4, Hash: b.localSyncRecords()[id].Hash})
	if out, _ := b.mergeRemoteRecord(RemoteRecord{ID: id, Seq: seq + 5, Deleted: true, UpdatedAt: time.Now()}); !out.Applied {
		t.Fatal("tombstone not applied")
	}
	if _, ok := b.findItemSlot(id); ok {
		t.Fatal("item not deleted")
	}
	if _, ok := b.tombstone(id); !ok {
		t.Fatal("no local tombstone")
	}
	for _, p := range b.pendingPushes() {
		if p.ID == id {
			t.Fatal("an applied remote delete must not be pushed back")
		}
	}

	// A type from a newer client is left alone, and never pushed as deleted.
	if _, err := b.mergeRemoteRecord(RemoteRecord{ID: "future", Seq: seq + 6, Plain: &SyncRecordPlain{V: 1, Kind: recordKindItem, Type: "hologram", Item: json.RawMessage(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range b.pendingPushes() {
		if p.ID == "future" {
			t.Fatal("unknown records must not be pushed")
		}
	}
}

func TestSpacesConflictKeepsBoth(t *testing.T) {
	b := syncedVault()
	b.Spaces = []string{"default", "Home"}
	b.SpacesUpdatedAt = syncTimestamp(time.Now())
	b.Sync.setRecord(SpacesRecordID, SyncRecordState{Seq: 1, Hash: "old"})
	_, err := b.mergeRemoteRecord(RemoteRecord{ID: SpacesRecordID, Seq: 2, Plain: &SyncRecordPlain{V: 1, Kind: recordKindSpaces, Spaces: []string{"default", "Work"}, UpdatedAt: syncTimestamp(time.Now().Add(time.Minute))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Spaces) != 3 {
		t.Fatalf("both sides' spaces should be kept: %v", b.Spaces)
	}
}

func TestLinkPayload(t *testing.T) {
	p := LinkPayload(" Me@Example.com ", "ABCD1234")
	if p != "apm-link:1:bWVAZXhhbXBsZS5jb20:ABCD1234" {
		t.Fatalf("payload = %s", p)
	}
	email, code, err := ParseLinkPayload(p)
	if err != nil || email != "me@example.com" || code != "ABCD1234" {
		t.Fatalf("parse = %q %q %v", email, code, err)
	}
	if _, code, _ := ParseLinkPayload("  XYZ  "); code != "XYZ" {
		t.Fatal("a bare code should parse")
	}
	if _, _, err := ParseLinkPayload("apm-link:2:abc:def"); err == nil {
		t.Fatal("a newer payload should be refused")
	}
}
