package apm

import (
	"reflect"
	"strings"
)

// First-sync de-duplication.
//
// Many vaults were copied between machines (vault.dat, or the old cloud
// sync) before items had ids, so each copy gave the same items different
// ids. On a device's first sync, when it already has items and the account
// already has records, local items are matched to remote records by
// (item type, space, identifier) — the key the old cloud diff used — and a
// match takes the remote record's id. Identical copies are then simply in
// sync; edited copies go through the normal merge. Only one-to-one matches
// count: when several local or several remote items share a key, none of
// them is merged.

// dedupeKey is an item's match key. The identifier is the field the old
// cloud diff keyed on: the title field, except government IDs, which use
// the ID number.
func dedupeKey(spec ItemTypeSpec, elem reflect.Value, space string, trashed bool) string {
	id := ""
	if spec.TelemetryField != "" {
		id = elemString(elem, spec.TelemetryField)
	}
	if id == "" {
		id = elemString(elem, spec.TitleField)
	}
	space = strings.TrimSpace(space)
	if space == "" {
		space = "default"
	}
	state := "live"
	if trashed {
		state = "trash"
	}
	return spec.ID + "\x00" + strings.ToLower(space) + "\x00" + strings.TrimSpace(id) + "\x00" + state
}

// contentHash is a record's hash without its updatedAt, history, device and
// trash time: what the item holds.
func contentHash(id string, p SyncRecordPlain) string {
	p.UpdatedAt, p.Device, p.History = "", "", nil
	if p.Trash != nil {
		p.Trash = &SyncRecordTrash{}
	}
	h, _ := canonicalRemoteHash(RemoteRecord{ID: id, Plain: &p})
	return h
}

// firstSync reports whether this device has never synced anything.
func (v *Vault) firstSync() bool {
	return v.Sync != nil && v.Sync.Cursor == 0 && len(v.Sync.Records) == 0
}

// adoptRemoteIDs gives local items the ids of the remote records they are
// copies of. It returns how many items it matched.
func (v *Vault) adoptRemoteIDs(pulled []RemoteRecord) int {
	type remoteItem struct {
		rec RemoteRecord
		n   int
	}
	remote := map[string]*remoteItem{}
	remoteIDs := map[string]bool{}
	for _, r := range pulled {
		remoteIDs[normalizeItemID(r.ID)] = true
		if r.Deleted || r.Plain == nil || r.Plain.Kind != recordKindItem {
			continue
		}
		spec, elem, err := decodeRecordItem(r.ID, r.Plain)
		if err != nil {
			continue
		}
		k := dedupeKey(spec, elem, elemString(elem, "Space"), r.Plain.Trash != nil)
		if remote[k] == nil {
			remote[k] = &remoteItem{}
		}
		remote[k].rec = r
		remote[k].n++
	}
	if len(remote) == 0 {
		return 0
	}
	local := map[string][]itemSlot{}
	for _, slot := range v.itemSlots() {
		if remoteIDs[slot.ID()] {
			continue
		}
		space := elemString(slot.Elem, "Space")
		if slot.Trash {
			space = v.Desktop.Trash[slot.Index].Space
		}
		k := dedupeKey(slot.Spec, slot.Elem, space, slot.Trash)
		local[k] = append(local[k], slot)
	}
	matched := 0
	for k, slots := range local {
		r := remote[k]
		if r == nil || r.n != 1 || len(slots) != 1 {
			continue
		}
		v.reassignItemID(slots[0], normalizeItemID(r.rec.ID))
		matched++
		// An identical copy takes the remote record as it is (its
		// updatedAt, history and trash time), so the merge finds the two
		// equal and nothing is pushed.
		slot, ok := v.findItemSlot(r.rec.ID)
		if !ok {
			continue
		}
		lr := v.slotRecord(slot)
		if contentHash(r.rec.ID, *lr.Plain) == contentHash(r.rec.ID, *r.rec.Plain) {
			_ = v.applyRemoteItem(r.rec.ID, r.rec.Plain)
		}
	}
	return matched
}

// reassignItemID changes an item's id, keeping its baseline so the change
// is neither an edit nor a delete.
func (v *Vault) reassignItemID(slot itemSlot, id string) {
	old := slot.ID()
	slot.Elem.FieldByName("ID").SetString(id)
	if slot.Trash {
		v.putTrashElem(slot.Index, slot.Elem)
	}
	base := v.baseline()
	if h, ok := base.hashes[old]; ok {
		base.hashes[id] = h
		delete(base.hashes, old)
	}
	v.dropTombstone(id)
}
