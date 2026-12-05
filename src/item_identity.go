package apm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Item identity for APM Sync.
//
// Every item in every collection carries an id (UUID v4) and an updatedAt
// (RFC3339Nano, UTC). Opening a vault gives any item without them an id and
// sets updatedAt to now. Saving stamps updatedAt on the items whose content
// changed since the vault was loaded or last saved, and leaves a tombstone for
// every item that is gone. This happens here, centrally, so every edit path
// (CLI, desktop RPC, MCP, import) gets it without doing anything: an edit path
// only has to keep the item's id, and the field-map editors never touch it.
//
// Moving an item to the Trash is an edit (the item keeps its id inside the
// trash entry). Emptying the Trash, or any other delete, is a delete.

// Tombstone records a deleted item so the delete can be synced.
type Tombstone struct {
	ID        string `json:"id"`
	DeletedAt string `json:"deletedAt"`
}

// identityBaseline is the content hash of every item, and of the space list,
// as of the last load or save.
type identityBaseline struct {
	hashes map[string]string
	spaces string
}

// NewItemID returns a random lowercase UUID v4.
func NewItemID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func normalizeItemID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func syncTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// itemSlot is one item of the vault, live or in the Trash.
type itemSlot struct {
	Spec  ItemTypeSpec
	Index int // index in the collection, or in Desktop.Trash
	Trash bool
	// Elem is the item. For a trashed item it is a decoded copy of its data;
	// write changes back with v.putTrashElem.
	Elem reflect.Value
}

func (s itemSlot) ID() string        { return elemString(s.Elem, "ID") }
func (s itemSlot) UpdatedAt() string { return elemString(s.Elem, "UpdatedAt") }

func newItemElem(spec ItemTypeSpec) reflect.Value {
	var probe Vault
	return reflect.New(probe.itemSlice(spec).Type().Elem()).Elem()
}

// decodeTrashElem decodes a trashed item's data into its item struct.
func decodeTrashElem(t TrashedItem) (ItemTypeSpec, reflect.Value, bool) {
	spec, ok := ItemTypeByID(t.Type)
	if !ok {
		return ItemTypeSpec{}, reflect.Value{}, false
	}
	elem := newItemElem(spec)
	if err := json.Unmarshal(t.Data, elem.Addr().Interface()); err != nil {
		return ItemTypeSpec{}, reflect.Value{}, false
	}
	return spec, elem, true
}

func (v *Vault) putTrashElem(i int, elem reflect.Value) {
	if data, err := json.Marshal(elem.Interface()); err == nil {
		v.Desktop.Trash[i].Data = data
	}
}

// itemSlots lists every item: each collection in ItemTypes order, then the
// Trash.
func (v *Vault) itemSlots() []itemSlot {
	var out []itemSlot
	for _, spec := range ItemTypes {
		s := v.itemSlice(spec)
		for i := 0; i < s.Len(); i++ {
			out = append(out, itemSlot{Spec: spec, Index: i, Elem: s.Index(i)})
		}
	}
	if v.Desktop != nil {
		for i, t := range v.Desktop.Trash {
			spec, elem, ok := decodeTrashElem(t)
			if !ok {
				continue
			}
			out = append(out, itemSlot{Spec: spec, Index: i, Trash: true, Elem: elem})
		}
	}
	return out
}

// EnsureItemIdentity gives every item without an id (or with an id another
// item already uses) a new one, and sets a missing updatedAt to now. It
// returns how many items it changed.
func (v *Vault) EnsureItemIdentity(now time.Time) int {
	ts := syncTimestamp(now)
	seen := map[string]bool{}
	changed := 0
	for _, slot := range v.itemSlots() {
		dirty := false
		id := normalizeItemID(slot.ID())
		if id == "" || seen[id] {
			id = NewItemID()
		}
		if id != slot.ID() {
			slot.Elem.FieldByName("ID").SetString(id)
			dirty = true
		}
		seen[id] = true
		if slot.UpdatedAt() == "" {
			slot.Elem.FieldByName("UpdatedAt").SetString(ts)
			dirty = true
		}
		if dirty {
			changed++
			if slot.Trash {
				v.putTrashElem(slot.Index, slot.Elem)
			}
		}
	}
	return changed
}

// itemContentHash hashes what an item holds, leaving out updatedAt. Trash
// state is part of the content, so moving to or from the Trash is an edit.
func (v *Vault) itemContentHash(slot itemSlot) string {
	c := reflect.New(slot.Elem.Type()).Elem()
	c.Set(slot.Elem)
	// The id is the item's key, not its content: re-keying is not an edit.
	c.FieldByName("ID").SetString("")
	c.FieldByName("UpdatedAt").SetString("")
	b, _ := json.Marshal(c.Interface())
	h := sha256.New()
	h.Write([]byte(slot.Spec.ID))
	h.Write([]byte{0})
	h.Write(b)
	if slot.Trash {
		t := v.Desktop.Trash[slot.Index]
		h.Write([]byte("\x00trash\x00" + t.Space + "\x00" + t.Domain))
	} else if slot.Spec.ID == "totp" {
		h.Write([]byte("\x00domain\x00" + v.totpDomainFor(elemString(slot.Elem, slot.Spec.TitleField))))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// spacesStateHash hashes what the space list record carries: the spaces
// and the Vault gate.
func (v *Vault) spacesStateHash() string {
	b, _ := json.Marshal(struct {
		Spaces    []string
		MediaLock *MediaLock `json:",omitempty"`
	}{v.Spaces, v.MediaLock})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (v *Vault) currentItemHashes() map[string]string {
	out := map[string]string{}
	for _, slot := range v.itemSlots() {
		out[slot.ID()] = v.itemContentHash(slot)
	}
	return out
}

// markIdentityBaseline remembers the current content of every item, so the
// next save only stamps what changed after this point.
func (v *Vault) markIdentityBaseline() {
	v.identity = &identityBaseline{hashes: v.currentItemHashes(), spaces: v.spacesStateHash()}
}

func (v *Vault) baseline() *identityBaseline {
	if v.identity == nil {
		v.identity = &identityBaseline{hashes: map[string]string{}}
	}
	return v.identity
}

// prepareLoadedVault runs on every vault that is opened: it migrates items
// without an identity and records the baseline for the next save.
func (v *Vault) prepareLoadedVault() {
	if v == nil {
		return
	}
	v.EnsureItemIdentity(time.Now())
	if v.SpacesUpdatedAt == "" {
		v.SpacesUpdatedAt = syncTimestamp(time.Now())
	}
	v.markIdentityBaseline()
}

// stampItemIdentity runs on every save. Items whose content changed since the
// baseline get updatedAt = now; items that are gone leave a tombstone.
func (v *Vault) stampItemIdentity(now time.Time) {
	v.EnsureItemIdentity(now)
	ts := syncTimestamp(now)
	base := v.baseline()
	current := map[string]string{}
	for _, slot := range v.itemSlots() {
		id := slot.ID()
		h := v.itemContentHash(slot)
		current[id] = h
		if prev, ok := base.hashes[id]; ok && prev == h {
			continue
		}
		slot.Elem.FieldByName("UpdatedAt").SetString(ts)
		if slot.Trash {
			v.putTrashElem(slot.Index, slot.Elem)
		}
	}
	for id := range base.hashes {
		if _, ok := current[id]; !ok {
			v.addTombstone(id, ts)
		}
	}
	if len(v.Tombstones) > 0 {
		kept := v.Tombstones[:0]
		for _, t := range v.Tombstones {
			if _, live := current[t.ID]; !live {
				kept = append(kept, t)
			}
		}
		v.Tombstones = kept
	}
	sh := v.spacesStateHash()
	if sh != base.spaces || v.SpacesUpdatedAt == "" {
		v.SpacesUpdatedAt = ts
	}
	v.identity = &identityBaseline{hashes: current, spaces: sh}
}

func (v *Vault) addTombstone(id, deletedAt string) {
	id = normalizeItemID(id)
	if id == "" {
		return
	}
	for i, t := range v.Tombstones {
		if t.ID == id {
			if deletedAt > t.DeletedAt {
				v.Tombstones[i].DeletedAt = deletedAt
			}
			return
		}
	}
	v.Tombstones = append(v.Tombstones, Tombstone{ID: id, DeletedAt: deletedAt})
	sort.SliceStable(v.Tombstones, func(i, j int) bool { return v.Tombstones[i].ID < v.Tombstones[j].ID })
}

func (v *Vault) tombstone(id string) (Tombstone, bool) {
	for _, t := range v.Tombstones {
		if t.ID == id {
			return t, true
		}
	}
	return Tombstone{}, false
}

// findItemSlot finds an item, live or in the Trash, by its sync id.
func (v *Vault) findItemSlot(id string) (itemSlot, bool) {
	id = normalizeItemID(id)
	if id == "" {
		return itemSlot{}, false
	}
	for _, spec := range ItemTypes {
		s := v.itemSlice(spec)
		for i := 0; i < s.Len(); i++ {
			if e := s.Index(i); elemString(e, "ID") == id {
				return itemSlot{Spec: spec, Index: i, Elem: e}, true
			}
		}
	}
	if v.Desktop != nil {
		for i, t := range v.Desktop.Trash {
			if !strings.Contains(string(t.Data), id) {
				continue
			}
			if spec, elem, ok := decodeTrashElem(t); ok && elemString(elem, "ID") == id {
				return itemSlot{Spec: spec, Index: i, Trash: true, Elem: elem}, true
			}
		}
	}
	return itemSlot{}, false
}

// ItemSyncID returns the sync id of a live item.
func (v *Vault) ItemSyncID(ref VaultItemRef) string {
	return elemString(v.ItemElem(ref), "ID")
}

// RefBySyncID finds a live item by its sync id.
func (v *Vault) RefBySyncID(id string) (VaultItemRef, bool) {
	slot, ok := v.findItemSlot(id)
	if !ok || slot.Trash {
		return VaultItemRef{}, false
	}
	return v.findRefAt(slot.Spec, slot.Index)
}
