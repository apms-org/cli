package apm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Vault <-> sync records (PROTOCOL.md, "Records").
//
// Every item, live or in the Trash, is one record whose id is the item's id.
// The space list is the record "meta:spaces". A record's plaintext is
//
//	{"v":1,"kind":"item","type":"<item type>","item":{...},"updatedAt":...,"device":...}
//
// plus three optional engine fields that carry the rest of an item's state:
// "trash" ({"deletedAt"}) while it is in the Trash, "domain" (the website an
// authenticator is linked to) and "history" (the item's earlier versions, as
// the desktop app keeps them). See "Engine notes" in PROTOCOL.md.

const (
	SpacesRecordID = "meta:spaces"

	recordKindItem   = "item"
	recordKindSpaces = "spaces"

	// syncHashDeleted is the synced hash of a record that is a tombstone.
	syncHashDeleted = "deleted"
	// syncHashSkipped marks a record this engine can't read (an item type
	// from a newer client). It is left alone in both directions.
	syncHashSkipped = "skipped"

	maxItemHistory = 20
)

// SyncRecordPlain is a record's decrypted plaintext.
type SyncRecordPlain struct {
	V         int              `json:"v"`
	Kind      string           `json:"kind"`
	Type      string           `json:"type,omitempty"`
	Item      json.RawMessage  `json:"item,omitempty"`
	Spaces    []string         `json:"spaces,omitempty"`
	UpdatedAt string           `json:"updatedAt"`
	Device    string           `json:"device,omitempty"`
	Trash     *SyncRecordTrash `json:"trash,omitempty"`
	Domain    string           `json:"domain,omitempty"`
	History   []ItemVersion    `json:"history,omitempty"`
	// MediaLock rides on the space list record: the Vault gate. Absent
	// means the sender doesn't know it (an older pm), not "no lock".
	MediaLock *MediaLock `json:"mediaLock,omitempty"`
}

// SyncRecordTrash is an item's Trash state.
type SyncRecordTrash struct {
	DeletedAt string `json:"deletedAt"`
}

// localRecord is a record as this vault has it now.
type localRecord struct {
	ID        string
	Deleted   bool
	Plain     *SyncRecordPlain // nil when deleted
	Hash      string
	UpdatedAt time.Time
}

func hashRecordPlain(p *SyncRecordPlain) string {
	c := *p
	c.Device = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parseSyncTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	return t
}

// desktopKey is the key the desktop app files an item's favorite and
// version history under: its ref id when live, its trash id when trashed.
func (v *Vault) slotDesktopKey(slot itemSlot) string {
	if slot.Trash {
		return v.Desktop.Trash[slot.Index].ID
	}
	if ref, ok := v.findRefAt(slot.Spec, slot.Index); ok {
		return ref.ID
	}
	return ""
}

func (v *Vault) itemHistory(key string) []ItemVersion {
	if v.Desktop == nil || v.Desktop.Versions == nil || key == "" {
		return nil
	}
	return v.Desktop.Versions[key]
}

func (v *Vault) slotRecord(slot itemSlot) localRecord {
	elem := reflect.New(slot.Elem.Type()).Elem()
	elem.Set(slot.Elem)
	p := &SyncRecordPlain{V: 1, Kind: recordKindItem, Type: slot.Spec.ID, UpdatedAt: elemString(elem, "UpdatedAt")}
	if slot.Trash {
		t := v.Desktop.Trash[slot.Index]
		elem.FieldByName("Space").SetString(t.Space)
		p.Trash = &SyncRecordTrash{DeletedAt: syncTimestamp(t.DeletedAt)}
		p.Domain = t.Domain
	} else if slot.Spec.ID == "totp" {
		p.Domain = v.totpDomainFor(elemString(elem, slot.Spec.TitleField))
	}
	p.Item, _ = json.Marshal(elem.Interface())
	p.History = v.itemHistory(v.slotDesktopKey(slot))
	return localRecord{ID: slot.ID(), Plain: p, Hash: hashRecordPlain(p), UpdatedAt: parseSyncTime(p.UpdatedAt)}
}

func (v *Vault) spacesRecord() localRecord {
	p := &SyncRecordPlain{V: 1, Kind: recordKindSpaces, Spaces: append([]string(nil), v.Spaces...), UpdatedAt: v.SpacesUpdatedAt, MediaLock: v.MediaLock}
	return localRecord{ID: SpacesRecordID, Plain: p, Hash: hashRecordPlain(p), UpdatedAt: parseSyncTime(p.UpdatedAt)}
}

// localSyncRecords is every record this vault has: items, the space list,
// tombstones, and records that were synced before but are gone without a
// tombstone (for example after an undo), which count as deleted.
func (v *Vault) localSyncRecords() map[string]localRecord {
	out := map[string]localRecord{}
	for _, slot := range v.itemSlots() {
		r := v.slotRecord(slot)
		out[r.ID] = r
	}
	out[SpacesRecordID] = v.spacesRecord()
	for _, t := range v.Tombstones {
		if _, live := out[t.ID]; !live {
			out[t.ID] = localRecord{ID: t.ID, Deleted: true, Hash: syncHashDeleted, UpdatedAt: parseSyncTime(t.DeletedAt)}
		}
	}
	if v.Sync != nil {
		for id, st := range v.Sync.Records {
			if _, ok := out[id]; ok || st.Hash == syncHashSkipped {
				continue
			}
			out[id] = localRecord{ID: id, Deleted: true, Hash: syncHashDeleted}
		}
	}
	return out
}

func (v *Vault) localSyncRecord(id string) (localRecord, bool) {
	if id == SpacesRecordID {
		return v.spacesRecord(), true
	}
	if slot, ok := v.findItemSlot(id); ok {
		return v.slotRecord(slot), true
	}
	if t, ok := v.tombstone(id); ok {
		return localRecord{ID: id, Deleted: true, Hash: syncHashDeleted, UpdatedAt: parseSyncTime(t.DeletedAt)}, true
	}
	if v.Sync != nil {
		if st, ok := v.Sync.Records[id]; ok && st.Hash != syncHashSkipped {
			return localRecord{ID: id, Deleted: true, Hash: syncHashDeleted}, true
		}
	}
	return localRecord{}, false
}

// decodeRecordItem decodes an item record into its item struct.
func decodeRecordItem(id string, p *SyncRecordPlain) (ItemTypeSpec, reflect.Value, error) {
	spec, ok := ItemTypeByID(p.Type)
	if !ok {
		return ItemTypeSpec{}, reflect.Value{}, fmt.Errorf("unknown item type %q", p.Type)
	}
	elem := newItemElem(spec)
	if err := json.Unmarshal(p.Item, elem.Addr().Interface()); err != nil {
		return ItemTypeSpec{}, reflect.Value{}, err
	}
	elem.FieldByName("ID").SetString(normalizeItemID(id))
	elem.FieldByName("UpdatedAt").SetString(p.UpdatedAt)
	return spec, elem, nil
}

func trashIDFor(itemID string) string {
	sum := sha256.Sum256([]byte("trash\x00" + itemID))
	return "t" + hex.EncodeToString(sum[:])[:15]
}

func (v *Vault) ensureDesktop() *DesktopState {
	if v.Desktop == nil {
		v.Desktop = &DesktopState{}
	}
	return v.Desktop
}

// setItemHistory files an item's history under its new desktop key.
func (v *Vault) setItemHistory(oldKey, newKey string, history []ItemVersion) {
	d := v.ensureDesktop()
	if d.Versions != nil && oldKey != "" {
		delete(d.Versions, oldKey)
	}
	if newKey == "" || len(history) == 0 {
		if d.Versions != nil {
			delete(d.Versions, newKey)
		}
		return
	}
	if d.Versions == nil {
		d.Versions = map[string][]ItemVersion{}
	}
	d.Versions[newKey] = append([]ItemVersion(nil), history...)
}

func (v *Vault) dropFavorite(key string) {
	if v.Desktop == nil || key == "" {
		return
	}
	kept := v.Desktop.Favorites[:0:0]
	for _, f := range v.Desktop.Favorites {
		if f != key {
			kept = append(kept, f)
		}
	}
	v.Desktop.Favorites = kept
}

func (v *Vault) dropDesktopKey(key string) {
	v.dropFavorite(key)
	if v.Desktop != nil && v.Desktop.Versions != nil {
		delete(v.Desktop.Versions, key)
	}
}

func (v *Vault) isFavoriteKey(key string) bool {
	if v.Desktop == nil {
		return false
	}
	for _, f := range v.Desktop.Favorites {
		if f == key {
			return true
		}
	}
	return false
}

// removeSlot takes an item out of its collection or the Trash.
func (v *Vault) removeSlot(slot itemSlot) {
	if slot.Trash {
		d := v.Desktop
		d.Trash = append(d.Trash[:slot.Index], d.Trash[slot.Index+1:]...)
		return
	}
	if slot.Spec.ID == "totp" {
		v.setTOTPDomain(elemString(slot.Elem, slot.Spec.TitleField), "")
	}
	s := v.itemSlice(slot.Spec)
	s.Set(reflect.AppendSlice(s.Slice(0, slot.Index), s.Slice(slot.Index+1, s.Len())))
}

// ensureSpaceListed adds a space an item uses to the space list.
func (v *Vault) ensureSpaceListed(space string) {
	space = strings.TrimSpace(space)
	if space == "" {
		return
	}
	for _, s := range v.Spaces {
		if strings.EqualFold(s, space) {
			return
		}
	}
	v.Spaces = append(v.Spaces, space)
}

// applyRemoteItem writes a remote item record into the vault, replacing the
// local copy, and keeps the remote updatedAt.
func (v *Vault) applyRemoteItem(id string, p *SyncRecordPlain) error {
	spec, elem, err := decodeRecordItem(id, p)
	if err != nil {
		return err
	}
	id = normalizeItemID(id)
	title := elemString(elem, spec.TitleField)
	space := elemString(elem, "Space")

	// Favorites stay on the device: a favorite item stays a favorite.
	oldKey := ""
	fav := false
	inPlace := -1
	if old, ok := v.findItemSlot(id); ok {
		oldKey = v.slotDesktopKey(old)
		if old.Trash {
			fav = v.Desktop.Trash[old.Index].Favorite
		} else {
			fav = v.isFavoriteKey(oldKey)
		}
		if !old.Trash && p.Trash == nil && old.Spec.ID == spec.ID {
			inPlace = old.Index
			oldTitle := elemString(old.Elem, spec.TitleField)
			oldSpace := elemString(old.Elem, "Space")
			oldTel := v.telemetryIdentifier(spec, old.Elem)
			if spec.ID == "totp" && oldTitle != title {
				v.setTOTPDomain(oldTitle, "")
			}
			v.itemSlice(spec).Index(old.Index).Set(elem)
			v.moveTelemetry(spec.Category, oldTel, oldSpace, v.telemetryIdentifier(spec, elem), space)
		} else {
			v.removeSlot(old)
		}
	}
	v.dropFavorite(oldKey)

	var newKey string
	if p.Trash != nil {
		data, err := json.Marshal(elem.Interface())
		if err != nil {
			return err
		}
		deletedAt := parseSyncTime(p.Trash.DeletedAt)
		if deletedAt.IsZero() {
			deletedAt = parseSyncTime(p.UpdatedAt)
		}
		t := TrashedItem{ID: trashIDFor(id), Type: spec.ID, Space: space, Title: title, Data: data, Domain: p.Domain, Favorite: fav, DeletedAt: deletedAt}
		d := v.ensureDesktop()
		d.Trash = append([]TrashedItem{t}, d.Trash...)
		newKey = t.ID
	} else {
		index := inPlace
		if index < 0 {
			s := v.itemSlice(spec)
			s.Set(reflect.Append(s, elem))
			index = s.Len() - 1
		}
		if spec.ID == "totp" {
			v.setTOTPDomain(title, p.Domain)
		}
		if ref, ok := v.findRefAt(spec, index); ok {
			newKey = ref.ID
		}
		if fav && newKey != "" {
			d := v.ensureDesktop()
			d.Favorites = append(d.Favorites, newKey)
		}
	}
	v.setItemHistory(oldKey, newKey, p.History)
	v.ensureSpaceListed(space)

	// The item now matches the record: the next save must not re-stamp it.
	if slot, ok := v.findItemSlot(id); ok {
		v.baseline().hashes[id] = v.itemContentHash(slot)
	}
	v.dropTombstone(id)
	return nil
}

func (v *Vault) dropTombstone(id string) {
	kept := v.Tombstones[:0]
	for _, t := range v.Tombstones {
		if t.ID != id {
			kept = append(kept, t)
		}
	}
	v.Tombstones = kept
}

// applyRemoteDelete deletes an item the way a remote tombstone says.
func (v *Vault) applyRemoteDelete(id string, deletedAt time.Time) {
	id = normalizeItemID(id)
	if slot, ok := v.findItemSlot(id); ok {
		key := v.slotDesktopKey(slot)
		if !slot.Trash {
			v.RemoveSecretTelemetry(slot.Spec.Category, v.telemetryIdentifier(slot.Spec, slot.Elem))
		}
		v.removeSlot(slot)
		v.dropDesktopKey(key)
	}
	if deletedAt.IsZero() {
		deletedAt = time.Now()
	}
	v.addTombstone(id, syncTimestamp(deletedAt))
	delete(v.baseline().hashes, id)
}

// applyRemoteSpaces takes the remote space list. Spaces that items still use
// are kept, so no item is left in a space that doesn't exist.
func (v *Vault) applyRemoteSpaces(p *SyncRecordPlain) {
	spaces := []string{}
	seen := map[string]bool{}
	for _, s := range p.Spaces {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		spaces = append(spaces, s)
	}
	if !seen["default"] {
		spaces = append([]string{"default"}, spaces...)
	}
	v.Spaces = spaces
	for _, slot := range v.itemSlots() {
		v.ensureSpaceListed(elemString(slot.Elem, "Space"))
	}
	if p.MediaLock != nil {
		v.MediaLock = p.MediaLock
	}
	v.SpacesUpdatedAt = p.UpdatedAt
	v.baseline().spaces = v.spacesStateHash()
}

// pushItemHistory saves a losing version of an item into the item's history.
func (v *Vault) pushItemHistory(id string, spec ItemTypeSpec, loser reflect.Value, domain string, at time.Time) {
	slot, ok := v.findItemSlot(id)
	if !ok {
		return
	}
	key := v.slotDesktopKey(slot)
	if key == "" {
		return
	}
	f := ItemFields(spec, loser)
	if spec.ID == "totp" {
		f["domain"] = domain
	}
	d := v.ensureDesktop()
	if d.Versions == nil {
		d.Versions = map[string][]ItemVersion{}
	}
	list := append([]ItemVersion{{F: f, TS: at}}, d.Versions[key]...)
	if len(list) > maxItemHistory {
		list = list[:maxItemHistory]
	}
	d.Versions[key] = list
}

// RemoteRecord is a record from the server, decrypted.
type RemoteRecord struct {
	ID        string
	Seq       int64
	Deleted   bool
	Plain     *SyncRecordPlain // nil for a tombstone or a record that failed to decrypt
	UpdatedAt time.Time        // the server's timestamp
}

func (r RemoteRecord) time() time.Time {
	if r.Plain != nil {
		if t := parseSyncTime(r.Plain.UpdatedAt); !t.IsZero() {
			return t
		}
	}
	return r.UpdatedAt
}

func (r RemoteRecord) device() string {
	if r.Plain != nil {
		return r.Plain.Device
	}
	return ""
}

// remoteWins is the conflict rule: the higher updatedAt wins, and a tie goes
// to the higher device id.
func remoteWins(remote RemoteRecord, local localRecord, localDevice string) bool {
	rt, lt := remote.time(), local.UpdatedAt
	if !rt.Equal(lt) {
		return rt.After(lt)
	}
	return remote.device() > localDevice
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// canonicalRemoteHash is the hash the record would have once applied here.
func canonicalRemoteHash(r RemoteRecord) (string, bool) {
	if r.Deleted {
		return syncHashDeleted, true
	}
	if r.Plain == nil {
		return "", false
	}
	p := *r.Plain
	if p.Kind == recordKindItem {
		spec, elem, err := decodeRecordItem(r.ID, &p)
		if err != nil {
			return "", false
		}
		p.Item, _ = json.Marshal(elem.Interface())
		p.Type = spec.ID
	}
	return hashRecordPlain(&p), true
}

// mergeOutcome says what merging one remote record did.
type mergeOutcome struct {
	Applied  bool // the vault changed
	Conflict bool // both sides had changed
}

// mergeRemoteRecord applies one remote record using the protocol's rules.
func (v *Vault) mergeRemoteRecord(r RemoteRecord) (mergeOutcome, error) {
	st := v.Sync.record(r.ID)
	if st.Seq != 0 && r.Seq <= st.Seq {
		return mergeOutcome{}, nil
	}
	if !r.Deleted && r.Plain == nil {
		return mergeOutcome{}, ErrSyncDecrypt
	}
	if !r.Deleted && r.Plain.Kind == recordKindItem {
		if _, ok := ItemTypeByID(r.Plain.Type); !ok {
			// A type from a newer client: leave it alone.
			v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: syncHashSkipped})
			return mergeOutcome{}, nil
		}
	}
	local, hasLocal := v.localSyncRecord(r.ID)
	if r.ID == SpacesRecordID {
		hasLocal = st.Seq != 0 || len(v.Spaces) > 1
	}
	if hasLocal {
		if h, ok := canonicalRemoteHash(r); ok && h == local.Hash {
			v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: local.Hash})
			return mergeOutcome{}, nil
		}
	}
	localChanged := hasLocal && local.Hash != st.Hash
	if localChanged && r.ID == SpacesRecordID && !r.Deleted {
		// Both sides changed the space list: keep every space from both, so
		// a space is never lost. The union goes up on the next push.
		union := &SyncRecordPlain{V: 1, Kind: recordKindSpaces, Spaces: append(append([]string(nil), r.Plain.Spaces...), v.Spaces...), UpdatedAt: syncTimestamp(laterOf(r.time(), local.UpdatedAt)), MediaLock: v.MediaLock}
		v.applyRemoteSpaces(union)
		v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: st.Hash})
		return mergeOutcome{Applied: true, Conflict: true}, nil
	}
	if !localChanged {
		if err := v.takeRemote(r); err != nil {
			return mergeOutcome{}, err
		}
		after, _ := v.localSyncRecord(r.ID)
		v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: after.Hash})
		return mergeOutcome{Applied: true}, nil
	}

	if remoteWins(r, local, v.Sync.DeviceID) {
		if err := v.takeRemote(r); err != nil {
			return mergeOutcome{}, err
		}
		after, _ := v.localSyncRecord(r.ID)
		v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: after.Hash})
		// The local version lost: keep it in the item's history. That makes
		// the item differ from the record, so it goes up again with it.
		if !r.Deleted && !local.Deleted && local.Plain != nil && local.Plain.Kind == recordKindItem {
			if spec, elem, err := decodeRecordItem(r.ID, local.Plain); err == nil {
				v.pushItemHistory(r.ID, spec, elem, local.Plain.Domain, local.UpdatedAt)
			}
		}
		return mergeOutcome{Applied: true, Conflict: true}, nil
	}

	// The local version wins. It goes up on the next push, based on this seq.
	v.Sync.setRecord(r.ID, SyncRecordState{Seq: r.Seq, Hash: st.Hash})
	applied := false
	if !r.Deleted && !local.Deleted && r.Plain.Kind == recordKindItem {
		if spec, elem, err := decodeRecordItem(r.ID, r.Plain); err == nil {
			v.pushItemHistory(r.ID, spec, elem, r.Plain.Domain, r.time())
			applied = true
		}
	}
	return mergeOutcome{Applied: applied, Conflict: true}, nil
}

func (v *Vault) takeRemote(r RemoteRecord) error {
	if r.Deleted {
		if r.ID == SpacesRecordID {
			return nil
		}
		v.applyRemoteDelete(r.ID, r.time())
		return nil
	}
	switch r.Plain.Kind {
	case recordKindSpaces:
		v.applyRemoteSpaces(r.Plain)
		return nil
	case recordKindItem:
		return v.applyRemoteItem(r.ID, r.Plain)
	}
	return fmt.Errorf("unknown record kind %q", r.Plain.Kind)
}

// pendingPush is one record to push.
type pendingPush struct {
	ID      string
	BaseSeq int64
	Deleted bool
	Plain   []byte // plaintext JSON, nil when deleted
	Hash    string
}

// pendingPushes lists the records whose content differs from what was last
// synced.
func (v *Vault) pendingPushes() []pendingPush {
	var out []pendingPush
	for id, r := range v.localSyncRecords() {
		st := v.Sync.record(id)
		if st.Hash == syncHashSkipped {
			continue
		}
		if r.Deleted {
			if st.Seq == 0 || st.Hash == syncHashDeleted {
				continue
			}
			out = append(out, pendingPush{ID: id, BaseSeq: st.Seq, Deleted: true, Hash: syncHashDeleted})
			continue
		}
		if r.Hash == st.Hash {
			continue
		}
		p := *r.Plain
		p.Device = v.Sync.DeviceID
		b, err := json.Marshal(p)
		if err != nil {
			continue
		}
		out = append(out, pendingPush{ID: id, BaseSeq: st.Seq, Plain: b, Hash: r.Hash})
	}
	// Spaces first, so items never arrive in a space the other side lacks;
	// then by id, so pushes are deterministic.
	sort.Slice(out, func(i, j int) bool {
		if (out[i].ID == SpacesRecordID) != (out[j].ID == SpacesRecordID) {
			return out[i].ID == SpacesRecordID
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// DecodeRecordPlain parses a decrypted record.
func DecodeRecordPlain(b []byte) (*SyncRecordPlain, error) {
	var p SyncRecordPlain
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	if p.V != 1 {
		return nil, fmt.Errorf("unsupported record version %d", p.V)
	}
	return &p, nil
}
