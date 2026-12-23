package apm

import (
	"fmt"
	"slices"
	"time"
)

// Documents used to be their own item type, stored beside the Vault. They are
// Vault files now.

// moveDocuments turns every document into a Vault file of the same id, so
// devices that already sync it see one item change type. A document password,
// which was only a prompt, becomes a real file password. It returns how many
// it moved; one that can't be locked stays a document.
func (v *Vault) moveDocuments() int {
	moved := 0
	var left []DocumentEntry
	for _, d := range v.Documents {
		e := MediaEntry{
			Name: d.Name, FileName: d.FileName, Content: d.Content, Space: d.Space,
			ID: d.ID, UpdatedAt: d.UpdatedAt, Tags: d.Tags, Expiry: d.Expiry,
			Mime: DetectMediaMime(d.FileName, d.Content), Size: int64(len(d.Content)),
			AddedAt: d.UpdatedAt,
		}
		if e.AddedAt == "" {
			e.AddedAt = syncTimestamp(time.Now())
		}
		typ := MediaTypeFor(e.Mime)
		if d.Password != "" {
			if err := v.lockEntry(&e, d.Password); err != nil {
				left = append(left, d)
				continue
			}
		} else if typ == "photo" && e.Size <= maxThumbSource {
			e.Thumb, _ = MakeThumbnail(e.Content)
		}
		spec, _ := ItemTypeByID(typ)
		base := e.Name
		for n := 2; v.titleTaken(spec, e.Space, e.Name, -1); n++ {
			e.Name = fmt.Sprintf("%s (%d)", base, n)
		}
		v.appendMedia(typ, e)
		moved++
	}
	v.Documents = left
	return moved
}

// lockEntry encrypts an inline file with its own password.
func (v *Vault) lockEntry(e *MediaEntry, password string) error {
	key, fileRef := NewMediaKeys()
	defer Wipe(key)
	content, err := EncryptMedia(key, fileRef, e.Content)
	if err != nil {
		return err
	}
	lock, err := LockMediaKey(password, key, fileRef, v.MediaArgonParams())
	if err != nil {
		return err
	}
	e.Content, e.Lock = content, lock
	return nil
}

func (v *Vault) appendMedia(typ string, e MediaEntry) {
	switch typ {
	case "photo":
		v.PhotoFiles = append(v.PhotoFiles, PhotoEntry(e))
	case "video":
		v.VideoFiles = append(v.VideoFiles, VideoEntry(e))
	case "audio":
		v.AudioFiles = append(v.AudioFiles, AudioEntry(e))
	default:
		v.OtherFiles = append(v.OtherFiles, FileEntry(e))
	}
}

// usesFileFields reports whether the vault holds Vault data an engine of
// revision 5 would drop.
func (v *Vault) usesFileFields() bool {
	return len(v.OtherFiles) > 0 || slices.ContainsFunc(v.mediaSlots(), func(m mediaSlot) bool {
		return len(m.e.Tags) > 0 || m.e.Expiry != ""
	})
}

// DeleteOtherFile removes the named file from the current space.
func (v *Vault) DeleteOtherFile(name string) bool {
	for _, m := range v.mediaSlots() {
		if m.typ == "file" && m.e.Name == name && (m.e.Space == v.CurrentSpace || m.e.Space == "" && v.CurrentSpace == "default") {
			v.removeMedia(m)
			return true
		}
	}
	return false
}
