package apm

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

// cheapArgon keeps per-file password tests fast.
var cheapArgon = Argon2Params{Time: 1, Memory: 8 * 1024, Threads: 1}

func TestMediaChunksRoundTripAndTamper(t *testing.T) {
	key, ref := NewMediaKeys()
	plain := bytes.Repeat([]byte("apm media "), MediaChunkSize/10+50) // just over one chunk
	ct, err := EncryptMedia(key, ref, plain)
	if err != nil {
		t.Fatal(err)
	}
	sizes := MediaCipherSizes(int64(len(plain)))
	if len(sizes) != 2 || int64(len(ct)) != sizes[0]+sizes[1] {
		t.Fatalf("sizes %v for %d bytes of ciphertext", sizes, len(ct))
	}
	got, err := DecryptMedia(key, ref, ct, int64(len(plain)))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %v", err)
	}

	// A changed byte fails.
	bad := append([]byte(nil), ct...)
	bad[len(bad)/2] ^= 1
	if _, err := DecryptMedia(key, ref, bad, int64(len(plain))); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatalf("tampered chunk: %v", err)
	}
	// Another key or file fails.
	other, otherRef := NewMediaKeys()
	if _, err := DecryptMedia(other, ref, ct, int64(len(plain))); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := DecryptMedia(key, otherRef, ct, int64(len(plain))); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatalf("wrong fileRef: %v", err)
	}

	// Chunks can't move: chunk 0 doesn't open as chunk 1.
	c0, _ := SealMediaChunk(key, ref, 0, false, []byte("first"))
	c1, _ := SealMediaChunk(key, ref, 1, true, []byte("last"))
	if _, err := OpenMediaChunk(key, ref, 1, true, c0); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatal("a reordered chunk must not open")
	}
	// The file can't be cut short: chunk 0 doesn't open as the last chunk.
	if _, err := OpenMediaChunk(key, ref, 0, true, c0); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatal("a truncated file must not open")
	}
	if p, err := OpenMediaChunk(key, ref, 1, true, c1); err != nil || string(p) != "last" {
		t.Fatalf("last chunk: %q %v", p, err)
	}
	if _, err := OpenMediaChunk(key, ref, 0, false, c0[:10]); !errors.Is(err, ErrMediaCorrupt) {
		t.Fatal("a short chunk must not open")
	}

	// An empty file is one empty chunk.
	empty, _ := EncryptMedia(key, ref, nil)
	if got, err := DecryptMedia(key, ref, empty, 0); err != nil || len(got) != 0 {
		t.Fatalf("empty file: %v", err)
	}
}

func TestMediaFilePassword(t *testing.T) {
	key, ref := NewMediaKeys()
	lock, err := LockMediaKey("open sesame", key, ref, cheapArgon)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockMediaKey(lock, "wrong"); !errors.Is(err, ErrFilePassword) {
		t.Fatalf("wrong file password: %v", err)
	}
	got, err := UnlockMediaKey(lock, "open sesame")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("unlock: %v", err)
	}
	// The wrapped key is bound to its file.
	moved := *lock
	moved.FileRef = make([]byte, 16)
	if _, err := UnlockMediaKey(&moved, "open sesame"); err == nil {
		t.Fatal("a wrapped key moved to another file must not open")
	}
}

func TestMediaGateModes(t *testing.T) {
	var none *MediaLock
	if none.LockMode() != MediaLockNone || none.CheckPassword("x") {
		t.Fatal("no lock is mode none")
	}
	if _, err := NewMediaLock("sometimes", "", cheapArgon); err == nil {
		t.Fatal("an unknown mode should fail")
	}
	if _, err := NewMediaLock(MediaLockPassword, "abc", cheapArgon); err == nil {
		t.Fatal("a 3-character Vault password should fail")
	}
	m, err := NewMediaLock(MediaLockMaster, "", cheapArgon)
	if err != nil || m.LockMode() != MediaLockMaster || len(m.Verifier) != 0 {
		t.Fatalf("master lock: %+v %v", m, err)
	}
	p, err := NewMediaLock(MediaLockPassword, "vault pw", cheapArgon)
	if err != nil || !p.CheckPassword("vault pw") || p.CheckPassword("vault pW") {
		t.Fatalf("password lock: %v", err)
	}
	var s MediaSession
	if !s.GateOpen(nil) || s.GateOpen(p) {
		t.Fatal("the gate is open with no lock and closed with one")
	}
	s.SetGate(true)
	if !s.GateOpen(p) {
		t.Fatal("SetGate(true) should open the gate")
	}
	s.Reset()
	if s.GateOpen(m) {
		t.Fatal("Reset should close the gate")
	}
}

func TestDetectMediaMimeAndThumbnail(t *testing.T) {
	img := testPNG(t, 1200, 900)
	if got := DetectMediaMime("x.png", img[:512]); got != "image/png" {
		t.Fatalf("png mime: %q", got)
	}
	if got := DetectMediaMime("noext", img[:512]); got != "image/png" {
		t.Fatalf("sniffed mime: %q", got)
	}
	if MediaTypeFor("application/pdf") != "file" {
		t.Fatal("a PDF should be a file")
	}
	thumb, err := MakeThumbnail(img)
	if err != nil || len(thumb) == 0 || len(thumb) > 96<<10 {
		t.Fatalf("thumbnail: %d bytes, %v", len(thumb), err)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(thumb))
	if err != nil || max(cfg.Width, cfg.Height) > 320 {
		t.Fatalf("thumbnail is %dx%d: %v", cfg.Width, cfg.Height, err)
	}
}

func testPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), uint8(x ^ y), 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMediaLocalInline(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	ctx := context.Background()
	h, s := newTestDevice(t, "local master pw", "Mac", nil)
	var m MediaSession

	img := testPNG(t, 64, 48)
	id, err := s.AddMedia(ctx, &m, writeTemp(t, "Beach.png", img), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	note, err := s.AddMedia(ctx, &m, writeTemp(t, "notes.txt", []byte("hi")), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := h.v.MediaItem(note); it.Type != "file" {
		t.Fatalf("a text file's type: %q", it.Type)
	}
	if h.v.neededFormatRevision() != VaultFormatRevision {
		t.Fatal("an older pm must open a vault with other files read-only")
	}
	if err := s.DeleteMedia(ctx, &m, note); err != nil {
		t.Fatal(err)
	}
	// Same name again gets a suffix.
	id2, err := s.AddMedia(ctx, &m, writeTemp(t, "Beach.png", img), NewMedia{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.read(func(v *Vault) {
		items := v.MediaItems()
		if len(items) != 2 || len(v.PhotoFiles) != 2 {
			t.Fatalf("items: %+v", items)
		}
		it, _ := v.MediaItem(id)
		if it.Name != "Beach" || it.Type != "photo" || it.Mime != "image/png" || it.Remote || it.Locked || len(it.Thumb) == 0 || it.Size != int64(len(img)) {
			t.Fatalf("item: %+v", it)
		}
		if it2, _ := v.MediaItem(id2); it2.Name != "Beach (2)" {
			t.Fatalf("second name: %q", it2.Name)
		}
		if !bytes.Equal(v.PhotoFiles[0].Content, img) {
			t.Fatal("a local vault keeps the file inline")
		}
	})

	// Range reads, and the file survives a save and reopen.
	h.reopen(t)
	data, total, mime, err := s.ReadMedia(ctx, &m, id, 10, 20)
	if err != nil || total != int64(len(img)) || mime != "image/png" || !bytes.Equal(data, img[10:30]) {
		t.Fatalf("read: %v %d %q", err, total, mime)
	}
	if data, _, _, _ := s.ReadMedia(ctx, &m, id, int64(len(img))-5, 100); !bytes.Equal(data, img[len(img)-5:]) {
		t.Fatal("a read past the end is cut at the end")
	}
	out := filepath.Join(t.TempDir(), "out.png")
	if err := s.ExportMedia(ctx, &m, id, out); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, img) {
		t.Fatal("export differs")
	}

	// Rename and delete.
	if err := s.RenameMedia(&m, id2, "Sunset"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMedia(ctx, &m, id2); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.ReadMedia(ctx, &m, id2, 0, 1); !errors.Is(err, ErrMediaNotFound) {
		t.Fatalf("deleted file: %v", err)
	}

	// A file with its own password is stored encrypted and needs it.
	song := bytes.Repeat([]byte{0xFF, 0xFB, 0x90, 0x00}, 2000)
	sid, err := s.AddMedia(ctx, &m, writeTemp(t, "song.mp3", song), NewMedia{Password: "tune pw"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.read(func(v *Vault) {
		it, _ := v.MediaItem(sid)
		if it.Type != "audio" || !it.Locked || len(it.Thumb) != 0 {
			t.Fatalf("locked item: %+v", it)
		}
		if bytes.Contains(v.AudioFiles[0].Content, song[:64]) {
			t.Fatal("a file with a password must not be stored in plaintext")
		}
	})
	m.Reset()
	if _, _, _, err := s.ReadMedia(ctx, &m, sid, 0, 10); !errors.Is(err, ErrFileLocked) {
		t.Fatalf("locked read: %v", err)
	}
	if err := s.UnlockMediaFile(&m, sid, "nope"); !errors.Is(err, ErrFilePassword) {
		t.Fatalf("wrong file password: %v", err)
	}
	if err := s.UnlockMediaFile(&m, sid, "tune pw"); err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := s.ReadMedia(ctx, &m, sid, 100, 50); err != nil || !bytes.Equal(data, song[100:150]) {
		t.Fatalf("unlocked read: %v", err)
	}
	// Removing the password stores it plain again.
	if err := s.SetMediaPassword(ctx, &m, sid, nil, ""); err != nil {
		t.Fatal(err)
	}
	m.Reset()
	if data, _, _, err := s.ReadMedia(ctx, &m, sid, 0, 8); err != nil || !bytes.Equal(data, song[:8]) {
		t.Fatalf("read after removing the password: %v", err)
	}

	// The gate hides the Vault until opened.
	h.edit(t, func(v *Vault) {
		v.MediaLock, _ = NewMediaLock(MediaLockPassword, "gate pw", cheapArgon)
	})
	if _, _, _, err := s.ReadMedia(ctx, &m, id, 0, 1); !errors.Is(err, ErrMediaLocked) {
		t.Fatalf("gated read: %v", err)
	}
	if _, err := s.AddMedia(ctx, &m, writeTemp(t, "a.png", img), NewMedia{}, nil); !errors.Is(err, ErrMediaLocked) {
		t.Fatalf("gated add: %v", err)
	}
	m.SetGate(true)
	if _, _, _, err := s.ReadMedia(ctx, &m, id, 0, 1); err != nil {
		t.Fatalf("open gate: %v", err)
	}
	h.read(func(v *Vault) {
		if v.neededFormatRevision() != vaultRevisionWithMedia {
			t.Fatal("a vault with a Vault lock needs the media format revision")
		}
	})
}
