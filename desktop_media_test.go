package main

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaravmaloo/apm/internal/syncfake"
	src "github.com/aaravmaloo/apm/src"
)

func testPNGFile(t *testing.T, dir string) (string, []byte) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 40, 30))
	for y := 0; y < 30; y++ {
		for x := 0; x < 40; x++ {
			img.Set(x, y, color.RGBA{uint8(x * 6), uint8(y * 8), 90, 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "Lake.png")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, b.Bytes()
}

func TestDesktopMediaRPC(t *testing.T) {
	dir := syncTestEnv(t)
	s, log := newSyncDesktop(t, filepath.Join(dir, "v"))
	const pass = "Media-Desktop-Pass-1!"
	mustRPC(t, s, "vault.setup", map[string]any{"password": pass, "name": "Media"})
	path, img := testPNGFile(t, dir)

	list := mustRPC(t, s, "media.list", nil).(map[string]any)
	if list["storage"] != "local" || list["usage"] != nil || len(list["items"].([]map[string]any)) != 0 {
		t.Fatalf("empty list: %+v", list)
	}
	id := mustRPC(t, s, "media.add", map[string]any{"path": path}).(map[string]any)["id"].(string)
	if !log.has("media.changed") {
		t.Fatal("media.add should emit media.changed")
	}
	items := mustRPC(t, s, "media.list", nil).(map[string]any)["items"].([]map[string]any)
	if len(items) != 1 || items[0]["id"] != id || items[0]["type"] != "photo" || items[0]["name"] != "Lake" ||
		items[0]["space"] != "default" || items[0]["size"] != int64(len(img)) || !strings.HasPrefix(items[0]["thumb"].(string), "data:image/jpeg;base64,") {
		t.Fatalf("items: %+v", items)
	}

	read := mustRPC(t, s, "media.read", map[string]any{"id": id, "offset": 4, "length": 12}).(map[string]any)
	data, _ := base64.StdEncoding.DecodeString(read["data"].(string))
	if !bytes.Equal(data, img[4:16]) || read["total"] != int64(len(img)) || read["mime"] != "image/png" {
		t.Fatalf("read: %+v", read)
	}
	if _, err := rpc(t, s, "media.read", map[string]any{"id": "nope"}); rpcCode(err) != "not_found" {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := rpc(t, s, "media.add", map[string]any{"path": filepath.Join(dir, "missing.png")}); rpcCode(err) != "not_found" {
		t.Fatalf("missing file: %v", err)
	}

	mustRPC(t, s, "media.rename", map[string]any{"id": id, "name": "Lake at dawn"})
	out := filepath.Join(dir, "out.png")
	mustRPC(t, s, "media.export", map[string]any{"id": id, "path": out})
	if got, _ := os.ReadFile(out); !bytes.Equal(got, img) {
		t.Fatal("export differs")
	}

	// A file password.
	mustRPC(t, s, "media.setFilePassword", map[string]any{"id": id, "password": "pic pw"})
	s.media.Reset()
	if _, err := rpc(t, s, "media.read", map[string]any{"id": id}); rpcCode(err) != "file_locked" {
		t.Fatalf("locked file: %v", err)
	}
	if _, err := rpc(t, s, "media.unlockFile", map[string]any{"id": id, "password": "x"}); rpcCode(err) != "wrong_password" {
		t.Fatalf("wrong file password: %v", err)
	}
	mustRPC(t, s, "media.unlockFile", map[string]any{"id": id, "password": "pic pw"})
	mustRPC(t, s, "media.read", map[string]any{"id": id, "length": 4})

	// The Vault gate.
	if _, err := rpc(t, s, "media.setLock", map[string]any{"mode": "password", "password": "gate", "current": "wrong"}); rpcCode(err) != "wrong_password" {
		t.Fatalf("setLock without the master password: %v", err)
	}
	mustRPC(t, s, "media.setLock", map[string]any{"mode": "password", "password": "gate", "current": pass})
	mustRPC(t, s, "media.lockGate", nil)
	list = mustRPC(t, s, "media.list", nil).(map[string]any)
	if lock := list["lock"].(map[string]any); lock["mode"] != "password" || lock["open"] != false || len(list["items"].([]map[string]any)) != 0 {
		t.Fatalf("closed gate list: %+v", list)
	}
	if _, err := rpc(t, s, "media.read", map[string]any{"id": id}); rpcCode(err) != "media_locked" {
		t.Fatalf("read behind the gate: %v", err)
	}
	if _, err := rpc(t, s, "media.unlockGate", map[string]any{"password": "nope"}); rpcCode(err) != "wrong_password" {
		t.Fatalf("wrong gate password: %v", err)
	}
	mustRPC(t, s, "media.unlockGate", map[string]any{"password": "gate"})
	// Locking the vault closes the gate again.
	mustRPC(t, s, "vault.lock", nil)
	mustRPC(t, s, "vault.unlock", map[string]any{"password": pass})
	if lock := mustRPC(t, s, "media.list", nil).(map[string]any)["lock"].(map[string]any); lock["open"] != false {
		t.Fatal("the gate should close when the vault locks")
	}
	mustRPC(t, s, "media.unlockGate", map[string]any{"password": "gate"})
	mustRPC(t, s, "media.setLock", map[string]any{"mode": "none", "current": pass})

	mustRPC(t, s, "media.delete", map[string]any{"id": id})
	if items := mustRPC(t, s, "media.list", nil).(map[string]any)["items"].([]map[string]any); len(items) != 0 {
		t.Fatal("delete should remove the file")
	}
}

func TestDesktopCloudCacheOfflineUnlock(t *testing.T) {
	dir := syncTestEnv(t)
	fake := syncfake.New(t)
	const pass = "Offline-Unlock-Pass-7!"
	s, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": pass, "name": "Cloud"})
	mustRPC(t, s, "item.add", map[string]any{"type": "password", "space": "default", "f": map[string]any{"account": "Mail", "username": "me", "password": "m-1"}})
	mustRPC(t, s, "account.signUp", map[string]any{"email": "offline@example.com"})
	if src.VaultExists(s.vaultPath) || !src.HasCloudCache(s.vaultPath) {
		t.Fatal("sign-up should move the device to cloud-only with an offline copy")
	}

	mustRPC(t, s, "vault.lock", nil)
	fake.SetOffline(true)
	if _, err := rpc(t, s, "vault.unlock", map[string]any{"password": "wrong password"}); rpcCode(err) != "wrong_password" {
		t.Fatalf("offline wrong password: %v", err)
	}
	mustRPC(t, s, "vault.unlock", map[string]any{"password": pass})
	s.mu.Lock()
	n := len(s.vault.Entries)
	s.mu.Unlock()
	if n != 1 {
		t.Fatal("the offline copy should have the item")
	}
	fake.SetOffline(false)
}

// A video's length comes from the app, which plays it to make a thumbnail.
func TestDesktopMediaDuration(t *testing.T) {
	dir := syncTestEnv(t)
	s, _ := newSyncDesktop(t, filepath.Join(dir, "v"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": "Media-Duration-Pass-1!", "name": "Media"})
	path, _ := testPNGFile(t, dir)
	mustRPC(t, s, "media.add", map[string]any{"path": path, "name": "Clip", "mime": "video/mp4", "duration": 42.5})
	mustRPC(t, s, "media.add", map[string]any{"path": path, "name": "Photo", "duration": 42.5})
	want := map[string]float64{"Clip": 42.5, "Photo": 0}
	for _, it := range mustRPC(t, s, "media.list", nil).(map[string]any)["items"].([]map[string]any) {
		if it["duration"] != want[it["name"].(string)] {
			t.Errorf("%s: duration %v, want %v", it["name"], it["duration"], want[it["name"].(string)])
		}
	}
}

// Exporting into a folder keeps the file's name and never replaces a file.
func TestDesktopMediaExportToFolder(t *testing.T) {
	dir := syncTestEnv(t)
	s, _ := newSyncDesktop(t, filepath.Join(dir, "v"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": "Media-Export-Pass-1!", "name": "Media"})
	path, img := testPNGFile(t, dir)
	id := mustRPC(t, s, "media.add", map[string]any{"path": path}).(map[string]any)["id"].(string)
	out := t.TempDir()
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	for _, want := range []string{base, strings.TrimSuffix(base, ext) + " (2)" + ext} {
		got := mustRPC(t, s, "media.export", map[string]any{"id": id, "dir": out}).(map[string]any)["path"]
		if got != filepath.Join(out, want) {
			t.Fatalf("exported to %v, want %s", got, want)
		}
		if b, err := os.ReadFile(filepath.Join(out, want)); err != nil || !bytes.Equal(b, img) {
			t.Fatalf("%s: %v", want, err)
		}
	}
	if _, err := rpc(t, s, "media.export", map[string]any{"id": "nope", "dir": out}); rpcCode(err) != "not_found" {
		t.Fatalf("unknown id: %v", err)
	}
}

func TestDesktopLegacyCloudDeviceConverts(t *testing.T) {
	dir := syncTestEnv(t)
	_ = syncfake.New(t)
	const pass = "Legacy-Convert-Pass-3!"
	s, _ := newSyncDesktop(t, filepath.Join(dir, "a"))
	mustRPC(t, s, "vault.setup", map[string]any{"password": pass, "name": "Legacy"})
	path, _ := testPNGFile(t, dir)
	mustRPC(t, s, "media.add", map[string]any{"path": path})
	mustRPC(t, s, "account.signUp", map[string]any{"email": "legacy@example.com"})
	mustRPC(t, s, "vault.lock", nil)

	// Turn the device back into a pre-cloud-only one: vault.dat with sync,
	// no cloud.json or offline copy.
	cache, err := os.ReadFile(src.CloudCachePath(s.vaultPath))
	if err != nil {
		t.Fatal(err)
	}
	v, err := src.DecryptVault(cache, pass, 1)
	if err != nil {
		t.Fatal(err)
	}
	v.Sync.CloudOnly, v.Sync.Notice = false, ""
	data, err := src.EncryptVault(v, pass)
	if err != nil {
		t.Fatal(err)
	}
	src.RemoveCloudFiles(s.vaultPath)
	if err := os.WriteFile(s.vaultPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	mustRPC(t, s, "vault.unlock", map[string]any{"password": pass})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && (src.VaultExists(s.vaultPath) || !src.HasCloudCache(s.vaultPath)) {
		time.Sleep(50 * time.Millisecond)
	}
	if src.VaultExists(s.vaultPath) || !src.HasCloudPointer(s.vaultPath) || !src.HasCloudCache(s.vaultPath) {
		t.Fatal("a legacy device should convert to cloud-only after unlocking")
	}
	st := asStatus(t, mustRPC(t, s, "account.status", nil))
	if st.ConvertedNotice == nil || *st.ConvertedNotice == "" || st.Storage != "cloud" || !st.OfflineCopy {
		t.Fatalf("status after converting: notice=%v storage=%q offline=%v", st.ConvertedNotice, st.Storage, st.OfflineCopy)
	}
	mustRPC(t, s, "account.dismissNotice", nil)
	if st := asStatus(t, mustRPC(t, s, "account.status", nil)); st.ConvertedNotice != nil {
		t.Fatal("dismissNotice should clear the notice")
	}
	// The file went to the cloud too.
	items := mustRPC(t, s, "media.list", nil).(map[string]any)["items"].([]map[string]any)
	if len(items) != 1 || items[0]["remote"] != true {
		t.Fatalf("the inline file should be uploaded: %+v", items)
	}
}
