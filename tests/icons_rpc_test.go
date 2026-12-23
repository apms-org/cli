package apm_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func seedIcon(t *testing.T, dir, host string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(host))
	name := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(dir, name+".img"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"host": host, "type": "image/png", "fetchedAt": time.Now().UTC(), "ok": true})
	if err := os.WriteFile(filepath.Join(dir, name+".json"), meta, 0o600); err != nil {
		t.Fatal(err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
}

func TestDesktopIcons_RPCAndBridge(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("config path differs on Windows")
	}
	e, c, b := startBridgeEnv(t)
	dir := filepath.Join(filepath.Dir(bridgeTokenPath(t, e.dir)), "icons")
	png := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), make([]byte, 32)...)
	uri := seedIcon(t, dir, "github.com", png)

	hosts := []string{"github.com", "vercel.com", "localhost", "10.0.0.1", "printer.local", "github.com"}
	res := c.ok("icons.get", map[string]any{"hosts": hosts})
	if strings.Join(keysOf(res), ",") != "icons,pending" {
		t.Fatalf("icons.get keys = %v", keysOf(res))
	}
	icons := res["icons"].(map[string]any)
	if len(icons) != 5 || icons["github.com"] != uri || icons["vercel.com"] != nil || icons["localhost"] != nil || icons["10.0.0.1"] != nil {
		t.Fatalf("icons.get while locked = %v", icons)
	}
	if p, ok := res["pending"].([]any); !ok || len(p) != 0 {
		t.Fatalf("offline pending = %v", res["pending"])
	}
	many := make([]string, 301)
	for i := range many {
		many[i] = "h.example"
	}
	c.fails("icons.get", map[string]any{"hosts": many}, "invalid")
	c.fails("icons.get", map[string]any{"hosts": "github.com"}, "invalid")

	b.fails("POST", "/api/icons", map[string]any{"hosts": []string{"github.com"}}, 423, "locked")
	newBridgeTester(t, b.port, "").fails("POST", "/api/icons", map[string]any{"hosts": []string{"github.com"}}, 401, "unauthorized")

	snap := setupDesktopVault(t, c)
	if snap["settings"].(map[string]any)["siteIcons"] != "on" {
		t.Fatalf("siteIcons default = %v", snap["settings"])
	}
	br := b.ok("POST", "/api/icons", map[string]any{"hosts": []string{"github.com", "mail.google.com"}})
	if strings.Join(keysOf(br), ",") != "icons,ok,pending" {
		t.Fatalf("/api/icons keys = %v", keysOf(br))
	}
	bi := br["icons"].(map[string]any)
	if bi["github.com"] != uri || bi["mail.google.com"] != nil || len(br["pending"].([]any)) != 0 {
		t.Fatalf("/api/icons = %v", br)
	}
	b.fails("POST", "/api/icons", map[string]any{"hosts": many}, 400, "invalid")

	c.ok("vault.settings", map[string]any{"patch": map[string]any{"siteIcons": "off"}})
	if res := c.ok("icons.get", map[string]any{"hosts": []string{"github.com"}}); res["icons"].(map[string]any)["github.com"] != uri {
		t.Fatalf("the cache is still served with siteIcons off: %v", res)
	}

	if res := c.ok("icons.clear", map[string]any{}); res["ok"] != true || len(res) != 1 {
		t.Fatalf("icons.clear = %v", res)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("icons.clear should delete the cache: %v", err)
	}
	if res := c.ok("icons.get", map[string]any{"hosts": []string{"github.com"}}); res["icons"].(map[string]any)["github.com"] != nil {
		t.Fatalf("cleared icon still served: %v", res)
	}
	c.ok("vault.lock", nil)
	c.ok("icons.clear", nil)
	for _, ev := range c.events {
		if ev["event"] == "icons.updated" {
			t.Fatalf("no fetch may run offline: %v", ev)
		}
	}
}
