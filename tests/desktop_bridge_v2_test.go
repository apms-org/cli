package apm_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	src "github.com/aaravmaloo/apm/src"
	"github.com/pquerna/otp/totp"
)

type bridgeResult struct {
	code   int
	header http.Header
	raw    []byte
	body   map[string]any
}

type bridgeTester struct {
	t       *testing.T
	port    int
	token   string
	origin  string
	client  string
	host    string
	records [][]byte
}

func newBridgeTester(t *testing.T, port int, token string) *bridgeTester {
	return &bridgeTester{t: t, port: port, token: token}
}

func (b *bridgeTester) do(method, path string, body any) bridgeResult {
	b.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(mustJSON(b.t, body))
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", b.port, path), reader)
	if err != nil {
		b.t.Fatal(err)
	}
	if b.host != "" {
		req.Host = b.host
	}
	if b.token != "" {
		req.Header.Set("x-apm-token", b.token)
	}
	if b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	if b.client != "" {
		req.Header.Set("x-apm-client", b.client)
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatalf("bridge %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	b.records = append(b.records, raw)
	out := bridgeResult{code: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.body)
	}
	return out
}

func (b *bridgeTester) ok(method, path string, body any) map[string]any {
	b.t.Helper()
	res := b.do(method, path, body)
	if res.code != 200 || res.body["ok"] != true {
		b.t.Fatalf("%s %s = %d %s", method, path, res.code, res.raw)
	}
	return res.body
}

func (b *bridgeTester) fails(method, path string, body any, status int, code string) map[string]any {
	b.t.Helper()
	res := b.do(method, path, body)
	if res.code != status || res.body["ok"] != false || res.body["code"] != code {
		b.t.Fatalf("%s %s = %d %s, want %d %s", method, path, res.code, res.raw, status, code)
	}
	if msg, _ := res.body["error"].(string); msg == "" {
		b.t.Fatalf("%s %s: failure without an error message: %s", method, path, res.raw)
	}
	return res.body
}

func (c *desktopClient) eventsAfter(n int, name string) []map[string]any {
	c.ok("app.hello", nil)
	out := []map[string]any{}
	for _, ev := range c.events[n:] {
		if ev["event"] == name {
			data, _ := ev["data"].(map[string]any)
			out = append(out, data)
		}
	}
	return out
}

func startBridgeEnv(t *testing.T) (*desktopEnv, *desktopClient, *bridgeTester) {
	t.Helper()
	e := newDesktopEnv(t)
	c := startDesktop(t, e)
	c.ok("app.hello", nil)
	waitForBridge(t, e.port)
	token := c.ok("bridge.info", nil)["token"].(string)
	return e, c, newBridgeTester(t, e.port, token)
}

func objectKeys(v any) []string {
	m, _ := v.(map[string]any)
	return keysOf(m)
}

func listOf(v any) []map[string]any {
	raw, _ := v.([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func unb64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("not base64url: %q", s)
	}
	return b
}

func TestDesktopBridgeV2_Transport(t *testing.T) {
	_, c, b := startBridgeEnv(t)

	anon := newBridgeTester(t, b.port, "")
	info := anon.ok("GET", "/api/info", nil)
	if info["name"] != "APM" || info["api"].(float64) != 2 || info["unlocked"] != false || info["version"] == "" {
		t.Fatalf("/api/info = %v", info)
	}

	web := newBridgeTester(t, b.port, b.token)
	web.origin = "https://evil.example"
	web.fails("GET", "/api/info", nil, 403, "forbidden_origin")
	web.fails("GET", "/api/status", nil, 403, "forbidden_origin")
	web.origin = "null"
	web.fails("POST", "/api/pair/start", map[string]any{"client": "x"}, 403, "forbidden_origin")
	res := web.do("OPTIONS", "/api/status", nil)
	if res.code != 403 || res.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight from a web origin = %d %v", res.code, res.header)
	}

	rebind := newBridgeTester(t, b.port, b.token)
	rebind.host = fmt.Sprintf("evil.example:%d", b.port)
	rebind.fails("GET", "/api/info", nil, 403, "forbidden_host")
	rebind.host = fmt.Sprintf("127.0.0.1:%d", b.port+1)
	rebind.fails("GET", "/api/status", nil, 403, "forbidden_host")
	rebind.host = fmt.Sprintf("localhost:%d", b.port)
	rebind.ok("GET", "/api/status", nil)

	for _, origin := range []string{"chrome-extension://abcdefghijklmnop", "moz-extension://1234-5678", "safari-web-extension://ABCD"} {
		ext := newBridgeTester(t, b.port, b.token)
		ext.origin = origin
		pre := ext.do("OPTIONS", "/api/status", nil)
		if pre.code != 204 || pre.header.Get("Access-Control-Allow-Origin") != origin {
			t.Fatalf("preflight for %s = %d %v", origin, pre.code, pre.header)
		}
		if !strings.Contains(pre.header.Get("Vary"), "Origin") || !strings.Contains(pre.header.Get("Access-Control-Allow-Headers"), "x-apm-client") || !strings.Contains(pre.header.Get("Access-Control-Allow-Headers"), "x-apm-token") || !strings.Contains(pre.header.Get("Access-Control-Allow-Methods"), "POST") {
			t.Fatalf("preflight headers for %s: %v", origin, pre.header)
		}
		got := ext.do("GET", "/api/status", nil)
		if got.code != 200 || got.header.Get("Access-Control-Allow-Origin") != origin {
			t.Fatalf("CORS echo for %s = %d %v", origin, got.code, got.header)
		}
		ext.token = ""
		unauth := ext.do("GET", "/api/status", nil)
		if unauth.code != 401 || unauth.header.Get("Access-Control-Allow-Origin") != origin {
			t.Fatalf("401 must still carry CORS headers: %d %v", unauth.code, unauth.header)
		}
	}
	for _, r := range []bridgeResult{anon.do("GET", "/api/info", nil), b.do("GET", "/api/status", nil)} {
		if r.header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("no Origin header must not produce CORS headers: %v", r.header)
		}
	}

	anon.fails("GET", "/api/status", nil, 401, "unauthorized")
	wrong := newBridgeTester(t, b.port, strings.Repeat("0", 64))
	wrong.fails("GET", "/api/status", nil, 401, "unauthorized")
	wrong.fails("GET", "/api/entries", nil, 401, "unauthorized")

	b.fails("GET", "/api/entries", nil, 404, "not_found")
	b.fails("GET", "/api/credentials?rpId=github.com", nil, 404, "not_found")
	b.fails("POST", "/api/passkeys", map[string]any{"passkey": map[string]any{"credentialId": "x"}}, 404, "not_found")
	b.fails("POST", "/api/passkeys/use", map[string]any{"credentialId": "x", "signCount": 9}, 404, "not_found")
	b.fails("GET", "/api/nothing-here", nil, 404, "not_found")

	status := b.ok("GET", "/api/status", nil)
	want := []string{"activeSpace", "cooldown", "exists", "failures", "items", "left", "name", "ok", "readonly", "settings", "spaces", "touchId", "unlocked", "version"}
	if got := keysOf(status); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("status keys = %v", got)
	}
	if status["exists"] != false || status["unlocked"] != false || status["items"].(float64) != 0 || status["settings"] != nil || len(status["spaces"].([]any)) != 0 || status["left"].(float64) != 3 {
		t.Fatalf("status before setup: %v", status)
	}
	if tid := status["touchId"].(map[string]any); tid["available"] != false || tid["configured"] != false {
		t.Fatalf("touchId must be off in tests: %v", tid)
	}

	big := strings.Repeat("a", (1<<20)+10)
	b.fails("POST", "/api/unlock", map[string]any{"password": big}, 400, "invalid")
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/unlock", b.port), strings.NewReader("not json"))
	req.Header.Set("x-apm-token", b.token)
	req.Header.Set("content-type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("non-JSON body = %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/unlock", b.port), strings.NewReader(`{"password":"x"}`))
	req.Header.Set("x-apm-token", b.token)
	req.Header.Set("content-type", "text/plain")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("text/plain body = %d", resp.StatusCode)
	}

	b.fails("POST", "/api/unlock/touchid", nil, 404, "no_vault")
	b.fails("POST", "/api/unlock", map[string]any{"password": "whatever"}, 404, "no_vault")
	b.fails("GET", "/api/items", nil, 423, "locked")

	seen := newBridgeTester(t, b.port, b.token)
	seen.origin = "chrome-extension://abcdefghijklmnop"
	seen.client = "Chrome 131 on macOS"
	seen.ok("GET", "/api/status", nil)
	bi := c.ok("bridge.info", nil)
	last, _ := bi["lastSeen"].(map[string]any)
	if last == nil || last["client"] != "Chrome 131 on macOS" || last["origin"] != "chrome-extension://abcdefghijklmnop" || last["ts"].(float64) < float64(time.Now().Add(-time.Minute).UnixMilli()) {
		t.Fatalf("bridge.info lastSeen = %v", bi["lastSeen"])
	}
	if _, ok := bi["pair"]; !ok || bi["pair"] != nil {
		t.Fatalf("bridge.info pair should be null: %v", bi)
	}
	if acts := c.eventsAfter(0, "bridge.activity"); len(acts) == 0 {
		t.Fatalf("expected a bridge.activity event")
	}
	before := len(c.eventsAfter(0, "bridge.activity"))
	seen.ok("GET", "/api/status", nil)
	if after := len(c.eventsAfter(0, "bridge.activity")); after != before {
		t.Fatalf("bridge.activity must be throttled: %d then %d", before, after)
	}

	if token := c.ok("bridge.info", nil)["token"].(string); token != b.token {
		t.Fatalf("bridge.info token changed unexpectedly")
	}
}

func bridgeTokenPath(t *testing.T, root string) string {
	t.Helper()
	home := filepath.Join(root, "home")
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "apm", "bridge_token")
	case "windows":
		return ""
	}
	return filepath.Join(home, ".config", "apm", "bridge_token")
}

func TestDesktopBridgeV2_TokenFileReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("token path differs on Windows")
	}
	e, c, b := startBridgeEnv(t)
	file := bridgeTokenPath(t, e.dir)
	data, err := os.ReadFile(file)
	if err != nil || strings.TrimSpace(string(data)) != b.token {
		t.Fatalf("token file %s = %q, %v", file, data, err)
	}
	fresh := strings.Repeat("ab", 32)
	if err := os.WriteFile(file, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(3 * time.Second)
	if err := os.Chtimes(file, later, later); err != nil {
		t.Fatal(err)
	}
	b.fails("GET", "/api/status", nil, 401, "unauthorized")
	newBridgeTester(t, e.port, fresh).ok("GET", "/api/status", nil)
	if got := c.ok("bridge.info", nil)["token"]; got != fresh {
		t.Fatalf("bridge.info should report the reloaded token, got %v", got)
	}
}

func TestDesktopBridgeV2_Pairing(t *testing.T) {
	_, c, b := startBridgeEnv(t)
	anon := newBridgeTester(t, b.port, "")
	anon.origin = "chrome-extension://abcdefghijklmnop"

	mark := len(c.events)
	start := anon.ok("POST", "/api/pair/start", map[string]any{"client": "Chrome 131 on macOS"})
	id, _ := start["id"].(string)
	code, _ := start["code"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) || !regexp.MustCompile(`^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{6}$`).MatchString(code) {
		t.Fatalf("pair/start = %v", start)
	}
	exp := start["expires"].(float64)
	if exp < float64(time.Now().Add(100*time.Second).UnixMilli()) || exp > float64(time.Now().Add(125*time.Second).UnixMilli()) {
		t.Fatalf("expires should be about 120 s away: %v", exp)
	}
	evs := c.eventsAfter(mark, "bridge.pair")
	if len(evs) != 1 || evs[0]["id"] != id || evs[0]["code"] != code || evs[0]["client"] != "Chrome 131 on macOS" || evs[0]["expires"].(float64) != exp {
		t.Fatalf("bridge.pair events = %v", evs)
	}
	pair, _ := c.ok("bridge.info", nil)["pair"].(map[string]any)
	if pair == nil || pair["id"] != id || pair["code"] != code {
		t.Fatalf("bridge.info pair = %v", pair)
	}
	if st := anon.ok("GET", "/api/pair/poll?id="+id, nil); st["status"] != "pending" || st["token"] != nil {
		t.Fatalf("poll before approval = %v", st)
	}
	anon.fails("GET", "/api/pair/poll?id=0000000000000000", nil, 404, "not_found")

	mark = len(c.events)
	res := c.ok("bridge.pairRespond", map[string]any{"id": id, "allow": true})
	if res["ok"] != true || res["status"] != "approved" {
		t.Fatalf("pairRespond = %v", res)
	}
	done := c.eventsAfter(mark, "bridge.pairDone")
	if len(done) != 1 || done[0]["id"] != id || done[0]["status"] != "approved" {
		t.Fatalf("bridge.pairDone = %v", done)
	}
	if again := c.ok("bridge.pairRespond", map[string]any{"id": id, "allow": false}); again["status"] != "approved" {
		t.Fatalf("a second answer must not change the outcome: %v", again)
	}
	got := anon.ok("GET", "/api/pair/poll?id="+id, nil)
	if got["status"] != "approved" || got["token"] != b.token {
		t.Fatalf("poll after approval = %v", got)
	}
	anon.fails("GET", "/api/pair/poll?id="+id, nil, 404, "not_found")
	paired := newBridgeTester(t, b.port, got["token"].(string))
	paired.origin = anon.origin
	if st := paired.ok("GET", "/api/status", nil); st["unlocked"] != false {
		t.Fatalf("status with the paired token = %v", st)
	}

	mark = len(c.events)
	first := anon.ok("POST", "/api/pair/start", map[string]any{"client": "Firefox"})
	second := anon.ok("POST", "/api/pair/start", nil)
	cancelled := c.eventsAfter(mark, "bridge.pairDone")
	if len(cancelled) != 1 || cancelled[0]["id"] != first["id"] || cancelled[0]["status"] != "cancelled" {
		t.Fatalf("a new start should cancel the old request: %v", cancelled)
	}
	anon.fails("GET", "/api/pair/poll?id="+first["id"].(string), nil, 404, "not_found")
	pending := c.eventsAfter(mark, "bridge.pair")
	if len(pending) != 2 || pending[1]["client"] != "A browser" {
		t.Fatalf("pair without a client name: %v", pending)
	}

	res = c.ok("bridge.pairRespond", map[string]any{"id": second["id"], "allow": false})
	if res["status"] != "denied" {
		t.Fatalf("deny = %v", res)
	}
	denied := anon.ok("GET", "/api/pair/poll?id="+second["id"].(string), nil)
	if denied["status"] != "denied" || denied["token"] != nil {
		t.Fatalf("poll after deny = %v", denied)
	}
	if bytes.Contains(anon.records[len(anon.records)-1], []byte(b.token)) {
		t.Fatalf("a denied poll leaked the token")
	}
	anon.fails("GET", "/api/pair/poll?id="+second["id"].(string), nil, 404, "not_found")
	c.fails("bridge.pairRespond", map[string]any{"id": "0000000000000000", "allow": true}, "not_found")
	if p := c.ok("bridge.info", nil)["pair"]; p != nil {
		t.Fatalf("no request should be pending: %v", p)
	}

	anon.ok("POST", "/api/pair/start", map[string]any{"client": "Edge"})
	anon.ok("POST", "/api/pair/start", map[string]any{"client": "Edge"})
	limited := anon.fails("POST", "/api/pair/start", map[string]any{"client": "Edge"}, 429, "cooldown")
	if data, _ := limited["data"].(map[string]any); data == nil || data["wait"].(float64) < 1 {
		t.Fatalf("cooldown without data.wait: %v", limited)
	}
	for _, r := range anon.records {
		if bytes.Contains(r, []byte(b.token)) && !bytes.Contains(r, []byte(`"approved"`)) {
			t.Fatalf("token leaked outside the approved poll: %s", r)
		}
	}

	setupDesktopVault(t, c)
	snap := c.ok("vault.snapshot", nil)
	actions := []string{}
	for _, a := range itemsOf(snap, "audit") {
		actions = append(actions, a["action"].(string)+":"+a["details"].(string))
	}
	joined := strings.Join(actions, "\n")
	if !strings.Contains(joined, "BRIDGE_PAIRED:Chrome 131 on macOS") || !strings.Contains(joined, "BRIDGE_PAIR_DENIED:A browser") {
		t.Fatalf("pairing audit entries missing:\n%s", joined)
	}
}

func TestDesktopBridgeV2_UnlockAndLock(t *testing.T) {
	_, c, b := startBridgeEnv(t)
	setupDesktopVault(t, c)
	c.ok("item.add", map[string]any{"type": "note", "f": map[string]any{"name": "Runbook", "content": "steps"}})
	c.ok("vault.lock", nil)

	status := b.ok("GET", "/api/status", nil)
	if status["exists"] != true || status["unlocked"] != false || status["readonly"] != false || status["items"].(float64) != 0 || status["settings"] != nil || len(status["spaces"].([]any)) != 0 || status["activeSpace"] != "" || status["name"] != "" || status["cooldown"].(float64) != 0 || status["left"].(float64) != 3 || status["failures"].(float64) != 0 {
		t.Fatalf("locked status = %v", status)
	}
	b.fails("GET", "/api/items", nil, 423, "locked")
	b.fails("GET", "/api/totp", nil, 423, "locked")
	b.fails("POST", "/api/passkeys/assert", map[string]any{}, 423, "locked")
	b.fails("POST", "/api/unlock", map[string]any{}, 400, "invalid")
	b.fails("POST", "/api/unlock/touchid", nil, 400, "touchid_unavailable")

	fail := b.fails("POST", "/api/unlock", map[string]any{"password": "wrong-password"}, 401, "wrong_password")
	if data, _ := fail["data"].(map[string]any); data == nil || data["failures"].(float64) != 1 || data["wait"].(float64) != 0 {
		t.Fatalf("wrong_password data = %v", fail["data"])
	}
	if st := b.ok("GET", "/api/status", nil); st["left"].(float64) != 2 || st["failures"].(float64) != 1 {
		t.Fatalf("status after one failure = %v", st)
	}

	mark := len(c.events)
	res := b.ok("POST", "/api/unlock", map[string]any{"password": desktopPassword})
	st, _ := res["status"].(map[string]any)
	if st == nil || st["unlocked"] != true || st["items"].(float64) != 1 || st["name"] != "Test vault" || st["left"].(float64) != 3 || st["failures"].(float64) != 0 {
		t.Fatalf("unlock status = %v", res)
	}
	settings, _ := st["settings"].(map[string]any)
	if strings.Join(keysOf(settings), ",") != "inactivity,sessionTimeout" || settings["inactivity"] != "15" || settings["sessionTimeout"] != "60" {
		t.Fatalf("settings = %v", settings)
	}
	spaces := listOf(st["spaces"])
	if len(spaces) != 2 || spaces[0]["id"] != "Work" || spaces[0]["name"] != "Work" || len(spaces[0]) != 2 {
		t.Fatalf("spaces = %v", st["spaces"])
	}
	unlocked := c.eventsAfter(mark, "vault.unlocked")
	if len(unlocked) != 1 || unlocked[0]["via"] != "browser" {
		t.Fatalf("vault.unlocked events = %v", unlocked)
	}
	if snap, _ := unlocked[0]["snapshot"].(map[string]any); snap == nil || findItem(snap, "note", "Runbook") == nil {
		t.Fatalf("vault.unlocked must carry a snapshot")
	}
	c.ok("vault.snapshot", nil)
	c.ok("vault.settings", map[string]any{"patch": map[string]any{"inactivity": "45"}})
	if st := b.ok("GET", "/api/status", nil); st["settings"].(map[string]any)["inactivity"] != "45" {
		t.Fatalf("status settings should follow the vault: %v", st["settings"])
	}

	mark = len(c.events)
	lock := b.ok("POST", "/api/lock", nil)
	if strings.Join(keysOf(lock), ",") != "ok" {
		t.Fatalf("lock result = %v", lock)
	}
	locked := c.eventsAfter(mark, "vault.locked")
	if len(locked) != 1 || locked[0]["reason"] != "Locked from the browser" {
		t.Fatalf("vault.locked events = %v", locked)
	}
	c.fails("vault.snapshot", nil, "locked")
	if st := b.ok("GET", "/api/status", nil); st["unlocked"] != false {
		t.Fatalf("status after lock = %v", st)
	}
}

func TestDesktopBridgeV2_Cooldown(t *testing.T) {
	_, c, b := startBridgeEnv(t)
	setupDesktopVault(t, c)
	c.ok("vault.lock", nil)
	// The first three wrong passwords are free, the fourth starts a wait.
	for i := 1; i <= 3; i++ {
		fail := b.fails("POST", "/api/unlock", map[string]any{"password": fmt.Sprintf("nope-%d", i)}, 401, "wrong_password")
		if data, _ := fail["data"].(map[string]any); data == nil || data["failures"].(float64) != float64(i) || data["wait"].(float64) != 0 {
			t.Fatalf("wrong_password %d data = %v", i, fail["data"])
		}
	}
	fourth := b.fails("POST", "/api/unlock", map[string]any{"password": "nope-4"}, 401, "wrong_password")
	if data, _ := fourth["data"].(map[string]any); data == nil || data["failures"].(float64) != 4 || data["wait"].(float64) != 30 {
		t.Fatalf("fourth wrong_password data = %v", fourth["data"])
	}
	guard := b.fails("POST", "/api/unlock", map[string]any{"password": desktopPassword}, 429, "cooldown")
	if data, _ := guard["data"].(map[string]any); data == nil || data["wait"].(float64) < 1 || data["failures"].(float64) != 4 {
		t.Fatalf("guard cooldown data = %v", guard["data"])
	}
	if st := b.ok("GET", "/api/status", nil); st["cooldown"].(float64) < 1 || st["left"].(float64) != 0 || st["failures"].(float64) != 4 {
		t.Fatalf("status during cooldown = %v", st)
	}
	if st := c.ok("vault.status", nil); st["cooldown"].(float64) < 1 || st["failures"].(float64) != 4 {
		t.Fatalf("vault.status during cooldown = %v", st)
	}
}

type itemSeed struct {
	typ     string
	space   string
	f       map[string]any
	secrets []string
}

func TestDesktopBridgeV2_Items(t *testing.T) {
	_, c, b := startBridgeEnv(t)
	setupDesktopVault(t, c)
	photoBytes := []byte("fake png bytes for the bridge test!")
	docBytes := []byte("document bytes that must stay inside")
	seeds := []itemSeed{
		{"password", "Work", map[string]any{"account": "GitHub", "username": "octo", "password": "Gh-Secret-Pa55word-XYZ", "website": "https://www.github.com/login", "urls": []string{"gist.github.com"}}, []string{"Gh-Secret-Pa55word-XYZ"}},
		{"password", "", map[string]any{"account": "Bank", "username": "me@bank", "password": "Shared-Reuse-Pass-991", "website": "bank.example"}, []string{"Shared-Reuse-Pass-991"}},
		{"password", "", map[string]any{"account": "Forum", "username": "", "password": "Shared-Reuse-Pass-991", "website": "forum.example"}, nil},
		{"password", "", map[string]any{"account": "Gmail", "username": "me@gmail.com", "password": "Coral-Bison-Delta7-Frost", "website": "accounts.google.com"}, []string{"Coral-Bison-Delta7-Frost"}},
		{"password", "", map[string]any{"account": "Short", "username": "s", "password": "abc12", "website": "short.example"}, nil},
		{"password", "", map[string]any{"account": "NoLink", "username": "n", "password": "NoLink-Pass-Zeta-4471!", "website": "nolink.example"}, []string{"NoLink-Pass-Zeta-4471!"}},
		{"totp", "Work", map[string]any{"account": "GitHub", "secret": "JBSWY3DPEHPK3PXP", "domain": "github.com"}, []string{"JBSWY3DPEHPK3PXP"}},
		{"totp", "", map[string]any{"account": "Google", "secret": "GEZDGNBVGY3TQOJQ", "domain": "google.com"}, []string{"GEZDGNBVGY3TQOJQ"}},
		{"totp", "", map[string]any{"account": "forum", "secret": "MFRGGZDFMZTWQ2LK"}, []string{"MFRGGZDFMZTWQ2LK"}},
		{"note", "", map[string]any{"name": "Runbook", "content": "note-secret-content-7781"}, []string{"note-secret-content-7781"}},
		{"wifi", "Family", map[string]any{"ssid": "Home-5G", "password": "wifi-secret-violet-71", "security_type": "WPA3 Personal"}, []string{"wifi-secret-violet-71"}},
		{"apikey", "", map[string]any{"name": "Stripe", "service": "Stripe", "key": "sk_live_secret_4242"}, []string{"sk_live_secret_4242"}},
		{"cloud", "", map[string]any{"label": "AWS", "access_key": "AKIASECRETACCESS", "secret_key": "aws-secret-key-zz", "region": "ap-south-1"}, []string{"AKIASECRETACCESS", "aws-secret-key-zz"}},
		{"banking", "", map[string]any{"label": "Visa", "type": "Card", "details": "4111 9999 8888 7777", "cvv": "C9V7Q"}, []string{"4111 9999 8888 7777", "4111999988887777", "C9V7Q"}},
		{"recovery", "", map[string]any{"service": "GitHub codes", "codes": []string{"rc-secret-aaa1", "rc-secret-bbb2"}}, []string{"rc-secret-aaa1", "rc-secret-bbb2"}},
		{"ssh_key", "", map[string]any{"name": "homelab", "private_key": "ssh-ed25519 sshsecretbody123"}, []string{"sshsecretbody123"}},
		{"ssh_config", "", map[string]any{"alias": "box", "host": "10.0.0.2", "user": "root", "port": "2222", "private_key": "sshcfg-secret-key"}, []string{"sshcfg-secret-key"}},
		{"medical", "", map[string]any{"label": "Insurance", "insurance_id": "med-secret-555"}, []string{"med-secret-555"}},
		{"govid", "", map[string]any{"name": "Passport", "type": "Passport", "id_number": "P-secret-12345", "expiry": "2031-05-01"}, []string{"P-secret-12345"}},
		{"certificate", "", map[string]any{"label": "api.example.com", "issuer": "LE", "expiry": "2027-01-02", "cert_data": "cert-secret-data", "private_key": "cert-secret-key"}, []string{"cert-secret-data", "cert-secret-key"}},
		{"token", "", map[string]any{"name": "PAT", "token": "ghp_secret_token_1", "type": "PAT"}, []string{"ghp_secret_token_1"}},
		{"docker", "", map[string]any{"name": "Hub", "registry_url": "registry-1.docker.io", "username": "dock", "token": "docker-secret-tok"}, []string{"docker-secret-tok"}},
		{"cicd", "", map[string]any{"name": "Deploy", "webhook": "https://hooks.example/secret-hook-77", "env_vars": "SECRET_ENV_A=valA1,SECRET_ENV_B=valB2"}, []string{"secret-hook-77", "SECRET_ENV_A", "valB2"}},
		{"license", "", map[string]any{"product_name": "Sketch", "serial_key": "SERIAL-SECRET-99", "activation_info": "seat 1"}, []string{"SERIAL-SECRET-99"}},
		{"travel", "", map[string]any{"label": "Tokyo", "ticket_number": "TK-1", "booking_code": "BOOK-SECRET-7"}, []string{"BOOK-SECRET-7"}},
		{"photo", "", map[string]any{"name": "Passport scan", "file": map[string]any{"name": "scan.png", "data": base64.StdEncoding.EncodeToString(photoBytes)}}, []string{base64.StdEncoding.EncodeToString(photoBytes)}},
		{"document", "", map[string]any{"name": "Lease", "password": "doc-secret-pw", "file": map[string]any{"name": "lease.pdf", "data": base64.StdEncoding.EncodeToString(docBytes)}}, []string{"doc-secret-pw", base64.StdEncoding.EncodeToString(docBytes)}},
	}
	var secrets []string
	for _, s := range seeds {
		c.ok("item.add", map[string]any{"type": s.typ, "space": s.space, "f": s.f})
		secrets = append(secrets, s.secrets...)
	}
	noSecrets := func(label string, raw []byte) {
		t.Helper()
		for _, sec := range secrets {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("%s leaked secret %q", label, sec)
			}
		}
	}

	list := b.do("GET", "/api/items", nil)
	if list.code != 200 {
		t.Fatalf("/api/items = %d %s", list.code, list.raw)
	}
	noSecrets("/api/items", list.raw)
	items := listOf(list.body["items"])
	if len(items) != len(seeds) {
		t.Fatalf("/api/items returned %d items, want %d", len(items), len(seeds))
	}
	spaces := listOf(list.body["spaces"])
	if len(spaces) != 2 || spaces[1]["name"] != "Family" {
		t.Fatalf("/api/items spaces = %v", list.body["spaces"])
	}
	byKey := map[string]map[string]any{}
	for _, it := range items {
		byKey[it["type"].(string)+"/"+it["title"].(string)] = it
		want := []string{"created", "fav", "hasSecret", "health", "id", "modified", "passkeys", "space", "sub", "title", "totpId", "type", "urls", "used", "username"}
		if got := keysOf(it); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("summary keys = %v", got)
		}
	}
	item := func(key string) map[string]any {
		t.Helper()
		it, ok := byKey[key]
		if !ok {
			t.Fatalf("missing %s in /api/items", key)
		}
		return it
	}
	gh := item("password/GitHub")
	ghTotp := item("totp/GitHub")
	if gh["space"] != "Work" || gh["sub"] != "octo" || gh["username"] != "octo" || gh["hasSecret"] != true || gh["passkeys"].(float64) != 0 || gh["created"].(float64) == 0 {
		t.Fatalf("GitHub summary = %v", gh)
	}
	if urls := gh["urls"].([]any); len(urls) != 2 || urls[0] != "https://www.github.com/login" || urls[1] != "gist.github.com" {
		t.Fatalf("GitHub urls = %v", urls)
	}
	if gh["totpId"] != ghTotp["id"] {
		t.Fatalf("GitHub should link to its authenticator by host: %v vs %v", gh["totpId"], ghTotp["id"])
	}
	if item("password/Gmail")["totpId"] != item("totp/Google")["id"] {
		t.Fatalf("Gmail should link to Google by registrable domain")
	}
	if item("password/Forum")["totpId"] != item("totp/forum")["id"] {
		t.Fatalf("Forum should link to its authenticator by title")
	}
	if item("password/NoLink")["totpId"] != "" || item("password/Bank")["totpId"] != "" {
		t.Fatalf("unrelated logins must not link")
	}
	if urls := ghTotp["urls"].([]any); len(urls) != 1 || urls[0] != "github.com" || ghTotp["sub"] != "6 digits · 30s" || ghTotp["username"] != "" || ghTotp["health"] != nil {
		t.Fatalf("totp summary = %v", ghTotp)
	}
	if u := item("totp/forum")["urls"].([]any); len(u) != 0 {
		t.Fatalf("unlinked totp urls = %v", u)
	}

	health := func(key string) map[string]any {
		t.Helper()
		h, _ := item(key)["health"].(map[string]any)
		if h == nil {
			t.Fatalf("%s has no health", key)
		}
		return h
	}
	if h := health("password/Bank"); len(h["reused"].([]any)) != 1 || h["reused"].([]any)[0] != "Forum" || h["weak"] != false || h["bits"].(float64) != 135 || h["score"].(float64) != 4 {
		t.Fatalf("Bank health = %v", h)
	}
	if h := health("password/Forum"); len(h["reused"].([]any)) != 1 || h["reused"].([]any)[0] != "Bank" {
		t.Fatalf("Forum health = %v", h)
	}
	if h := health("password/Short"); h["weak"] != true || h["bits"].(float64) != 26 || h["score"].(float64) != 0 || len(h["reused"].([]any)) != 0 {
		t.Fatalf("Short health = %v", h)
	}
	// A long passphrase is not weak by Watchtower's rule, even with a low meter score.
	if h := health("password/Gmail"); h["weak"] != false || h["bits"].(float64) != 37 || h["score"].(float64) != 1 {
		t.Fatalf("Gmail health (passphrase) = %v", h)
	}
	if h := health("password/GitHub"); h["weak"] != false || h["bits"].(float64) != 141 {
		t.Fatalf("GitHub health = %v", h)
	}
	if h := health("wifi/Home-5G"); h["bits"].(float64) != 124 || h["weak"] != false {
		t.Fatalf("wifi health = %v", h)
	}
	for _, key := range []string{"note/Runbook", "apikey/Stripe", "totp/GitHub"} {
		if item(key)["health"] != nil {
			t.Fatalf("%s should have null health", key)
		}
	}

	subs := [][2]string{
		{"note/Runbook", ""},
		{"wifi/Home-5G", "Home-5G · WPA3 Personal"},
		{"medical/Insurance", ""},
		{"banking/Visa", "Card ···· 7777"},
		{"recovery/GitHub codes", "2 codes · 2 unused"},
		{"ssh_key/homelab", "ed25519"},
		{"ssh_config/box", "root@10.0.0.2:2222"},
		{"govid/Passport", "Passport · expires 2031"},
		{"certificate/api.example.com", "LE · expires 2027-01-02"},
		{"docker/Hub", "dock · registry-1.docker.io"},
		{"cicd/Deploy", "2 variables"},
		{"apikey/Stripe", "Stripe"},
		{"cloud/AWS", "ap-south-1"},
		{"photo/Passport scan", fmt.Sprintf("scan.png · %d B", len(photoBytes))},
		{"travel/Tokyo", "TK-1"},
		{"license/Sketch", "seat 1"},
		{"token/PAT", "PAT"},
	}
	for _, pair := range subs {
		if got := item(pair[0])["sub"]; got != pair[1] {
			t.Fatalf("sub for %s = %q, want %q", pair[0], got, pair[1])
		}
	}
	if item("docker/Hub")["username"] != "dock" || item("apikey/Stripe")["username"] != "" {
		t.Fatalf("username only for login and docker")
	}
	if item("photo/Passport scan")["hasSecret"] != false || item("note/Runbook")["hasSecret"] != true {
		t.Fatalf("hasSecret wrong")
	}

	wantLens := map[string]map[string]int{}
	wantLens["password/GitHub"] = map[string]int{"password": len("Gh-Secret-Pa55word-XYZ")}
	wantLens["cloud/AWS"] = map[string]int{"access_key": len("AKIASECRETACCESS"), "secret_key": len("aws-secret-key-zz")}
	wantLens["recovery/GitHub codes"] = map[string]int{"codes": len("rc-secret-aaa1\nrc-secret-bbb2")}
	wantLens["banking/Visa"] = map[string]int{"details": len("4111 9999 8888 7777"), "cvv": 5}
	wantLens["certificate/api.example.com"] = map[string]int{"cert_data": len("cert-secret-data"), "private_key": len("cert-secret-key")}
	wantLens["cicd/Deploy"] = map[string]int{"webhook": len("https://hooks.example/secret-hook-77"), "env_vars": len("SECRET_ENV_A=valA1,SECRET_ENV_B=valB2")}
	wantLens["note/Runbook"] = map[string]int{"content": len("note-secret-content-7781")}
	wantLens["document/Lease"] = map[string]int{"password": len("doc-secret-pw")}
	wantLens["medical/Insurance"] = map[string]int{"insurance_id": len("med-secret-555")}
	wantLens["photo/Passport scan"] = map[string]int{}
	for key, it := range byKey {
		res := b.do("GET", "/api/items/"+it["id"].(string), nil)
		if res.code != 200 {
			t.Fatalf("/api/items/%s = %d %s", it["id"], res.code, res.raw)
		}
		noSecrets("/api/items/"+key, res.raw)
		d := res.body["item"].(map[string]any)
		for _, k := range []string{"f", "secrets", "passkeyList", "versions", "totpId", "health", "sub"} {
			if _, ok := d[k]; !ok {
				t.Fatalf("detail %s missing %s", key, k)
			}
		}
		if lens, ok := wantLens[key]; ok {
			got := d["secrets"].(map[string]any)
			if len(got) != len(lens) {
				t.Fatalf("secrets for %s = %v, want %v", key, got, lens)
			}
			for k, n := range lens {
				if got[k] != float64(n) {
					t.Fatalf("secrets[%s] for %s = %v, want %d", k, key, got[k], n)
				}
				if d["f"].(map[string]any)[k] != "" {
					t.Fatalf("f.%s for %s must be blank", k, key)
				}
			}
		}
	}
	ghDetail := b.ok("GET", "/api/items/"+gh["id"].(string), nil)["item"].(map[string]any)
	if f := ghDetail["f"].(map[string]any); f["username"] != "octo" || f["website"] != "https://www.github.com/login" || f["password"] != "" {
		t.Fatalf("GitHub detail f = %v", f)
	}
	if ghDetail["versions"].(float64) != 0 || len(ghDetail["passkeyList"].([]any)) != 0 {
		t.Fatalf("GitHub detail = %v", ghDetail)
	}
	photo := b.ok("GET", "/api/items/"+item("photo/Passport scan")["id"].(string), nil)["item"].(map[string]any)
	if file := photo["f"].(map[string]any)["file"].(map[string]any); strings.Join(keysOf(file), ",") != "mime,name,size" || file["size"].(float64) != float64(len(photoBytes)) {
		t.Fatalf("photo file = %v", file)
	}
	b.fails("GET", "/api/items/0000000000000000", nil, 404, "not_found")

	rev := b.ok("POST", "/api/items/"+gh["id"].(string)+"/reveal", map[string]any{"key": "password"})
	if rev["value"] != "Gh-Secret-Pa55word-XYZ" {
		t.Fatalf("reveal = %v", rev)
	}
	rev = b.ok("POST", "/api/items/"+item("recovery/GitHub codes")["id"].(string)+"/reveal", map[string]any{"key": "codes"})
	if rev["value"] != "rc-secret-aaa1\nrc-secret-bbb2" {
		t.Fatalf("reveal list = %v", rev)
	}
	b.fails("POST", "/api/items/"+gh["id"].(string)+"/reveal", map[string]any{"key": "nope"}, 400, "invalid")
	b.fails("POST", "/api/items/"+item("photo/Passport scan")["id"].(string)+"/reveal", map[string]any{"key": "file"}, 400, "invalid")
	b.fails("POST", "/api/items/0000000000000000/reveal", map[string]any{"key": "password"}, 404, "not_found")
	if used := b.ok("GET", "/api/items/"+gh["id"].(string), nil)["item"].(map[string]any)["used"].(float64); used == 0 {
		t.Fatalf("reveal should record access")
	}

	fill := b.ok("POST", "/api/fill", map[string]any{"id": gh["id"]})
	if fill["id"] != gh["id"] || fill["username"] != "octo" || fill["password"] != "Gh-Secret-Pa55word-XYZ" {
		t.Fatalf("fill = %v", fill)
	}
	code := fill["totp"].(map[string]any)
	if !regexp.MustCompile(`^\d{6}$`).MatchString(code["code"].(string)) || code["remaining"].(float64) < 1 || code["remaining"].(float64) > 30 {
		t.Fatalf("fill totp = %v", code)
	}
	now := time.Now()
	expect := map[string]bool{}
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		v, _ := totp.GenerateCode("JBSWY3DPEHPK3PXP", now.Add(d))
		expect[v] = true
	}
	if !expect[code["code"].(string)] {
		t.Fatalf("fill code %v does not match the authenticator", code["code"])
	}
	if f := b.ok("POST", "/api/fill", map[string]any{"id": item("password/NoLink")["id"]}); f["totp"] != nil {
		t.Fatalf("fill without a linked authenticator = %v", f)
	}
	b.fails("POST", "/api/fill", map[string]any{"id": item("note/Runbook")["id"]}, 400, "not_login")
	b.fails("POST", "/api/fill", map[string]any{"id": "0000000000000000"}, 404, "not_found")

	codes := b.ok("GET", "/api/totp", nil)
	nowMs := codes["now"].(float64)
	cl := listOf(codes["codes"])
	if len(cl) != 3 {
		t.Fatalf("/api/totp = %v", codes)
	}
	secretsByID := map[string]string{ghTotp["id"].(string): "JBSWY3DPEHPK3PXP", item("totp/Google")["id"].(string): "GEZDGNBVGY3TQOJQ", item("totp/forum")["id"].(string): "MFRGGZDFMZTWQ2LK"}
	for _, entry := range cl {
		want := []string{"code", "domain", "id", "next", "period", "space", "step", "sub", "title"}
		if got := keysOf(entry); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("totp keys = %v", got)
		}
		step := int64(entry["step"].(float64))
		if step != int64(nowMs)/1000/30 || entry["period"].(float64) != 30 {
			t.Fatalf("step %d for now %v", step, nowMs)
		}
		sec := secretsByID[entry["id"].(string)]
		c1, _ := totp.GenerateCode(sec, time.Unix(step*30, 0))
		c2, _ := totp.GenerateCode(sec, time.Unix((step+1)*30, 0))
		if entry["code"] != c1 || entry["next"] != c2 || entry["code"] == entry["next"] || !regexp.MustCompile(`^\d{6}$`).MatchString(c1) {
			t.Fatalf("totp %v: code %v next %v, want %s %s", entry["title"], entry["code"], entry["next"], c1, c2)
		}
	}
	noSecrets("/api/totp", b.records[len(b.records)-1])
	one := b.ok("GET", "/api/totp/"+gh["id"].(string), nil)["code"].(map[string]any)
	if one["id"] != ghTotp["id"] || one["domain"] != "github.com" || one["space"] != "Work" {
		t.Fatalf("/api/totp/<login> = %v", one)
	}
	if one := b.ok("GET", "/api/totp/"+ghTotp["id"].(string), nil)["code"].(map[string]any); one["id"] != ghTotp["id"] {
		t.Fatalf("/api/totp/<totp> = %v", one)
	}
	b.fails("GET", "/api/totp/"+item("password/NoLink")["id"].(string), nil, 404, "not_found")
	b.fails("GET", "/api/totp/"+item("note/Runbook")["id"].(string), nil, 404, "not_found")

	mark := len(c.events)
	added := b.ok("POST", "/api/items", map[string]any{"type": "password", "space": "Work", "f": map[string]any{"account": "NewSite", "username": "newuser", "password": "NewSite-Pass-123!", "website": "newsite.example"}, "fav": true})
	na := added["item"].(map[string]any)
	if na["title"] != "NewSite" || na["fav"] != true || na["space"] != "Work" || na["username"] != "newuser" || na["health"].(map[string]any)["bits"].(float64) != 109 {
		t.Fatalf("add = %v", added)
	}
	if bytes.Contains(b.records[len(b.records)-1], []byte("NewSite-Pass-123!")) {
		t.Fatalf("add response leaked the password")
	}
	if ch := c.eventsAfter(mark, "vault.changed"); len(ch) == 0 || ch[0]["snapshot"] == nil {
		t.Fatalf("add should emit vault.changed with a snapshot")
	}
	b.fails("POST", "/api/items", map[string]any{"type": "password", "space": "Work", "f": map[string]any{"account": "newsite", "password": "x"}}, 409, "exists")
	b.fails("POST", "/api/items", map[string]any{"type": "nonsense", "f": map[string]any{"name": "x"}}, 400, "invalid")

	upd := b.ok("POST", "/api/items/"+na["id"].(string)+"/update", map[string]any{"f": map[string]any{"password": "Changed-Pass-456!"}})
	if upd["id"] != na["id"] || upd["item"].(map[string]any)["username"] != "newuser" {
		t.Fatalf("update = %v", upd)
	}
	det := b.ok("GET", "/api/items/"+na["id"].(string), nil)["item"].(map[string]any)
	if det["versions"].(float64) != 1 || det["f"].(map[string]any)["username"] != "newuser" || det["f"].(map[string]any)["website"] != "newsite.example" {
		t.Fatalf("partial update should keep fields and push a version: %v", det)
	}
	if v := b.ok("POST", "/api/items/"+na["id"].(string)+"/reveal", map[string]any{"key": "password"}); v["value"] != "Changed-Pass-456!" {
		t.Fatalf("password after update = %v", v)
	}
	ren := b.ok("POST", "/api/items/"+na["id"].(string)+"/update", map[string]any{"f": map[string]any{"account": "NewSite Two"}, "note": "Renamed from the browser"})
	newID := ren["id"].(string)
	if newID == na["id"] || ren["item"].(map[string]any)["title"] != "NewSite Two" || ren["item"].(map[string]any)["fav"] != true {
		t.Fatalf("rename = %v", ren)
	}
	b.fails("POST", "/api/items/"+na["id"].(string)+"/update", map[string]any{"f": map[string]any{"username": "x"}}, 404, "not_found")
	b.fails("POST", "/api/items/"+newID+"/update", map[string]any{"f": map[string]any{"account": "GitHub"}}, 409, "exists")

	fav := b.ok("POST", "/api/items/"+newID+"/favorite", map[string]any{"on": false})
	if fav["item"].(map[string]any)["fav"] != false {
		t.Fatalf("favorite off = %v", fav)
	}
	b.fails("POST", "/api/items/0000000000000000/favorite", map[string]any{"on": true}, 404, "not_found")

	c.ok("vault.readonly", map[string]any{"minutes": 5})
	b.fails("POST", "/api/items", map[string]any{"type": "note", "f": map[string]any{"name": "blocked"}}, 423, "readonly")
	b.fails("POST", "/api/items/"+newID+"/trash", nil, 423, "readonly")
	b.ok("POST", "/api/items/"+gh["id"].(string)+"/reveal", map[string]any{"key": "password"})
	c.ok("vault.readonly", map[string]any{"minutes": 0})

	trash := b.ok("POST", "/api/items/"+newID+"/trash", nil)
	if strings.Join(keysOf(trash), ",") != "ok" {
		t.Fatalf("trash = %v", trash)
	}
	b.fails("GET", "/api/items/"+newID, nil, 404, "not_found")
	b.fails("POST", "/api/items/"+newID+"/trash", nil, 404, "not_found")
	snap := c.ok("vault.snapshot", nil)
	if tr := itemsOf(snap, "trash"); len(tr) != 1 || tr[0]["type"] != "password" {
		t.Fatalf("trash after bridge trash = %v", tr)
	}
}

type cborReader struct {
	b []byte
	i int
}

func (r *cborReader) head() (byte, uint64) {
	first := r.b[r.i]
	r.i++
	major := first >> 5
	info := uint64(first & 0x1f)
	switch info {
	case 24:
		v := uint64(r.b[r.i])
		r.i++
		return major, v
	case 25:
		v := uint64(binary.BigEndian.Uint16(r.b[r.i:]))
		r.i += 2
		return major, v
	case 26:
		v := uint64(binary.BigEndian.Uint32(r.b[r.i:]))
		r.i += 4
		return major, v
	}
	return major, info
}

func (r *cborReader) value() any {
	major, n := r.head()
	switch major {
	case 0:
		return int64(n)
	case 1:
		return -1 - int64(n)
	case 2:
		v := r.b[r.i : r.i+int(n)]
		r.i += int(n)
		return v
	case 3:
		v := string(r.b[r.i : r.i+int(n)])
		r.i += int(n)
		return v
	case 5:
		m := map[any]any{}
		for k := uint64(0); k < n; k++ {
			key := r.value()
			m[key] = r.value()
		}
		return m
	}
	panic(fmt.Sprintf("unsupported CBOR major type %d", major))
}

func decodeVaultFile(t *testing.T, path, password string) *src.Vault {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := src.DecryptVault(data, password, 1)
	if err != nil {
		t.Fatalf("decrypt sandbox vault: %v", err)
	}
	return v
}

func verifyAssertion(t *testing.T, pub *ecdsa.PublicKey, res map[string]any, cdh []byte, rp string, wantCount uint32, uv bool) {
	t.Helper()
	ad := unb64u(t, res["authenticatorData"].(string))
	if len(ad) != 37 {
		t.Fatalf("assertion authData length %d", len(ad))
	}
	rpHash := sha256.Sum256([]byte(rp))
	if !bytes.Equal(ad[:32], rpHash[:]) {
		t.Fatalf("assertion rpIdHash mismatch")
	}
	flags := byte(0x01)
	if uv {
		flags |= 0x04
	}
	if ad[32] != flags {
		t.Fatalf("assertion flags %#x, want %#x", ad[32], flags)
	}
	if got := binary.BigEndian.Uint32(ad[33:37]); got != wantCount {
		t.Fatalf("signCount %d, want %d", got, wantCount)
	}
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh...))
	if !ecdsa.VerifyASN1(pub, digest[:], unb64u(t, res["signature"].(string))) {
		t.Fatalf("assertion signature does not verify")
	}
}

func TestDesktopBridgeV2_Passkeys(t *testing.T) {
	e, c, b := startBridgeEnv(t)
	setupDesktopVault(t, c)
	c.ok("item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "username": "octo", "password": "pw-1234567", "website": "github.com"}})
	c.ok("item.add", map[string]any{"type": "note", "f": map[string]any{"name": "Runbook", "content": "steps"}})
	items := listOf(b.ok("GET", "/api/items", nil)["items"])
	var ghID, noteID string
	for _, it := range items {
		switch it["title"] {
		case "GitHub":
			ghID = it["id"].(string)
		case "Runbook":
			noteID = it["id"].(string)
		}
	}

	userID := []byte("user-handle-1")
	cdhCreate := sha256.Sum256([]byte(`{"type":"webauthn.create"}`))
	create := map[string]any{
		"origin":             "https://github.com",
		"rpId":               "github.com",
		"rpName":             "GitHub",
		"user":               map[string]any{"id": b64u(userID), "name": "octo", "displayName": "Octo Cat"},
		"clientDataHash":     b64u(cdhCreate[:]),
		"uv":                 true,
		"excludeCredentials": []string{},
		"target":             map[string]any{"id": ghID},
	}
	mark := len(c.events)
	made := b.ok("POST", "/api/passkeys/create", create)
	want := []string{"attestationObject", "authenticatorData", "credentialId", "entryId", "entryName", "ok", "publicKey", "publicKeyAlgorithm"}
	if got := keysOf(made); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("create keys = %v", got)
	}
	if made["entryId"] != ghID || made["entryName"] != "GitHub" || made["publicKeyAlgorithm"].(float64) != -7 {
		t.Fatalf("create = %v", made)
	}
	if ch := c.eventsAfter(mark, "vault.changed"); len(ch) == 0 {
		t.Fatalf("create should emit vault.changed")
	}
	credID := unb64u(t, made["credentialId"].(string))
	if len(credID) != 32 {
		t.Fatalf("credential id length %d", len(credID))
	}
	pubAny, err := x509.ParsePKIXPublicKey(unb64u(t, made["publicKey"].(string)))
	if err != nil {
		t.Fatalf("publicKey is not SPKI DER: %v", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("publicKey is not P-256")
	}
	pubRaw, _ := pub.Bytes()

	ad := unb64u(t, made["authenticatorData"].(string))
	rpHash := sha256.Sum256([]byte("github.com"))
	if !bytes.Equal(ad[:32], rpHash[:]) || ad[32] != 0x45 || binary.BigEndian.Uint32(ad[33:37]) != 0 {
		t.Fatalf("create authData header = %x", ad[:37])
	}
	if !bytes.Equal(ad[37:53], make([]byte, 16)) || binary.BigEndian.Uint16(ad[53:55]) != 32 || !bytes.Equal(ad[55:87], credID) {
		t.Fatalf("attested credential data wrong")
	}
	coseBytes := ad[87:]
	cr := &cborReader{b: coseBytes}
	cose := cr.value().(map[any]any)
	if cr.i != len(coseBytes) {
		t.Fatalf("trailing bytes after the COSE key")
	}
	if cose[int64(1)] != int64(2) || cose[int64(3)] != int64(-7) || cose[int64(-1)] != int64(1) || !bytes.Equal(cose[int64(-2)].([]byte), pubRaw[1:33]) || !bytes.Equal(cose[int64(-3)].([]byte), pubRaw[33:65]) || len(cose) != 5 {
		t.Fatalf("COSE key = %v", cose)
	}
	if !bytes.HasPrefix(coseBytes, []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}) {
		t.Fatalf("COSE key is not canonical: %x", coseBytes[:10])
	}
	att := (&cborReader{b: unb64u(t, made["attestationObject"].(string))}).value().(map[any]any)
	if att["fmt"] != "none" || len(att["attStmt"].(map[any]any)) != 0 || !bytes.Equal(att["authData"].([]byte), ad) {
		t.Fatalf("attestation object = %v", att)
	}
	if !bytes.HasPrefix(unb64u(t, made["attestationObject"].(string)), []byte{0xa3, 0x63, 'f', 'm', 't'}) {
		t.Fatalf("attestation object must start with fmt")
	}

	excl := map[string]any{}
	for k, v := range create {
		excl[k] = v
	}
	excl["excludeCredentials"] = []string{b64u([]byte("some-other-id")), made["credentialId"].(string)}
	b.fails("POST", "/api/passkeys/create", excl, 409, "exists")

	mk := func(origin, rp string, target map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range create {
			m[k] = v
		}
		m["origin"] = origin
		m["rpId"] = rp
		m["uv"] = false
		m["target"] = target
		return m
	}
	b.fails("POST", "/api/passkeys/create", mk("https://evil.com", "github.com", map[string]any{"id": ghID}), 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/create", mk("http://github.com", "github.com", map[string]any{"id": ghID}), 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/create", mk("https://github.com", "com", map[string]any{"id": ghID}), 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/create", mk("https://foo.co.uk", "co.uk", map[string]any{"id": ghID}), 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/create", mk("https://github.com", "github.com", map[string]any{"id": noteID}), 400, "not_login")
	b.fails("POST", "/api/passkeys/create", mk("https://github.com", "github.com", map[string]any{"id": "0000000000000000"}), 404, "not_found")
	b.fails("POST", "/api/passkeys/create", mk("https://github.com", "github.com", map[string]any{}), 400, "invalid")
	bad := mk("https://github.com", "github.com", map[string]any{"id": ghID})
	bad["clientDataHash"] = b64u([]byte("short"))
	b.fails("POST", "/api/passkeys/create", bad, 400, "invalid")

	ex := b.ok("POST", "/api/passkeys/create", mk("https://login.example.com", "example.com", map[string]any{"newEntry": map[string]any{"name": "Example", "username": "you", "space": "Work"}}))
	if ex["entryName"] != "Example" || ex["entryId"] == "" {
		t.Fatalf("create with newEntry = %v", ex)
	}
	local := b.ok("POST", "/api/passkeys/create", mk("http://localhost:5173", "localhost", map[string]any{"newEntry": map[string]any{"name": "Example", "username": "you", "space": "Work"}}))
	if local["entryId"] != ex["entryId"] {
		t.Fatalf("newEntry with an existing name should attach to it: %v vs %v", local["entryId"], ex["entryId"])
	}
	exItem := b.ok("GET", "/api/items/"+ex["entryId"].(string), nil)["item"].(map[string]any)
	if exItem["space"] != "Work" || exItem["username"] != "you" || exItem["passkeys"].(float64) != 2 || exItem["urls"].([]any)[0] != "example.com" || exItem["hasSecret"] != false || exItem["health"] != nil {
		t.Fatalf("new passkey entry = %v", exItem)
	}
	if pl := listOf(exItem["passkeyList"]); len(pl) != 2 || pl[0]["rpId"] != "example.com" || pl[0]["createdAt"].(float64) == 0 {
		t.Fatalf("passkeyList = %v", exItem["passkeyList"])
	}

	cdh1 := sha256.Sum256([]byte(`{"type":"webauthn.get","n":1}`))
	assertReq := map[string]any{"origin": "https://github.com", "rpId": "github.com", "credentialId": made["credentialId"], "clientDataHash": b64u(cdh1[:]), "uv": false}
	a1 := b.ok("POST", "/api/passkeys/assert", assertReq)
	want = []string{"authenticatorData", "credentialId", "entryId", "ok", "signature", "userHandle", "userName"}
	if got := keysOf(a1); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("assert keys = %v", got)
	}
	if a1["credentialId"] != made["credentialId"] || a1["userHandle"] != b64u(userID) || a1["userName"] != "octo" || a1["entryId"] != ghID {
		t.Fatalf("assert = %v", a1)
	}
	verifyAssertion(t, pub, a1, cdh1[:], "github.com", 0, false)
	cdh2 := sha256.Sum256([]byte(`{"type":"webauthn.get","n":2}`))
	assertReq["clientDataHash"] = b64u(cdh2[:])
	assertReq["uv"] = true
	a2 := b.ok("POST", "/api/passkeys/assert", assertReq)
	verifyAssertion(t, pub, a2, cdh2[:], "github.com", 0, true)

	ghList := b.ok("GET", "/api/passkeys?rpId=github.com&origin=https://github.com", nil)
	pks := listOf(ghList["passkeys"])
	if len(pks) != 1 {
		t.Fatalf("filtered passkeys = %v", ghList)
	}
	want = []string{"createdAt", "credentialId", "entryId", "entryName", "label", "lastUsedAt", "rpId", "signCount", "space", "userDisplayName", "userName"}
	if got := keysOf(pks[0]); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("passkey list keys = %v", got)
	}
	if pks[0]["signCount"].(float64) != 0 || pks[0]["lastUsedAt"].(float64) == 0 || pks[0]["entryId"] != ghID || pks[0]["entryName"] != "GitHub" || pks[0]["userDisplayName"] != "Octo Cat" || pks[0]["space"] != "" {
		t.Fatalf("passkey list entry = %v", pks[0])
	}
	b.fails("GET", "/api/passkeys?rpId=github.com&origin=https://evil.com", nil, 403, "rp_mismatch")
	b.fails("GET", "/api/passkeys?rpId=github.com", nil, 403, "rp_mismatch")
	if all := listOf(b.ok("GET", "/api/passkeys", nil)["passkeys"]); len(all) != 3 {
		t.Fatalf("all passkeys = %v", all)
	}

	assertReq["origin"] = "https://evil.com"
	b.fails("POST", "/api/passkeys/assert", assertReq, 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/assert", map[string]any{"origin": "https://github.com", "rpId": "github.com", "credentialId": ex["credentialId"], "clientDataHash": b64u(cdh1[:])}, 403, "rp_mismatch")
	b.fails("POST", "/api/passkeys/assert", map[string]any{"origin": "https://github.com", "rpId": "github.com", "credentialId": b64u([]byte("missing")), "clientDataHash": b64u(cdh1[:])}, 404, "not_found")
	b.fails("POST", "/api/passkeys/assert", map[string]any{"origin": "https://github.com", "rpId": "github.com", "credentialId": made["credentialId"], "clientDataHash": "AAAA"}, 400, "invalid")

	rn := b.ok("POST", "/api/passkeys/rename", map[string]any{"credentialId": made["credentialId"], "label": "MacBook"})
	if rn["renamed"] != true || rn["entryName"] != "GitHub" {
		t.Fatalf("rename = %v", rn)
	}
	if rn := b.ok("POST", "/api/passkeys/rename", map[string]any{"credentialId": "missing", "label": "x"}); rn["renamed"] != false || rn["entryName"] != "" {
		t.Fatalf("rename missing = %v", rn)
	}
	rm := b.ok("POST", "/api/passkeys/remove", map[string]any{"credentialId": local["credentialId"]})
	if rm["removed"] != true || rm["entryName"] != "Example" {
		t.Fatalf("remove = %v", rm)
	}
	if rm := b.ok("POST", "/api/passkeys/remove", map[string]any{"credentialId": "missing"}); rm["removed"] != false {
		t.Fatalf("remove missing = %v", rm)
	}

	oldPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldD, _ := oldPriv.Bytes()
	oldPub, _ := oldPriv.PublicKey.Bytes()
	oldJWK, _ := json.Marshal(map[string]any{"crv": "P-256", "d": b64u(oldD), "ext": true, "key_ops": []string{"sign"}, "kty": "EC", "x": b64u(oldPub[1:33]), "y": b64u(oldPub[33:65])})
	oldCred := make([]byte, 32)
	_, _ = rand.Read(oldCred)
	v := decodeVaultFile(t, e.vault, desktopPassword)
	found := false
	for i := range v.Entries {
		if v.Entries[i].Account == "GitHub" {
			v.Entries[i].Passkeys = append(v.Entries[i].Passkeys, src.Passkey{ID: "old-1", RPID: "github.com", UserName: "octo-old", UserHandle: b64u([]byte("old-user")), CredentialID: b64u(oldCred), PrivateKey: oldJWK, SignCount: 5, CreatedAt: "2025-01-02T03:04:05.000Z"})
			found = true
		}
	}
	if !found {
		t.Fatalf("GitHub entry not found in the vault file")
	}
	data, err := src.EncryptVault(v, desktopPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.vault, data, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if n := len(listOf(b.ok("GET", "/api/passkeys?rpId=github.com&origin=https://github.com", nil)["passkeys"])); n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the backend did not reload the vault with the old passkey")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cdh3 := sha256.Sum256([]byte(`{"type":"webauthn.get","n":3}`))
	a3 := b.ok("POST", "/api/passkeys/assert", map[string]any{"origin": "https://www.github.com", "rpId": "github.com", "credentialId": b64u(oldCred), "clientDataHash": b64u(cdh3[:]), "uv": false})
	if a3["userName"] != "octo-old" || a3["userHandle"] != b64u([]byte("old-user")) || a3["entryId"] != ghID {
		t.Fatalf("old passkey assert = %v", a3)
	}
	verifyAssertion(t, &oldPriv.PublicKey, a3, cdh3[:], "github.com", 6, false)

	snapRaw := mustJSON(t, c.ok("vault.snapshot", nil))
	final := decodeVaultFile(t, e.vault, desktopPassword)
	ds := []string{}
	for _, en := range final.Entries {
		for _, pk := range en.Passkeys {
			var jwk struct {
				D string `json:"d"`
			}
			if err := json.Unmarshal(pk.PrivateKey, &jwk); err != nil || jwk.D == "" {
				t.Fatalf("stored passkey %s has no JWK d: %s", pk.CredentialID, pk.PrivateKey)
			}
			var full map[string]any
			_ = json.Unmarshal(pk.PrivateKey, &full)
			if full["kty"] != "EC" || full["crv"] != "P-256" || full["x"] == nil || full["y"] == nil {
				t.Fatalf("stored JWK shape = %v", keysOf(full))
			}
			if pk.CredentialID == b64u(oldCred) && pk.SignCount != 6 {
				t.Fatalf("old passkey signCount not persisted: %d", pk.SignCount)
			}
			if pk.CredentialID == made["credentialId"] && (pk.SignCount != 0 || pk.Label != "MacBook" || pk.UserHandle != b64u(userID) || pk.LastUsedAt == nil) {
				t.Fatalf("created passkey not persisted correctly: %+v", pk)
			}
			ds = append(ds, jwk.D)
		}
	}
	if len(ds) != 3 {
		t.Fatalf("expected 3 stored passkeys, found %d", len(ds))
	}
	for _, d := range ds {
		for _, r := range b.records {
			if bytes.Contains(r, []byte(d)) {
				t.Fatalf("a bridge response leaked a private key: %s", r)
			}
		}
		if bytes.Contains(snapRaw, []byte(d)) {
			t.Fatalf("the desktop snapshot leaked a private key")
		}
	}
}
