package apm_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type desktopEnv struct {
	dir     string
	pm      string
	vault   string
	mailDir string
	port    int
	env     []string
}

func newDesktopEnv(t *testing.T) *desktopEnv {
	t.Helper()
	dir := t.TempDir()
	exe := "pm"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	e := &desktopEnv{dir: dir, pm: filepath.Join(dir, exe), vault: filepath.Join(dir, "vault", "vault.dat"), mailDir: filepath.Join(dir, "mail")}
	buildPMBinary(t, e.pm)
	for _, sub := range []string{"home", "tmp", "vault", "mail"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.port = freePort(t)
	base := []string{}
	for _, kv := range os.Environ() {
		key := strings.SplitN(kv, "=", 2)[0]
		switch strings.ToUpper(key) {
		case "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMP", "TEMP", "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APM_SESSION_ID", "APM_EPHEMERAL_ID", "APM_VAULT_PATH", "APM_STATE_DIR", "APM_ACTOR", "APM_CONTEXT":
			continue
		}
		base = append(base, kv)
	}
	e.env = append(base,
		"HOME="+filepath.Join(dir, "home"),
		"TMPDIR="+filepath.Join(dir, "tmp"),
		// Windows reads these instead of HOME and TMPDIR.
		"USERPROFILE="+filepath.Join(dir, "home"),
		"APPDATA="+filepath.Join(dir, "home", "AppData", "Roaming"),
		"LOCALAPPDATA="+filepath.Join(dir, "home", "AppData", "Local"),
		"TMP="+filepath.Join(dir, "tmp"),
		"TEMP="+filepath.Join(dir, "tmp"),
		"APM_DESKTOP_NO_TOUCHID=1",
		"APM_ICONS_OFFLINE=1",
		"APM_DESKTOP_MAIL_DIR="+e.mailDir,
		"APM_BRIDGE_PORT="+strconv.Itoa(e.port),
	)
	return e
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

type rpcFailure struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data"`
}

type desktopClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	next   int
	events []map[string]any
	lines  int
}

func startDesktop(t *testing.T, e *desktopEnv) *desktopClient {
	t.Helper()
	cmd := exec.Command(e.pm, "--vault", e.vault, "desktop")
	cmd.Env = e.env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &desktopClient{t: t, cmd: cmd, in: in, out: bufio.NewReaderSize(out, 1<<20)}
	t.Cleanup(func() {
		c.close()
		if t.Failed() {
			t.Logf("backend stderr:\n%s", stderr.String())
		}
	})
	return c
}

func (c *desktopClient) close() {
	if c.in != nil {
		c.in.Close()
		c.in = nil
		done := make(chan struct{})
		go func() {
			_ = c.cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = c.cmd.Process.Kill()
		}
	}
}

func (c *desktopClient) raw(method string, params any) (map[string]any, *rpcFailure) {
	c.t.Helper()
	c.next++
	id := c.next
	req, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if _, err := c.in.Write(append(req, '\n')); err != nil {
		c.t.Fatalf("write %s: %v", method, err)
	}
	for {
		line, err := c.out.ReadBytes('\n')
		if err != nil {
			c.t.Fatalf("backend closed while waiting for %s: %v", method, err)
		}
		c.lines++
		var frame struct {
			ID     *int            `json:"id"`
			Event  string          `json:"event"`
			Data   map[string]any  `json:"data"`
			Result json.RawMessage `json:"result"`
			Error  *rpcFailure     `json:"error"`
		}
		if err := json.Unmarshal(line, &frame); err != nil {
			c.t.Fatalf("stdout line is not a JSON frame: %q", string(line))
		}
		if frame.Event != "" {
			c.events = append(c.events, map[string]any{"event": frame.Event, "data": frame.Data})
			continue
		}
		if frame.ID == nil || *frame.ID != id {
			c.t.Fatalf("unexpected frame while waiting for %s: %s", method, string(line))
		}
		if frame.Error != nil {
			return nil, frame.Error
		}
		var res map[string]any
		if err := json.Unmarshal(frame.Result, &res); err != nil {
			c.t.Fatalf("%s result is not an object: %s", method, string(frame.Result))
		}
		return res, nil
	}
}

func (c *desktopClient) ok(method string, params any) map[string]any {
	c.t.Helper()
	res, fail := c.raw(method, params)
	if fail != nil {
		c.t.Fatalf("%s failed: %s %s %v", method, fail.Code, fail.Message, fail.Data)
	}
	return res
}

func (c *desktopClient) fails(method string, params any, code string) *rpcFailure {
	c.t.Helper()
	_, fail := c.raw(method, params)
	if fail == nil {
		c.t.Fatalf("%s: expected error %s, got success", method, code)
	}
	if fail.Code != code {
		c.t.Fatalf("%s: expected error %s, got %s (%s)", method, code, fail.Code, fail.Message)
	}
	return fail
}

func snapshotOf(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	snap, ok := res["snapshot"].(map[string]any)
	if !ok {
		t.Fatalf("result has no snapshot: %v", keysOf(res))
	}
	return snap
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func itemsOf(snap map[string]any, key string) []map[string]any {
	raw, _ := snap[key].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func findItem(snap map[string]any, typ, title string) map[string]any {
	for _, it := range itemsOf(snap, "items") {
		if it["type"] != typ {
			continue
		}
		f := it["f"].(map[string]any)
		for _, k := range []string{"account", "name", "label", "ssid", "service", "alias", "product_name"} {
			if f[k] == title {
				return it
			}
		}
	}
	return nil
}

func spaceNames(snap map[string]any) []string {
	var out []string
	for _, s := range itemsOf(snap, "spaces") {
		out = append(out, s["name"].(string))
	}
	return out
}

const desktopPassword = "ValidPass123!"

func setupDesktopVault(t *testing.T, c *desktopClient) map[string]any {
	t.Helper()
	res := c.ok("vault.setup", map[string]any{"password": desktopPassword, "name": "Test vault", "profile": "standard", "spaces": []string{"Work", "Family"}})
	return snapshotOf(t, res)
}

func TestDesktopRPC_EndToEnd(t *testing.T) {
	e := newDesktopEnv(t)
	c := startDesktop(t, e)

	hello := c.ok("app.hello", nil)
	if hello["backend"] != "pm desktop" || hello["vaultPath"] != e.vault {
		t.Fatalf("unexpected hello: %v", hello)
	}
	status := c.ok("vault.status", nil)
	if status["exists"] != false || status["unlocked"] != false {
		t.Fatalf("expected no vault yet: %v", status)
	}
	c.fails("item.add", map[string]any{"type": "note", "f": map[string]any{"name": "x"}}, "locked")

	snap := setupDesktopVault(t, c)
	wantKeys := []string{"audit", "auth", "bridge", "cliSession", "commits", "engineRevision", "formatRevision", "head", "history", "items", "mcp", "meta", "newerFormat", "readonly", "recovery", "sessions", "settings", "spaces", "totpOrder", "trash", "v"}
	if got := keysOf(snap); strings.Join(got, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("snapshot keys = %v, want %v", got, wantKeys)
	}
	// Older app builds may still ask for the removed password policy.
	c.fails("policy.load", map[string]any{"name": "corp"}, "unsupported")
	// A vault without an APM Sync account keeps the pre-sync revision (2) so
	// older pm can still edit it; only a vault with an account is stamped
	// with the engine's revision.
	if rev, eng := snap["formatRevision"].(float64), snap["engineRevision"].(float64); snap["newerFormat"] != false || rev == 0 || rev > eng {
		t.Fatalf("a fresh vault should carry a revision this engine writes: %v / %v", snap["formatRevision"], snap["engineRevision"])
	}
	meta := snap["meta"].(map[string]any)
	if meta["name"] != "Test vault" || meta["profile"] != "standard" || meta["cipher"] != "AES-256-GCM" {
		t.Fatalf("unexpected meta: %v", meta)
	}
	if got := spaceNames(snap); strings.Join(got, ",") != "Work,Family" {
		t.Fatalf("spaces = %v", got)
	}
	c.fails("vault.setup", map[string]any{"password": desktopPassword}, "vault_exists")

	status = c.ok("vault.status", nil)
	if status["exists"] != true || status["unlocked"] != true || status["cliSession"] != true {
		t.Fatalf("status after setup: %v", status)
	}
	profile := status["profile"].(map[string]any)
	if profile["name"] != "standard" || profile["memory"].(float64) != 64 {
		t.Fatalf("status profile: %v", profile)
	}

	c.ok("vault.lock", map[string]any{"reason": "test"})
	c.fails("vault.snapshot", nil, "locked")
	fail := c.fails("vault.unlock", map[string]any{"password": "wrong-password"}, "wrong_password")
	if fail.Data["failures"] != float64(1) || fail.Data["wait"] != float64(0) {
		t.Fatalf("wrong_password should report failures and wait: %v", fail.Data)
	}
	snap = snapshotOf(t, c.ok("vault.unlock", map[string]any{"password": desktopPassword}))

	res := c.ok("item.add", map[string]any{"type": "password", "space": "Work", "f": map[string]any{"account": "GitHub", "username": "me", "password": "S3cret!pass", "website": "github.com", "urls": []string{"gist.github.com"}}})
	gh := res["item"].(map[string]any)
	if gh["space"] != "Work" || gh["type"] != "password" {
		t.Fatalf("unexpected item: %v", gh)
	}
	c.fails("item.add", map[string]any{"type": "password", "space": "Work", "f": map[string]any{"account": "github", "password": "x"}}, "exists")
	res = c.ok("item.add", map[string]any{"type": "totp", "f": map[string]any{"account": "GitHub", "secret": "JBSWY3DPEHPK3PXP", "domain": "https://github.com/login"}})
	if f := res["item"].(map[string]any)["f"].(map[string]any); f["domain"] != "github.com" {
		t.Fatalf("totp domain not normalized: %v", f)
	}
	c.ok("item.add", map[string]any{"type": "certificate", "f": map[string]any{"label": "api.example.com", "issuer": "LE", "expiry": "2027-01-02", "cert_data": "C", "private_key": "K"}})
	c.ok("item.add", map[string]any{"type": "wifi", "space": "Family", "f": map[string]any{"ssid": "Home-5G", "password": "violet-harbor-71", "security_type": "WPA3 Personal"}})
	photoBytes := []byte("fake png bytes for the desktop test")
	res = c.ok("item.add", map[string]any{"type": "photo", "f": map[string]any{"name": "Passport scan", "file": map[string]any{"name": "scan.png", "data": base64.StdEncoding.EncodeToString(photoBytes)}}})
	photo := res["item"].(map[string]any)
	file := photo["f"].(map[string]any)["file"].(map[string]any)
	if file["size"].(float64) != float64(len(photoBytes)) || file["mime"] != "image/png" || file["data"] != nil {
		t.Fatalf("photo file metadata: %v", file)
	}
	got := c.ok("item.file", map[string]any{"id": photo["id"]})
	if got["data"] != base64.StdEncoding.EncodeToString(photoBytes) || got["name"] != "scan.png" {
		t.Fatalf("item.file returned %v", got)
	}

	res = c.ok("item.update", map[string]any{"id": gh["id"], "f": map[string]any{"password": "N3w!pass-2026"}})
	updated := res["item"].(map[string]any)
	if updated["id"] != gh["id"] || len(updated["versions"].([]any)) != 1 {
		t.Fatalf("expected one version after password change: %v", updated["versions"])
	}
	res = c.ok("item.update", map[string]any{"id": gh["id"], "f": map[string]any{"account": "GitHub Enterprise"}})
	renamed := res["item"].(map[string]any)
	if renamed["id"] == gh["id"] || len(renamed["versions"].([]any)) != 2 {
		t.Fatalf("rename should change id and keep versions: %v", renamed)
	}
	c.ok("item.favorite", map[string]any{"ids": []any{renamed["id"]}, "on": true})
	res = c.ok("item.restoreVersion", map[string]any{"id": renamed["id"], "index": 1})
	restoredVersion := res["item"].(map[string]any)
	rf := restoredVersion["f"].(map[string]any)
	if rf["account"] != "GitHub" || rf["password"] != "S3cret!pass" || restoredVersion["fav"] != true {
		t.Fatalf("restoreVersion gave %v", restoredVersion)
	}

	res = c.ok("item.delete", map[string]any{"ids": []any{restoredVersion["id"]}})
	snap = snapshotOf(t, res)
	trash := itemsOf(snap, "trash")
	if len(trash) != 1 || trash[0]["deletedAt"].(float64) == 0 || findItem(snap, "password", "GitHub") != nil {
		t.Fatalf("delete should move to trash: %v", trash)
	}
	res = c.ok("item.restore", map[string]any{"ids": []any{trash[0]["id"]}})
	snap = snapshotOf(t, res)
	back := findItem(snap, "password", "GitHub")
	if back == nil || back["fav"] != true || back["space"] != "Work" || len(itemsOf(snap, "trash")) != 0 {
		t.Fatalf("restore failed: %v", back)
	}

	snap = snapshotOf(t, c.ok("space.add", map[string]any{"name": "Homelab"}))
	c.fails("space.add", map[string]any{"name": "homelab"}, "exists")
	snap = snapshotOf(t, c.ok("space.rename", map[string]any{"id": "Work", "name": "Job"}))
	if moved := findItem(snap, "password", "GitHub"); moved == nil || moved["space"] != "Job" || moved["fav"] != true {
		t.Fatalf("rename space should move items and keep favorites: %v", moved)
	}
	snap = snapshotOf(t, c.ok("space.delete", map[string]any{"id": "Job", "moveTo": ""}))
	if moved := findItem(snap, "password", "GitHub"); moved == nil || moved["space"] != "" {
		t.Fatalf("delete space should move items to default: %v", moved)
	}
	if got := spaceNames(snap); strings.Join(got, ",") != "Family,Homelab" {
		t.Fatalf("spaces after delete = %v", got)
	}

	snap = snapshotOf(t, c.ok("vault.settings", map[string]any{"patch": map[string]any{"clipboard": "45"}}))
	if settings := snap["settings"].(map[string]any); settings["clipboard"] != "45" || settings["confirmDelete"] != true {
		t.Fatalf("settings merge: %v", settings)
	}
	snap = snapshotOf(t, c.ok("vault.meta", map[string]any{"name": "Renamed vault", "securityLevel": 2}))
	if snap["meta"].(map[string]any)["name"] != "Renamed vault" {
		t.Fatalf("meta rename failed")
	}
	verify := c.ok("lgit.verify", nil)
	if verify["ok"] != true || verify["total"].(float64) < 5 {
		t.Fatalf("lgit verify: %v", verify)
	}
	snap = snapshotOf(t, c.ok("lgit.undo", map[string]any{"steps": 1}))
	if snap["meta"].(map[string]any)["name"] != "Test vault" {
		t.Fatalf("undo should restore the previous vault name, got %v", snap["meta"].(map[string]any)["name"])
	}
	commits := itemsOf(snap, "commits")
	if len(commits) == 0 || commits[0]["action"] != "UNDO" {
		t.Fatalf("expected an UNDO head commit: %v", commits[0])
	}

	res = c.ok("sessions.issue", map[string]any{"label": "CI", "agent": "ci", "scope": "read", "minutes": 30})
	sid := res["id"].(string)
	if !strings.Contains(res["env"].(string), "APM_EPHEMERAL_ID="+sid) || len(itemsOf(snapshotOf(t, res), "sessions")) != 1 {
		t.Fatalf("session issue: %v", res["env"])
	}
	snap = snapshotOf(t, c.ok("sessions.revoke", map[string]any{"id": sid}))
	if s := itemsOf(snap, "sessions"); len(s) != 1 || s[0]["revoked"] != true {
		t.Fatalf("session revoke: %v", s)
	}
	c.fails("sessions.revoke", map[string]any{"id": "missing"}, "not_found")

	res = c.ok("mcp.token.create", map[string]any{"name": "Claude Desktop", "perms": []string{"list_vault", "get_entry"}, "expiresMinutes": 60})
	token := res["token"].(string)
	tokens := itemsOf(snapshotOf(t, res)["mcp"].(map[string]any), "tokens")
	if !strings.HasPrefix(token, "apm_mcp_") || len(tokens) != 1 || tokens[0]["prefix"] != token[:12] {
		t.Fatalf("mcp token create: %v", tokens)
	}
	if bytes.Contains(mustJSON(t, snapshotOf(t, res)), []byte(token)) {
		t.Fatalf("snapshot must not contain the raw MCP token")
	}
	snap = snapshotOf(t, c.ok("mcp.token.revoke", map[string]any{"id": tokens[0]["id"]}))
	if len(itemsOf(snap["mcp"].(map[string]any), "tokens")) != 0 {
		t.Fatalf("mcp token revoke failed")
	}
	c.fails("mcp.token.create", map[string]any{"name": "x", "perms": []string{"steal_everything"}}, "invalid")

	exportPath := filepath.Join(e.dir, "export.json")
	exported := c.ok("data.export", map[string]any{"format": "json", "path": exportPath})
	if exported["count"].(float64) < 3 {
		t.Fatalf("export count: %v", exported)
	}
	wifi := findItem(snap, "wifi", "Home-5G")
	res = c.ok("item.delete", map[string]any{"ids": []any{wifi["id"]}})
	c.ok("trash.empty", nil)
	res = c.ok("data.import", map[string]any{"format": "json", "path": exportPath})
	if res["count"].(float64) < 1 || findItem(snapshotOf(t, res), "wifi", "Home-5G") == nil {
		t.Fatalf("import should bring back the wifi entry: %v", res["count"])
	}
	res = c.ok("item.import", map[string]any{"items": []any{
		map[string]any{"type": "note", "f": map[string]any{"name": "Imported", "content": "one"}},
		map[string]any{"type": "note", "f": map[string]any{"name": "Imported", "content": "two"}},
	}})
	if res["added"].(float64) != 1 || res["skipped"].(float64) != 1 {
		t.Fatalf("item.import: %v", res)
	}
	scan := c.ok("cleanup.scan", nil)
	if _, ok := scan["issues"].([]any); !ok {
		t.Fatalf("cleanup.scan: %v", scan)
	}

	snap = snapshotOf(t, c.ok("vault.readonly", map[string]any{"minutes": 5}))
	if snap["readonly"] != true {
		t.Fatalf("readonly not reported")
	}
	c.fails("item.add", map[string]any{"type": "note", "f": map[string]any{"name": "blocked"}}, "readonly")
	c.ok("vault.readonly", map[string]any{"minutes": 0})

	res = c.ok("recovery.email.start", map[string]any{"email": "Me@Example.com"})
	code := lastMailCode(t, e.mailDir)
	c.fails("recovery.email.verify", map[string]any{"code": "000000"}, "invalid")
	res = c.ok("recovery.email.verify", map[string]any{"code": code})
	recoveryKey := res["key"].(string)
	res = c.ok("recovery.codes.generate", map[string]any{"count": 4})
	codes := res["codes"].([]any)
	res = c.ok("recovery.quorum.setup", map[string]any{"threshold": 2, "shares": 3})
	shares := res["shares"].([]any)
	rec := snapshotOf(t, res)["recovery"].(map[string]any)
	if rec["email"] != "m•••@example.com" || rec["key"] != true || rec["quorum"] == nil {
		t.Fatalf("recovery view: %v", rec)
	}
	if bytes.Contains(mustJSON(t, snapshotOf(t, res)), []byte(recoveryKey)) {
		t.Fatalf("snapshot must not contain the recovery key")
	}

	c.ok("vault.lock", nil)
	status = c.ok("vault.status", nil)
	if r := status["recovery"].(map[string]any); r["email"] != "m•••@example.com" || r["key"] != true {
		t.Fatalf("locked recovery status: %v", r)
	}
	start := c.ok("recover.start", nil)
	if m := start["methods"].(map[string]any); m["key"] != true || m["codes"] != true || m["quorum"] != true {
		t.Fatalf("recover methods: %v", m)
	}
	c.fails("recover.email.send", map[string]any{"email": "someone@example.com"}, "invalid")
	c.ok("recover.email.send", map[string]any{"email": "me@example.com"})
	c.ok("recover.verify", map[string]any{"method": "key", "value": recoveryKey})
	c.fails("recover.reset", map[string]any{"password": "Another1!pass"}, "invalid")
	c.ok("recover.email.verify", map[string]any{"code": lastMailCode(t, e.mailDir)})
	ready := c.ok("recover.verify", map[string]any{"method": "code", "value": codes[0]})
	if ready["ready"] != true {
		t.Fatalf("recovery should be ready: %v", ready)
	}
	snap = snapshotOf(t, c.ok("recover.reset", map[string]any{"password": "Another1!pass"}))
	if r := snap["recovery"].(map[string]any)["codes"].(map[string]any); r["unused"].(float64) != 3 {
		t.Fatalf("used recovery code not marked: %v", r)
	}
	c.ok("vault.lock", nil)
	c.fails("vault.unlock", map[string]any{"password": desktopPassword}, "wrong_password")
	c.ok("recover.start", nil)
	c.ok("recover.verify", map[string]any{"method": "quorum", "shares": shares[:2], "email": "me@example.com"})
	c.ok("recover.reset", map[string]any{"password": "Third1!pass"})
	c.ok("vault.lock", nil)
	c.ok("vault.unlock", map[string]any{"password": "Third1!pass"})

	if c.lines == 0 {
		t.Fatalf("no frames read")
	}
}

func lastMailCode(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no mail captured in %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	// Newest first: security notices land here too and carry no code.
	for i := len(names) - 1; i >= 0; i-- {
		data, err := os.ReadFile(filepath.Join(dir, names[i]))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "Code: ") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Code: "))
			}
		}
	}
	t.Fatalf("no code in the mail in %s", dir)
	return ""
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bridgeCall(t *testing.T, port int, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(mustJSON(t, body))
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("x-apm-token", token)
	}
	req.Header.Set("content-type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("bridge %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func waitForBridge(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/info", port))
		if err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("bridge did not start on port %d", port)
}

func TestDesktopBridge_Endpoints(t *testing.T) {
	e := newDesktopEnv(t)
	c := startDesktop(t, e)
	c.ok("app.hello", nil)
	waitForBridge(t, e.port)

	code, info := bridgeCall(t, e.port, "GET", "/api/info", "", nil)
	if code != 200 || info["ok"] != true || info["unlocked"] != false || info["api"].(float64) != 2 {
		t.Fatalf("/api/info = %d %v", code, info)
	}
	code, res := bridgeCall(t, e.port, "GET", "/api/status", "", nil)
	if code != 401 || res["code"] != "unauthorized" {
		t.Fatalf("expected 401 without token, got %d %v", code, res)
	}
	bridge := c.ok("bridge.info", nil)
	token := bridge["token"].(string)
	if bridge["port"].(float64) != float64(e.port) || bridge["running"] != true || bridge["lastSeen"] != nil || bridge["pair"] != nil {
		t.Fatalf("bridge.info: %v", bridge)
	}
	code, _ = bridgeCall(t, e.port, "GET", "/api/items", token, nil)
	if code != 423 {
		t.Fatalf("expected 423 while no vault is unlocked, got %d", code)
	}

	setupDesktopVault(t, c)
	c.ok("item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "username": "me", "password": "pw-1234567", "website": "github.com"}})
	c.ok("item.add", map[string]any{"type": "note", "f": map[string]any{"name": "Runbook", "content": "steps"}})

	code, items := bridgeCall(t, e.port, "GET", "/api/items", token, nil)
	list, _ := items["items"].([]any)
	if code != 200 || len(list) != 2 {
		t.Fatalf("/api/items = %d %v", code, items)
	}
	for _, path := range []string{"/api/entries", "/api/credentials", "/api/passkeys/use"} {
		method := "GET"
		if path == "/api/passkeys/use" {
			method = "POST"
		}
		code, res = bridgeCall(t, e.port, method, path, token, map[string]any{})
		if code != 404 || res["code"] != "not_found" {
			t.Fatalf("removed route %s = %d %v", path, code, res)
		}
	}
	code, res = bridgeCall(t, e.port, "POST", "/api/passkeys", token, map[string]any{"passkey": map[string]any{"credentialId": "cred-1", "privateKey": map[string]any{"kty": "EC", "d": "secret"}}})
	if code != 404 {
		t.Fatalf("POST /api/passkeys must be gone, got %d %v", code, res)
	}
	if bi := c.ok("bridge.info", nil); bi["lastSeen"] == nil {
		t.Fatalf("bridge.info should record the last authenticated request")
	}
	sawChange := false
	cdh := make([]byte, 32)
	code, made := bridgeCall(t, e.port, "POST", "/api/passkeys/create", token, map[string]any{"origin": "https://github.com", "rpId": "github.com", "user": map[string]any{"id": "dXNlcg", "name": "me"}, "clientDataHash": base64.RawURLEncoding.EncodeToString(cdh), "target": map[string]any{"id": list[0].(map[string]any)["id"]}})
	if code != 200 || made["entryName"] != "GitHub" {
		t.Fatalf("passkey create = %d %v", code, made)
	}
	c.ok("vault.snapshot", nil)
	for _, ev := range c.events {
		if ev["event"] == "vault.changed" {
			sawChange = true
		}
	}
	if !sawChange {
		t.Fatalf("expected vault.changed events after bridge writes")
	}
	snap := c.ok("vault.snapshot", nil)
	gh := findItem(snap, "password", "GitHub")
	pkView := gh["passkeys"].([]any)[0].(map[string]any)
	if _, leaked := pkView["privateKey"]; leaked {
		t.Fatalf("snapshot must not include passkey private keys")
	}
	rotated := c.ok("bridge.rotate", nil)
	if rotated["bridge"].(map[string]any)["token"] == token {
		t.Fatalf("token did not rotate")
	}
	code, _ = bridgeCall(t, e.port, "GET", "/api/items", token, nil)
	if code != 401 {
		t.Fatalf("old token should be rejected after rotation, got %d", code)
	}
	c.ok("vault.lock", nil)
	code, _ = bridgeCall(t, e.port, "GET", "/api/items", rotated["bridge"].(map[string]any)["token"].(string), nil)
	if code != 423 {
		t.Fatalf("expected 423 after lock, got %d", code)
	}
}

func TestDesktopRPC_CLIInterop(t *testing.T) {
	e := newDesktopEnv(t)
	c := startDesktop(t, e)
	c.ok("app.hello", nil)
	waitForBridge(t, e.port)
	setupDesktopVault(t, c)
	res := c.ok("item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "username": "me", "password": "pw-1234567"}})
	token := c.ok("bridge.info", nil)["token"].(string)
	code, saved := bridgeCall(t, e.port, "POST", "/api/passkeys/create", token, map[string]any{"origin": "https://github.com", "rpId": "github.com", "user": map[string]any{"id": "dXNlcg", "name": "me"}, "clientDataHash": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "target": map[string]any{"id": res["item"].(map[string]any)["id"]}})
	if code != 200 || saved["ok"] != true {
		t.Fatalf("save passkey: %d %v", code, saved)
	}
	keep := saved["credentialId"].(string)

	list := exec.Command(e.pm, "--vault", e.vault, "space", "list")
	list.Env = e.env
	out := runCommand(t, list)
	if !strings.Contains(out, "Work") || !strings.Contains(out, "Family") {
		t.Fatalf("CLI could not read the desktop vault through the session:\n%s", out)
	}
	create := exec.Command(e.pm, "--vault", e.vault, "space", "create", "FromCLI")
	create.Env = e.env
	out = runCommand(t, create)
	if !strings.Contains(out, "created") {
		t.Fatalf("CLI space create failed:\n%s", out)
	}

	deadline := time.Now().Add(5 * time.Second)
	var snap map[string]any
	for time.Now().Before(deadline) {
		snap = c.ok("vault.snapshot", nil)
		if strings.Contains(strings.Join(spaceNames(snap), ","), "FromCLI") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(strings.Join(spaceNames(snap), ","), "FromCLI") {
		t.Fatalf("desktop did not pick up the CLI change: %v", spaceNames(snap))
	}
	changed := false
	for _, ev := range c.events {
		if ev["event"] == "vault.changed" {
			changed = true
		}
	}
	if !changed {
		t.Fatalf("expected a vault.changed event for the CLI write")
	}

	c.ok("vault.lock", nil)
	snap = snapshotOf(t, c.ok("vault.unlock", map[string]any{"password": desktopPassword}))
	gh := findItem(snap, "password", "GitHub")
	if gh == nil || len(gh["passkeys"].([]any)) != 1 {
		t.Fatalf("passkey did not survive a CLI save: %v", gh)
	}
	if gh["passkeys"].([]any)[0].(map[string]any)["credentialId"] != keep {
		t.Fatalf("wrong passkey after CLI save: %v", gh["passkeys"])
	}

	second := startDesktop(t, e)
	resumed := snapshotOf(t, second.ok("vault.unlockSession", nil))
	if findItem(resumed, "password", "GitHub") == nil {
		t.Fatalf("a second backend should resume the CLI session")
	}
	second.close()

	c.ok("vault.lock", nil)
	c.fails("vault.unlockSession", nil, "locked")
}
