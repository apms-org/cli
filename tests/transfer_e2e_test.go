package apm_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// syntheticBitwarden writes a Bitwarden-shaped export with made-up data: a
// login with a passkey and a one-time code, a passkey-only login, a note, a
// login that duplicates one already in the vault, and a Steam code.
func syntheticBitwarden(t *testing.T, dir string) (string, *ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der2, _ := x509.MarshalPKCS8PrivateKey(priv2)
	b64u := base64.RawURLEncoding.EncodeToString
	guid := "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	doc := map[string]any{
		"encrypted": false,
		"folders":   []any{map[string]any{"id": "f1", "name": "Work"}},
		"items": []any{
			map[string]any{"id": "1", "type": 1, "name": "Example", "notes": "made-up note", "favorite": true, "folderId": "f1",
				"fields": []any{map[string]any{"name": "PIN", "value": "0000", "type": 1}},
				"login": map[string]any{"username": "tester@example.com", "password": "synthetic-pass-1", "totp": "JBSWY3DPEHPK3PXP",
					"uris": []any{map[string]any{"uri": "https://example.com/login", "match": nil}, map[string]any{"uri": "https://app.example.com", "match": nil}},
					"fido2Credentials": []any{map[string]any{"credentialId": guid, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
						"keyValue": b64u(der), "rpId": "example.com", "userHandle": b64u([]byte("user-handle-1")), "userName": "tester@example.com",
						"counter": "0", "rpName": "Example", "userDisplayName": "Tester", "discoverable": "true", "creationDate": "2025-03-01T10:00:00.000Z"}}},
				"passwordHistory": []any{map[string]any{"password": "synthetic-old-pass", "lastUsedDate": "2024-01-01T00:00:00.000Z"}}},
			map[string]any{"id": "2", "type": 1, "name": "Passkey only", "login": map[string]any{"uris": []any{map[string]any{"uri": "https://passkeys.test"}},
				"fido2Credentials": []any{map[string]any{"credentialId": "b64." + b64u([]byte("a-longer-credential-id-32-bytes!")), "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
					"keyValue": b64u(der2), "rpId": "passkeys.test", "userHandle": b64u([]byte("u2")), "userName": "tester", "counter": "3", "discoverable": "true", "creationDate": "2025-03-02T10:00:00.000Z"}}}},
			map[string]any{"id": "3", "type": 2, "name": "Synthetic note", "notes": "hello", "secureNote": map[string]any{"type": 0}},
			map[string]any{"id": "4", "type": 1, "name": "Existing (copy)", "login": map[string]any{"username": "octo", "password": "different-pass", "uris": []any{map[string]any{"uri": "https://github.com"}}}},
			map[string]any{"id": "5", "type": 1, "name": "Game", "login": map[string]any{"username": "g", "password": "p", "totp": "steam://ABCDEF"}},
		},
	}
	path := filepath.Join(dir, "bitwarden_synthetic.json")
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path, priv, b64u(mustHex(t, strings.ReplaceAll(guid, "-", "")))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	out := make([]byte, len(s)/2)
	for i := range out {
		var b byte
		for _, c := range s[2*i : 2*i+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				b |= byte(c-'a') + 10
			}
		}
		out[i] = b
	}
	return out
}

func rowByTitle(t *testing.T, plan map[string]any, title string) map[string]any {
	t.Helper()
	for _, r := range listOf(plan["rows"]) {
		if r["title"] == title {
			return r
		}
	}
	t.Fatalf("no row %q in plan", title)
	return nil
}

func TestTransfer_DesktopImportCompareExport(t *testing.T) {
	e := newDesktopEnv(t)
	c := startDesktop(t, e)
	setupDesktopVault(t, c)
	c.ok("item.add", map[string]any{"type": "password", "f": map[string]any{"account": "GitHub", "username": "octo", "password": "pw-1234567", "website": "github.com"}})
	file, priv, credID := syntheticBitwarden(t, e.dir)

	formats := c.ok("transfer.formats", nil)
	vendors := map[string]bool{}
	for _, f := range listOf(formats["formats"]) {
		vendors[f["vendor"].(string)] = true
	}
	for _, v := range []string{"apm", "bitwarden", "1password", "keepass", "cxf", "generic"} {
		if !vendors[v] {
			t.Errorf("transfer.formats is missing %s", v)
		}
	}

	prev := c.ok("transfer.preview", map[string]any{"path": file})
	if prev["vendor"] != "bitwarden" || prev["token"] == "" {
		t.Fatalf("preview header: %v", prev)
	}
	plan := prev["plan"].(map[string]any)
	sum := plan["summary"].(map[string]any)
	if sum["passkeys"].(float64) != 2 || sum["duplicates"].(float64) != 1 || sum["invalid"].(float64) != 1 {
		t.Fatalf("summary: %v", sum)
	}
	dup := rowByTitle(t, plan, "Existing (copy)")
	if dup["status"] != "duplicate" || dup["default"] != "skip" || dup["match"].(map[string]any)["title"] != "GitHub" {
		t.Fatalf("duplicate row: %v", dup)
	}
	if rowByTitle(t, plan, "Game")["status"] != "new" {
		t.Fatal("the login with a Steam code should still import")
	}

	// Folders become spaces when asked.
	replan := c.ok("transfer.plan", map[string]any{"token": prev["token"], "keepSpaces": true})
	if rowByTitle(t, replan["plan"].(map[string]any), "Example")["space"] != "Work" {
		t.Fatal("folder Work should map to the Work space")
	}

	res := c.ok("transfer.apply", map[string]any{"token": prev["token"], "keepSpaces": true, "decisions": map[string]any{}})
	result := res["result"].(map[string]any)
	if result["passkeysAdded"].(float64) != 2 || result["added"].(float64) < 4 {
		t.Fatalf("apply result: %v", result)
	}
	snap := snapshotOf(t, res)
	ex := findItem(snap, "password", "Example")
	if ex == nil || ex["space"] != "Work" || ex["fav"] != true {
		t.Fatalf("Example login: %v", ex)
	}
	if f := ex["f"].(map[string]any); !strings.Contains(f["notes"].(string), "PIN") || len(f["urls"].([]any)) != 1 {
		t.Fatalf("notes and urls: %v", f)
	}
	if len(ex["versions"].([]any)) != 1 {
		t.Fatalf("password history should become a version: %v", ex["versions"])
	}
	if pks := ex["passkeys"].([]any); len(pks) != 1 || pks[0].(map[string]any)["credentialId"] != credID {
		t.Fatalf("passkey credential ID should be the GUID's 16 bytes: %v", pks)
	}
	if f := ex["f"].(map[string]any); f["totp"] == "" || findItem(snap, "totp", "Example") != nil {
		t.Fatal("the login's code should stay inside the login")
	}
	c.fails("transfer.apply", map[string]any{"token": prev["token"]}, "expired")

	// The imported passkey signs for the site through the extension bridge.
	c.close()
	v := decodeVaultFile(t, e.vault, desktopPassword)
	var got map[string]any
	for _, en := range v.Entries {
		if en.Account == "Example" {
			b, _ := json.Marshal(en.Passkeys[0])
			_ = json.Unmarshal(b, &got)
		}
	}
	var jwk struct{ D string }
	_ = json.Unmarshal([]byte(mustJSONString(t, got["privateKey"])), &jwk)
	d, _ := base64.RawURLEncoding.DecodeString(jwk.D)
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil || !k.PublicKey.Equal(&priv.PublicKey) {
		t.Fatal("stored passkey key is not the exported key")
	}
	h := sha256.Sum256(binary.BigEndian.AppendUint32(nil, 7))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	if !ecdsa.VerifyASN1(&priv.PublicKey, h[:], sig) {
		t.Fatal("imported passkey does not verify")
	}

	c = startDesktop(t, e)
	c.ok("vault.unlock", map[string]any{"password": desktopPassword})
	// Importing the same file again changes nothing.
	again := c.ok("transfer.preview", map[string]any{"path": file, "keepSpaces": true})
	s2 := again["plan"].(map[string]any)["summary"].(map[string]any)
	if s2["new"].(float64) != 0 || s2["newPasskeys"].(float64) != 0 {
		t.Fatalf("second preview should find nothing new: %v", s2)
	}
	c.ok("transfer.discard", map[string]any{"token": again["token"]})

	// A dropped file arrives as bytes instead of a path.
	raw, _ := os.ReadFile(file)
	dropped := c.ok("transfer.preview", map[string]any{"name": "dropped.json", "data": base64.StdEncoding.EncodeToString(raw)})
	if dropped["fileName"] != "dropped.json" || dropped["vendor"] != "bitwarden" {
		t.Fatalf("preview from bytes: %v", dropped)
	}
	c.ok("transfer.discard", map[string]any{"token": dropped["token"]})

	// Export to every format, encrypted where possible, and compare back.
	for _, f := range []string{"apm", "cxf", "bitwarden", "csv", "txt"} {
		pv := c.ok("transfer.exportPreview", map[string]any{"format": f, "passkeys": true})
		ps := pv["summary"].(map[string]any)
		supports := ps["supports"].(map[string]any)
		wantKeys := 2.0
		if f == "cxf" {
			// CXF 1.0 excludes passkeys with a non-zero counter; the fixture's
			// second passkey has counter 3.
			wantKeys = 1
			if len(listOf(ps["excluded"])) != 1 {
				t.Errorf("cxf should explain the used passkey is left out: %v", ps)
			}
		}
		if supports["passkeys"] == true && ps["passkeys"].(float64) != wantKeys {
			t.Errorf("%s export should carry %v passkeys: %v", f, wantKeys, ps)
		}
		if supports["passkeys"] != true && len(listOf(ps["excluded"])) == 0 {
			t.Errorf("%s export should say passkeys are left out", f)
		}
		out := filepath.Join(e.dir, "out."+f)
		params := map[string]any{"format": f, "path": out, "passkeys": true}
		if supports["encryption"] == true {
			params["password"] = "export-pass-123"
		}
		r := c.ok("transfer.export", params)
		st, err := os.Stat(out)
		if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) || r["bytes"].(float64) == 0 {
			t.Fatalf("%s export file: %v %v", f, err, st)
		}
		if f == "txt" {
			continue
		}
		cmp := map[string]any{"path": out}
		if params["password"] != nil {
			if fail := c.fails("transfer.compare", cmp, "needs_password"); fail.Data["formatLabel"] == "" || fail.Data["formatLabel"] == nil {
				t.Errorf("%s: needs_password should name the format: %v", f, fail.Data)
			}
			cmp["password"] = "export-pass-123"
		}
		cr := c.ok("transfer.compare", cmp)
		cs := cr["plan"].(map[string]any)["summary"].(map[string]any)
		if f == "apm" && (cs["identical"].(float64) != cs["total"].(float64) || len(listOf(cr["vaultOnly"])) != 0) {
			t.Errorf("an APM export compared with its own vault should be identical: %v, only in vault %d", cs, len(listOf(cr["vaultOnly"])))
		}
		if f != "csv" && cs["newPasskeys"].(float64) != 0 {
			t.Errorf("%s: exported passkeys should all be found in the vault: %v", f, cs)
		}
	}
}

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	switch x := v.(type) {
	case string:
		return x
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func TestTransfer_CLIImportExport(t *testing.T) {
	e := newVaultOnly(t)
	file, _, _ := syntheticBitwarden(t, e.dir)
	stdin := desktopPassword + "\n"

	out := runPMOK(t, e, stdin, "import", file, "--dry-run")
	for _, want := range []string{"Bitwarden", "2 passkeys", "1 possible duplicate", "Existing (copy)", "Steam Guard", "Dry run"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "synthetic-pass-1") || strings.Contains(out, "different-pass") {
		t.Fatalf("dry run printed a secret without --show-secrets:\n%s", out)
	}

	out = runPMOK(t, e, stdin, "import", file, "--yes", "--keep-spaces", "--on-duplicate", "merge")
	if !strings.Contains(out, "2 passkeys") || !strings.Contains(out, "merged") || !strings.Contains(out, "Delete bitwarden_synthetic.json") {
		t.Fatalf("import output:\n%s", out)
	}
	out = runPMOK(t, e, stdin, "import", file, "--yes", "--keep-spaces")
	if !strings.Contains(out, "Nothing to import") {
		t.Fatalf("re-import should find nothing:\n%s", out)
	}

	jsonOut := runPMOK(t, e, stdin, "import", file, "--dry-run", "--json")
	var plan map[string]any
	if err := json.Unmarshal([]byte(jsonOut[strings.Index(jsonOut, "{"):]), &plan); err != nil {
		t.Fatalf("--json output is not JSON: %v\n%s", err, jsonOut)
	}

	cxf := filepath.Join(e.dir, "v.cxf.json")
	out = runPMOK(t, e, stdin, "export", "--format", "cxf", "-o", cxf)
	if !strings.Contains(out, "passkey") {
		t.Fatalf("cxf export output:\n%s", out)
	}
	enc := filepath.Join(e.dir, "v.json")
	runPMOK(t, e, stdin, "export", "-o", enc, "-p", "export-pass-123")
	if b, _ := os.ReadFile(enc); strings.Contains(string(b), "synthetic-pass-1") {
		t.Fatal("encrypted export contains a plaintext password")
	}
	if _, code := runPM(t, e, stdin, "export", "-o", enc, "-p", "x-pass-1234"); code == 0 {
		t.Fatal("export must not overwrite an existing file without --force")
	}
	out = runPMOK(t, e, stdin, "export", "compare", enc, "-p", "export-pass-123")
	if !strings.Contains(out, "0 only in the file") || !strings.Contains(out, "0 only in your vault") {
		t.Fatalf("compare with a fresh export should show no differences:\n%s", out)
	}
	out = runPMOK(t, e, stdin, "export", "--format", "csv", "--dry-run")
	if !strings.Contains(out, "CSV cannot hold passkeys") {
		t.Fatalf("csv dry run should explain passkeys are left out:\n%s", out)
	}
	if out := runPMOK(t, e, "", "import", "--formats"); !strings.Contains(out, "Credential Exchange") || !strings.Contains(out, "1Password") {
		t.Fatalf("--formats:\n%s", out)
	}
}
