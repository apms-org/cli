package main

import (
	"os"
	"testing"
)

func autofillIDs(t *testing.T, res map[string]any) []string {
	t.Helper()
	items, _ := res["items"].([]any)
	out := []string{}
	for _, it := range items {
		m := it.(map[string]any)
		out = append(out, m["title"].(string))
	}
	return out
}

func TestAutofillScore(t *testing.T) {
	urls := []string{"https://accounts.example.com/login", "androidapp://com.example.app"}
	cases := []struct {
		t    autofillTarget
		want int
	}{
		{autofillTarget{WebDomain: "accounts.example.com"}, 3},
		{autofillTarget{WebDomain: "www.example.com"}, 1},
		{autofillTarget{WebDomain: "example.org"}, 0},
		{autofillTarget{PackageName: "com.example.app"}, 2},
		{autofillTarget{PackageName: "com.evil.app"}, 0},
		{autofillTarget{WebDomain: "evil.com", PackageName: "com.example.app"}, 0},
		{autofillTarget{WebDomain: "com.example.app"}, 0},
	}
	for _, c := range cases {
		if got := autofillScore(c.t, urls); got != c.want {
			t.Errorf("%+v: got %d, want %d", c.t, got, c.want)
		}
	}
}

func TestAutofillRPC(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	if _, e := call(t, s, "autofill.match", map[string]any{"webDomain": "github.com"}); e == nil || e.Code != "locked" {
		t.Fatalf("match needs an unlocked vault: %v", e)
	}
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e != nil {
		t.Fatal(e)
	}

	res, e := call(t, s, "autofill.save", map[string]any{"webDomain": "login.github.com", "username": "alice", "password": "S3cret!pass"})
	if e != nil || res["added"] != true {
		t.Fatalf("save new: %v %v", res, e)
	}
	title := res["title"].(string)
	if title != "github.com" {
		t.Fatalf("title: %q", title)
	}

	res, e = call(t, s, "autofill.match", map[string]any{"webDomain": "login.github.com", "packageName": "com.android.chrome"})
	if e != nil {
		t.Fatal(e)
	}
	got := autofillIDs(t, res)
	if len(got) != 1 || got[0] != "github.com" {
		t.Fatalf("match: %v", got)
	}
	id := res["items"].([]any)[0].(map[string]any)["id"].(string)

	res, e = call(t, s, "autofill.save", map[string]any{"webDomain": "login.github.com", "username": "alice", "password": "N3wer!pass"})
	if e != nil || res["updated"] != true {
		t.Fatalf("save update: %v %v", res, e)
	}

	fill, e := call(t, s, "autofill.fill", map[string]any{"id": id})
	if e != nil || fill["password"] != "N3wer!pass" || fill["username"] != "alice" {
		t.Fatalf("fill: %v %v", fill, e)
	}

	res, _ = call(t, s, "autofill.match", map[string]any{"packageName": "com.github.android"})
	if len(autofillIDs(t, res)) != 0 {
		t.Fatalf("app should not match yet: %v", res)
	}
	if _, e := call(t, s, "autofill.fill", map[string]any{"id": id, "link": true, "packageName": "com.github.android"}); e != nil {
		t.Fatal(e)
	}
	res, _ = call(t, s, "autofill.match", map[string]any{"packageName": "com.github.android"})
	if got := autofillIDs(t, res); len(got) != 1 {
		t.Fatalf("linked app should match: %v", got)
	}

	res, _ = call(t, s, "autofill.match", map[string]any{"query": "git"})
	if got := autofillIDs(t, res); len(got) < 3 {
		t.Fatalf("search should find GitHub, GitLab and github.com: %v", got)
	}

	res, _ = call(t, s, "autofill.match", map[string]any{"all": true, "webDomain": "github.com"})
	if got := autofillIDs(t, res); len(got) != 4 || got[0] != "github.com" {
		t.Fatalf("all should list every login, the match first: %v", got)
	}

	if res, e := call(t, s, "autofill.save", map[string]any{"packageName": "com.github.android", "username": "bob", "password": "x"}); e != nil || res["added"] != true {
		t.Fatalf("save for another user: %v %v", res, e)
	}
}

func TestUnreadableVault(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, data[:len(data)-40], 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e == nil || e.Code != "vault_damaged" {
		t.Fatalf("a cut-short vault with the right password should be damaged, got %+v", e)
	}
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": "nope"}); e == nil || e.Code != "wrong_password" {
		t.Fatalf("a wrong password should still be wrong, got %+v", e)
	}
}

func TestAutofillCodes(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e != nil {
		t.Fatal(e)
	}
	add := func(typ string, f map[string]any) {
		t.Helper()
		if _, e := call(t, s, "item.add", map[string]any{"type": typ, "f": f}); e != nil {
			t.Fatalf("add %s: %+v", typ, e)
		}
	}
	add("totp", map[string]any{"account": "Slack", "secret": "JBSWY3DPEHPK3PXP", "domain": "slack.com"})
	add("password", map[string]any{"account": "Figma", "username": "alice", "password": "pw", "website": "https://figma.com", "totp": "JBSWY3DPEHPK3PXP"})

	res, e := call(t, s, "autofill.match", map[string]any{"webDomain": "app.slack.com", "codes": true})
	if e != nil {
		t.Fatal(e)
	}
	items, _ := res["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["kind"] != "code" {
		t.Fatalf("a standalone code should match its domain: %v", items)
	}
	fill, e := call(t, s, "autofill.fill", map[string]any{"id": items[0].(map[string]any)["id"]})
	code, _ := fill["totp"].(map[string]any)
	if e != nil || code == nil || len(toStr(code["code"])) != 6 || fill["password"] != "" {
		t.Fatalf("filling a code should give only the code: %v %v", fill, e)
	}

	res, _ = call(t, s, "autofill.match", map[string]any{"webDomain": "figma.com", "codes": true})
	if got := autofillIDs(t, res); len(got) != 1 || got[0] != "Figma" {
		t.Fatalf("a login's own code is offered once, as the login: %v", got)
	}
	res, _ = call(t, s, "autofill.match", map[string]any{"webDomain": "github.com", "codes": true})
	if got := autofillIDs(t, res); len(got) != 0 {
		t.Fatalf("logins without a code are not offered for a code field: %v", got)
	}
	res, _ = call(t, s, "autofill.match", map[string]any{"webDomain": "app.slack.com"})
	if got := autofillIDs(t, res); len(got) != 0 {
		t.Fatalf("codes are only offered for code fields: %v", got)
	}
}
