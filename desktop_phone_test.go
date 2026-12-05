package main

import (
	"testing"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

func TestTypesListWorksLocked(t *testing.T) {
	s, _ := watchtowerTestServer(t)
	res, e := call(t, s, "types.list", nil)
	if e != nil {
		t.Fatal(e)
	}
	types, _ := res["types"].([]any)
	if len(types) != len(src.ItemPresentations) {
		t.Fatalf("got %d types", len(types))
	}
	first := types[0].(map[string]any)
	if first["id"] != "password" || first["primary"] != "password" || len(first["fields"].([]any)) == 0 {
		t.Fatalf("first type: %v", first)
	}
}

func TestTOTPCodesAndSnapshotTitles(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	if _, e := call(t, s, "totp.codes", nil); e == nil || e.Code != "locked" {
		t.Fatalf("codes need an unlocked vault: %v", e)
	}
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e != nil {
		t.Fatal(e)
	}
	const key = "JBSW Y3DP EHPK 3PXP"
	if _, e := call(t, s, "item.add", map[string]any{"type": "totp", "f": map[string]any{"account": "GitHub", "secret": key}}); e != nil {
		t.Fatal(e)
	}
	if _, e := call(t, s, "item.add", map[string]any{"type": "password", "f": map[string]any{"account": "Proton", "username": "aarav@proton.me", "password": "x", "totp": "JBSWY3DPEHPK3PXQ"}}); e != nil {
		t.Fatal(e)
	}

	before := time.Now()
	res, e := call(t, s, "totp.codes", nil)
	if e != nil {
		t.Fatal(e)
	}
	byID := map[string]map[string]any{}
	snap, e := call(t, s, "vault.snapshot", nil)
	if e != nil {
		t.Fatal(e)
	}
	titles := map[string]string{}
	for _, it := range snap["items"].([]any) {
		m := it.(map[string]any)
		titles[m["id"].(string)] = m["title"].(string) + "|" + m["subtitle"].(string)
	}
	for _, c := range res["codes"].([]any) {
		m := c.(map[string]any)
		byID[titles[m["id"].(string)]] = m
	}
	gh := byID["GitHub|6 digits · 30s"]
	if gh == nil {
		t.Fatalf("no GitHub code in %v (titles %v)", res, titles)
	}
	want, _ := src.TOTPAt(key, before)
	if gh["code"] != want && gh["code"] != mustTOTP(t, key, before.Add(time.Second)) {
		t.Fatalf("code %v, want %s", gh["code"], want)
	}
	exp := int64(gh["expiresAt"].(float64))
	if exp%30000 != 0 || exp <= before.UnixMilli() || exp > before.UnixMilli()+31000 {
		t.Fatalf("expiresAt %d", exp)
	}
	if gh["next"] != mustTOTP(t, key, time.UnixMilli(exp)) {
		t.Fatalf("next %v", gh["next"])
	}
	if p := byID["Proton|aarav@proton.me"]; p == nil || p["code"] != mustTOTP(t, "JBSWY3DPEHPK3PXQ", time.UnixMilli(exp-1000)) {
		t.Fatalf("a login's two-factor code is listed too: %v", res)
	}
	if v := totpView("x", "bad!!", before); v["error"] == nil || v["code"] != nil {
		t.Fatalf("a bad setup key reports an error: %v", v)
	}
}

func mustTOTP(t *testing.T, key string, at time.Time) string {
	t.Helper()
	c, err := src.TOTPAt(key, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
