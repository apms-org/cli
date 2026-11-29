package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// mailFake stands in for POST /v1/mail/send on the APM server.
type mailFake struct {
	mu   sync.Mutex
	reqs []src.MailRequest
	ts   *httptest.Server
}

func newMailFake(t *testing.T) *mailFake {
	t.Helper()
	f := &mailFake{}
	f.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/mail/send" || r.Header.Get("X-APM-Client") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req src.MailRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(f.ts.Close)
	t.Setenv("APM_SYNC_URL", f.ts.URL)
	t.Setenv(src.EnvMailDir, "")
	t.Cleanup(src.EnableNoticesForTest())
	return f
}

func (f *mailFake) all() []src.MailRequest {
	src.WaitNotices(5 * time.Second)
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]src.MailRequest(nil), f.reqs...)
}

func (f *mailFake) last(template string) src.MailRequest {
	reqs := f.all()
	for i := len(reqs) - 1; i >= 0; i-- {
		if reqs[i].Template == template {
			return reqs[i]
		}
	}
	return src.MailRequest{}
}

// The recovery email flow in the desktop app: the code and the "recovery is
// set up" email go through the APM server, then a password change emails
// the recovery address (no account and no alert email are set).
func TestDesktopRecoveryEmailThroughServer(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	f := newMailFake(t)
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e != nil {
		t.Fatal(e)
	}
	if _, e := call(t, s, "recovery.email.start", map[string]any{"email": "Rec@Example.com"}); e != nil {
		t.Fatal(e)
	}
	code := f.last(src.MailRecoveryCode)
	if code.To != "rec@example.com" || code.Data["purpose"] != src.MailPurposeRecoverySetup || len(code.Data["code"].(string)) != 6 || code.Data["expiresMinutes"] != float64(15) {
		t.Fatalf("code request = %+v", code)
	}
	res, e := call(t, s, "recovery.email.verify", map[string]any{"code": code.Data["code"]})
	if e != nil {
		t.Fatal(e)
	}
	if res["key"] == "" || res["notice"] != "r•••@example.com" {
		t.Fatalf("verify = %v", res)
	}
	if ready := f.last(src.MailRecoveryReady); ready.To != "rec@example.com" || ready.Data["source"] != "desktop" {
		t.Fatalf("ready = %+v", ready)
	}

	res, e = call(t, s, "security.changePassword", map[string]any{"current": pw, "next": "NewValidPass456!"})
	if e != nil {
		t.Fatal(e)
	}
	if res["notice"] != "r•••@example.com" {
		t.Fatalf("change = %v", res)
	}
	alert := f.last(src.MailAlert)
	if alert.To != "rec@example.com" || alert.Data["kind"] != src.NoticePasswordChanged || alert.Data["source"] != "desktop" || len(alert.Data) != 2 {
		t.Fatalf("alert = %+v", alert)
	}

	// Recovering: the code goes to the recovery email, for vault recovery.
	call(t, s, "vault.lock", map[string]any{})
	if _, e := call(t, s, "recover.start", map[string]any{}); e != nil {
		t.Fatal(e)
	}
	if _, e := call(t, s, "recover.email.send", map[string]any{"email": "rec@example.com"}); e != nil {
		t.Fatal(e)
	}
	if rc := f.last(src.MailRecoveryCode); rc.Data["purpose"] != src.MailPurposeVaultRecovery || rc.To != "rec@example.com" {
		t.Fatalf("recovery code = %+v", rc)
	}

	// Offline: a plain message, nothing about SMTP.
	f.ts.Close()
	_, e = call(t, s, "recover.email.send", map[string]any{"email": "rec@example.com"})
	if e == nil || e.Code != "network" || e.Message != "Could not send the email. Check your connection and try again." {
		t.Fatalf("offline = %+v", e)
	}
}

// Every sensitive action in the desktop app sends its notice, to the right
// address, and says so in its result.
func TestDesktopSecurityNoticeTriggers(t *testing.T) {
	s, pw := watchtowerTestServer(t)
	sent, restore := src.CaptureNotices()
	defer restore()
	if _, e := call(t, s, "vault.unlock", map[string]any{"password": pw}); e != nil {
		t.Fatal(e)
	}
	meta := func(res map[string]any) map[string]any {
		return res["snapshot"].(map[string]any)["meta"].(map[string]any)
	}
	expect := func(step string, res map[string]any, kind, to, hint string) {
		t.Helper()
		got := sent()
		if len(got) == 0 {
			t.Fatalf("%s: nothing sent", step)
		}
		n := got[len(got)-1]
		if n.Notice.Kind != kind || n.To != to {
			t.Fatalf("%s: sent %+v, want %s to %s", step, n, kind, to)
		}
		if hint != "" && res["notice"] != hint {
			t.Fatalf("%s: notice = %v, want %q", step, res["notice"], hint)
		}
	}

	// No address yet: an action sends nothing and says nothing.
	res, e := call(t, s, "recovery.codes.generate", map[string]any{"count": 3})
	if e != nil || res["notice"] != "" || len(sent()) != 0 || meta(res)["noticeEmail"] != "" {
		t.Fatalf("no address: %v %+v %v", res, e, sent())
	}

	res, e = call(t, s, "vault.meta", map[string]any{"alerts": true, "alertEmail": "alerts@example.com"})
	if e != nil {
		t.Fatal(e)
	}
	expect("alerts on", res, src.NoticeAlertsChanged, "alerts@example.com", "a•••@example.com")
	if meta(res)["noticeEmail"] != "a•••@example.com" {
		t.Fatalf("noticeEmail = %v", meta(res)["noticeEmail"])
	}

	res, _ = call(t, s, "recovery.codes.generate", map[string]any{"count": 3})
	expect("codes", res, src.NoticeRecoveryChanged, "alerts@example.com", "a•••@example.com")
	if n := sent()[len(sent())-1].Notice; n.Method != src.RecoveryMethodCodes || n.Change != src.RecoveryChangeReplaced {
		t.Fatalf("codes notice = %+v", n)
	}

	res, e = call(t, s, "security.profile", map[string]any{"profile": "hardened"})
	if e != nil {
		t.Fatal(e)
	}
	expect("profile", res, src.NoticeProfileChanged, "alerts@example.com", "a•••@example.com")

	res, e = call(t, s, "sessions.issue", map[string]any{"minutes": 5})
	if e != nil {
		t.Fatal(e)
	}
	expect("session issued", res, src.NoticeSessionIssued, "alerts@example.com", "a•••@example.com")
	res, e = call(t, s, "sessions.revoke", map[string]any{"id": res["id"]})
	if e != nil {
		t.Fatal(e)
	}
	expect("session revoked", res, src.NoticeSessionRevoked, "alerts@example.com", "a•••@example.com")

	res, e = call(t, s, "data.export", map[string]any{"format": "json", "path": filepath.Join(t.TempDir(), "out.json")})
	if e != nil {
		t.Fatal(e)
	}
	expect("export", res, src.NoticeExport, "alerts@example.com", "a•••@example.com")
	if n := sent()[len(sent())-1].Notice; n.Count != 3 {
		t.Fatalf("export count = %d", n.Count)
	}

	// A routine change sends nothing.
	before := len(sent())
	if _, e := call(t, s, "vault.meta", map[string]any{"name": "Work"}); e != nil {
		t.Fatal(e)
	}
	if len(sent()) != before {
		t.Fatalf("renaming the vault emailed: %+v", sent()[before:])
	}

	// Turning alerts off still tells the alert address.
	res, _ = call(t, s, "vault.meta", map[string]any{"alerts": false})
	expect("alerts off", res, src.NoticeAlertsChanged, "alerts@example.com", "a•••@example.com")
	if n := sent()[len(sent())-1].Notice; n.Enabled == nil || *n.Enabled {
		t.Fatalf("alerts off notice = %+v", n)
	}

	// With alerts off and no recovery email, nothing goes out.
	before = len(sent())
	if _, e := call(t, s, "recovery.reset", map[string]any{}); e != nil {
		t.Fatal(e)
	}
	if len(sent()) != before {
		t.Fatalf("no address, still emailed: %+v", sent()[before:])
	}

	// The recovery email is the fallback address.
	s.vault.SetRecoveryEmail("rec@example.com")
	res, e = call(t, s, "recovery.reset", map[string]any{})
	if e != nil {
		t.Fatal(e)
	}
	expect("recovery removed", res, src.NoticeRecoveryRemoved, "rec@example.com", "r•••@example.com")

	call(t, s, "vault.meta", map[string]any{"alerts": true})
	res, e = call(t, s, "vault.destroy", map[string]any{"confirm": "DESTROY"})
	if e != nil {
		t.Fatal(e)
	}
	expect("destroy", res, src.NoticeVaultDestroyed, "alerts@example.com", "a•••@example.com")
}
