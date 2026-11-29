package apm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMail is an httptest stand-in for POST /v1/mail/send.
type fakeMail struct {
	mu      sync.Mutex
	reqs    []MailRequest
	headers []http.Header
	status  int
	retry   string
	errCode string
}

func newFakeMail(t *testing.T) (*fakeMail, *httptest.Server) {
	t.Helper()
	f := &fakeMail{status: http.StatusNoContent}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/mail/send" {
			http.NotFound(w, r)
			return
		}
		var req MailRequest
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.headers = append(f.headers, r.Header.Clone())
		status, retry, code := f.status, f.retry, f.errCode
		f.mu.Unlock()
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		if status == http.StatusNoContent {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"code":"` + code + `","message":"x"}}`))
	}))
	t.Cleanup(ts.Close)
	t.Setenv("APM_SYNC_URL", ts.URL)
	t.Setenv(EnvMailDir, "")
	return f, ts
}

func (f *fakeMail) requests() []MailRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]MailRequest(nil), f.reqs...)
}

func TestSendRecoveryCodeRequest(t *testing.T) {
	f, _ := newFakeMail(t)
	prev := ClientVersion
	ClientVersion = "12.0.0"
	defer func() { ClientVersion = prev }()

	if err := SendRecoveryCode(context.Background(), "alice@example.com", "482913", MailPurposeRecoverySetup, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Template != MailRecoveryCode || r.To != "alice@example.com" || r.Data["code"] != "482913" || r.Data["purpose"] != MailPurposeRecoverySetup || r.Data["expiresMinutes"] != json.Number("15") {
		t.Fatalf("request = %+v", r)
	}
	if got := f.headers[0].Get("X-APM-Client"); got != "pm/12.0.0" {
		t.Fatalf("X-APM-Client = %q", got)
	}
	if f.headers[0].Get("Authorization") != "" {
		t.Fatal("no account: no token is sent")
	}
}

func TestSendMailErrorsAreForPeople(t *testing.T) {
	f, ts := newFakeMail(t)
	send := func() error {
		return SendRecoveryCode(context.Background(), "a@example.com", "123456", MailPurposeVaultRecovery, 15*time.Minute)
	}

	f.status, f.retry, f.errCode = http.StatusTooManyRequests, "1200", "rate_limited"
	err := send()
	var me *MailError
	if !errors.As(err, &me) || me.Status != 429 || me.RetryAfter != 20*time.Minute || err.Error() != "Too many emails were sent from here. Try again in 20 minutes." {
		t.Fatalf("429: %#v %v", me, err)
	}
	f.status, f.retry, f.errCode = http.StatusBadRequest, "", "invalid_address"
	if err := send(); err == nil || err.Error() != "That email address can't receive APM emails. Check it and try again." {
		t.Fatalf("400 address: %v", err)
	}
	f.errCode = "invalid_field"
	if err := send(); err == nil || err.Error() != "Could not send the email. Update APM and try again." {
		t.Fatalf("400 field: %v", err)
	}
	f.status, f.errCode = http.StatusBadGateway, "mail_failed"
	if err := send(); err == nil || err.Error() != "Could not send the email right now. Try again in a moment." {
		t.Fatalf("502: %v", err)
	}
	ts.Close()
	err = send()
	if err == nil || err.Error() != "Could not send the email. Check your connection and try again." || MailErrorText(err) != err.Error() {
		t.Fatalf("offline: %v", err)
	}
}

// APM_DESKTOP_MAIL_DIR keeps working for tests and development: the request
// is written to a file and nothing goes over the network.
func TestSendMailToDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(EnvMailDir, dir)
	t.Setenv("APM_SYNC_URL", "http://127.0.0.1:1") // would fail if used
	if err := SendRecoveryCode(context.Background(), "a@example.com", "654321", MailPurposeVaultRecovery, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("%d files", len(entries))
	}
	data, _ := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	for _, want := range []string{"To: a@example.com\n", "Template: recovery_code\n", "Code: 654321\n", "purpose: vault_recovery\n"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("mail file misses %q:\n%s", want, data)
		}
	}
}

// Under go test, nothing reaches the live server unless a test points pm at
// a fake one.
func TestSendMailOffInTestsWithoutURL(t *testing.T) {
	t.Setenv("APM_SYNC_URL", "")
	t.Setenv(EnvMailDir, "")
	if err := SendRecoveryReady(context.Background(), "a@example.com", ""); !errors.Is(err, errMailOffInTests) {
		t.Fatalf("err = %v", err)
	}
}

func TestMailClientVersion(t *testing.T) {
	prev := ClientVersion
	defer func() { ClientVersion = prev }()
	for in, want := range map[string]string{"12.0.0": "12.0.0", "v12.1.0-rc.1": "12.1.0-rc.1", "": "dev", "-x": "x", "1.0 beta<script>": "1.0betascript"} {
		ClientVersion = in
		if got := mailClientVersion(); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// An alert end to end: the action's notice reaches the fake server with only
// the typed fields its kind allows.
func TestSecurityNoticeEndToEnd(t *testing.T) {
	isolate(t)
	f, _ := newFakeMail(t)
	defer EnableNoticesForTest()()
	v := &Vault{AlertsEnabled: true, AlertEmail: "alerts@example.com", RecoveryEmail: "rec@example.com"}

	hint := NotifySecurity(v, Notice{Kind: NoticeRecoveryChanged, Source: NoticeSourceCLI, Method: RecoveryMethodCodes, Change: RecoveryChangeReplaced, App: "ignored", Count: 9})
	if hint != "a•••@example.com" {
		t.Fatalf("hint = %q", hint)
	}
	WaitNotices(5 * time.Second)
	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	want := map[string]any{"kind": "recovery_changed", "source": "cli", "method": "codes", "change": "replaced"}
	if r.Template != MailAlert || r.To != "alerts@example.com" || len(r.Data) != len(want) {
		t.Fatalf("request = %+v", r)
	}
	for k, v := range want {
		if r.Data[k] != v {
			t.Fatalf("data[%s] = %v, want %v (%+v)", k, r.Data[k], v, r.Data)
		}
	}

	// A failed send never surfaces in the action; it lands in the audit log.
	f.status, f.errCode = http.StatusBadGateway, "mail_failed"
	NotifySecurity(v, Notice{Kind: NoticePasswordChanged})
	WaitNotices(5 * time.Second)
	got, _ := GetAuditLogs(0)
	found := false
	for _, e := range got {
		if e.Action == "SECURITY_EMAIL_FAILED" && strings.HasPrefix(e.Details, "password_changed: ") && !strings.Contains(e.Details, "alerts@") {
			found = true
		}
	}
	if !found {
		t.Fatalf("failure not in the audit log: %+v", got)
	}
}

func TestNoticeAddressChoice(t *testing.T) {
	signedIn := &SyncState{Email: "account@example.com", SessionToken: "tok", EmailVerified: true}
	cases := []struct {
		name string
		v    *Vault
		want string
	}{
		{"nothing set", &Vault{}, ""},
		{"nil vault", nil, ""},
		{"account wins", &Vault{Sync: signedIn, AlertsEnabled: true, AlertEmail: "alerts@example.com", RecoveryEmail: "rec@example.com"}, "account@example.com"},
		{"unverified account is skipped", &Vault{Sync: &SyncState{Email: "new@example.com", SessionToken: "tok"}, RecoveryEmail: "rec@example.com"}, "rec@example.com"},
		{"signed-out sync block is skipped", &Vault{Sync: &SyncState{Email: "old@example.com", EmailVerified: true}, AlertsEnabled: true, AlertEmail: "alerts@example.com"}, "alerts@example.com"},
		{"alert email", &Vault{AlertsEnabled: true, AlertEmail: " alerts@example.com ", RecoveryEmail: "rec@example.com"}, "alerts@example.com"},
		{"alerts off: recovery email", &Vault{AlertsEnabled: false, AlertEmail: "alerts@example.com", RecoveryEmail: "rec@example.com"}, "rec@example.com"},
		{"alerts off, no recovery", &Vault{AlertsEnabled: false, AlertEmail: "alerts@example.com"}, ""},
		{"recovery only", &Vault{RecoveryEmail: "rec@example.com"}, "rec@example.com"},
	}
	for _, c := range cases {
		if got := NoticeAddress(c.v); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if NoticeAddressHint(&Vault{}) != "" || NoticeLine("") != "" {
		t.Error("no address: no hint and no line")
	}
	if got := NoticeLine(NoticeAddressHint(&Vault{RecoveryEmail: "alice@gmail.com"})); got != "APM will email a•••@gmail.com about this." {
		t.Errorf("line = %q", got)
	}
}

// No address, no email, no network call.
func TestNoAddressSendsNothing(t *testing.T) {
	sent, restore := CaptureNotices()
	defer restore()
	if hint := NotifySecurity(&Vault{AlertEmail: "x@example.com"}, Notice{Kind: NoticePasswordChanged}); hint != "" {
		t.Fatalf("hint = %q", hint)
	}
	NotifySecurityTo("", Notice{Kind: NoticeExport})
	NotifyRecoveryReady(" ", NoticeSourceCLI)
	SendAlert(&Vault{AlertsEnabled: false, AlertEmail: "x@example.com", SecurityLevel: 3}, LevelAll, "ENTRY ADDED", "")
	if got := sent(); len(got) != 0 {
		t.Fatalf("sent %+v", got)
	}
}

// Security notices ignore the alert level; level-gated alerts don't.
func TestAlertLevelOnlyGatesNoisyAlerts(t *testing.T) {
	sent, restore := CaptureNotices()
	defer restore()
	v := &Vault{AlertsEnabled: true, AlertEmail: "alerts@example.com", SecurityLevel: 1}
	SendAlert(v, LevelAll, "ENTRY ADDED", "Added GitHub")
	SendAlert(v, LevelAll, "ENTRY DELETED", "Deleted GitHub")
	NotifySecurity(v, Notice{Kind: NoticePasswordChanged})
	v.SecurityLevel = 3
	SendAlert(v, LevelAll, "ENTRY MODIFIED", "Modified GitHub (Password)")
	SendAlert(v, LevelAll, "SOMETHING ELSE", "")
	got := sent() // sent in the background, so in any order
	kinds := map[string]SentNotice{}
	for _, n := range got {
		kinds[n.Notice.Kind] = n
	}
	if len(got) != 2 || kinds[NoticePasswordChanged].To != "alerts@example.com" || kinds[NoticeEntryChanged].To != "alerts@example.com" {
		t.Fatalf("sent %+v", got)
	}
	// Item titles stay on the device.
	if d := kinds[NoticeEntryChanged].Notice.Data(); len(d) != 1 || d["kind"] != NoticeEntryChanged {
		t.Fatalf("data = %+v", d)
	}
}

func TestNoticeDataOnlyAllowedFields(t *testing.T) {
	on := true
	cases := []struct {
		n    Notice
		want map[string]any
	}{
		{Notice{Kind: NoticePasswordChanged, Source: "desktop", Count: 3, App: "x"}, map[string]any{"kind": "password_changed", "source": "desktop"}},
		{Notice{Kind: NoticeLockoutChanged, Count: 0}, map[string]any{"kind": "lockout_changed", "count": 0}},
		{Notice{Kind: NoticeExport, Count: 0}, map[string]any{"kind": "export"}},
		{Notice{Kind: NoticeAlertsChanged, Enabled: &on, Level: 7}, map[string]any{"kind": "alerts_changed", "enabled": true}},
		{Notice{Kind: NoticeTouchIDChanged, Enabled: &on, Source: "cli"}, map[string]any{"kind": "touch_id_changed", "enabled": true}},
		{Notice{Kind: NoticeAssistantAllowed, App: "claude.ai/desktop <x>"}, map[string]any{"kind": "assistant_allowed", "app": "claude ai desktop x"}},
		{Notice{Kind: NoticeExtensionPaired, App: "..."}, map[string]any{"kind": "extension_paired"}},
	}
	for _, c := range cases {
		got := c.n.Data()
		if len(got) != len(c.want) {
			t.Errorf("%s: %+v, want %+v", c.n.Kind, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v", c.n.Kind, k, got[k], v)
			}
		}
	}
	if got := MailSafeName(strings.Repeat("ab ", 40)); len([]rune(got)) > 64 {
		t.Errorf("name not capped: %d", len(got))
	}
	if got := MailSafeName("Aarav’s Mac (work)"); got != "Aarav’s Mac (work)" {
		t.Errorf("got %q", got)
	}
}
