package apm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// APM's emails (security alerts, recovery codes, "recovery is set up") are
// sent by the APM Sync API server, not by pm: pm asks POST /v1/mail/send
// for one of a fixed set of templates and fills only typed fields. pm holds
// no mail credentials. This is the only network use without an APM
// account, and it happens only when the user set an alert or recovery
// email. See server/api/PROTOCOL.md, Mail.

// ClientVersion is pm's version, sent as X-APM-Client: pm/<version>. main
// sets it from its build version.
var ClientVersion = "dev"

// EnvMailDir, when set, makes pm write each email request to a file in
// that folder instead of calling the server (tests and local development).
const EnvMailDir = "APM_DESKTOP_MAIL_DIR"

// Mail templates and the fields pm sends with them.
const (
	MailRecoveryCode  = "recovery_code"
	MailRecoveryReady = "recovery_ready"
	MailAlert         = "alert"

	MailPurposeRecoverySetup = "recovery_setup"
	MailPurposeVaultRecovery = "vault_recovery"
)

// MailRequest is the POST /v1/mail/send body.
type MailRequest struct {
	Template string         `json:"template"`
	To       string         `json:"to"`
	Data     map[string]any `json:"data,omitempty"`
}

// MailError is a failed send, with a message for the user.
type MailError struct {
	Status     int // HTTP status; 0 when the server wasn't reached
	Code       string
	RetryAfter time.Duration
	msg        string
	cause      error
}

func (e *MailError) Error() string { return e.msg }
func (e *MailError) Unwrap() error { return e.cause }

const mailOffline = "Could not send the email. Check your connection and try again."

// mailHTTP is the client for mail requests. Tests may replace it.
var mailHTTP = &http.Client{Timeout: 20 * time.Second}

// errMailOffInTests stops a test that didn't point pm at a fake server from
// emailing through the live one.
var errMailOffInTests = &MailError{msg: "Email is off in tests: set APM_SYNC_URL or " + EnvMailDir + "."}

// SendMail sends one email through the APM server (or, with
// APM_DESKTOP_MAIL_DIR, writes it to that folder).
func SendMail(ctx context.Context, req MailRequest) error {
	if dir := strings.TrimSpace(os.Getenv(EnvMailDir)); dir != "" {
		return writeMailFile(dir, req)
	}
	if testing.Testing() && strings.TrimSpace(os.Getenv("APM_SYNC_URL")) == "" {
		return errMailOffInTests
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, SyncServerURL()+"/v1/mail/send", bytes.NewReader(body))
	if err != nil {
		return &MailError{msg: mailOffline, cause: err}
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("X-APM-Client", "pm/"+mailClientVersion())
	resp, err := mailHTTP.Do(hr)
	if err != nil {
		return &MailError{msg: mailOffline, cause: err}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	var eb struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &eb)
	me := &MailError{Status: resp.StatusCode, Code: eb.Error.Code, cause: fmt.Errorf("mail: %d %s", resp.StatusCode, eb.Error.Code)}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		me.RetryAfter = time.Duration(secs) * time.Second
		me.msg = "Too many emails were sent from here. Try again " + waitText(me.RetryAfter) + "."
	case resp.StatusCode == http.StatusBadRequest && eb.Error.Code == "invalid_address":
		me.msg = "That email address can't receive APM emails. Check it and try again."
	case resp.StatusCode/100 == 4:
		me.msg = "Could not send the email. Update APM and try again."
	default:
		me.msg = "Could not send the email right now. Try again in a moment."
	}
	return me
}

func waitText(d time.Duration) string {
	switch {
	case d <= 0:
		return "later"
	case d < 90*time.Second:
		return "in a minute"
	case d < time.Hour:
		return fmt.Sprintf("in %d minutes", int((d+time.Minute-1)/time.Minute))
	default:
		return "in an hour"
	}
}

// mailClientVersion keeps X-APM-Client within pm/<version> as the server
// expects: a letter or digit, then letters, digits and . + _ - only.
func mailClientVersion() string {
	alnum := func(r rune) bool { return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
	var b strings.Builder
	for _, r := range strings.TrimPrefix(strings.TrimSpace(ClientVersion), "v") {
		if b.Len() >= 32 {
			break
		}
		if alnum(r) || b.Len() > 0 && strings.ContainsRune(".+_-", r) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "dev"
	}
	return b.String()
}

// writeMailFile writes req as "To:", "Template:", "Code:" (for codes) and
// one "key: value" line per data field, sorted.
func writeMailFile(dir string, req MailRequest) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "To: %s\nTemplate: %s\n", req.To, req.Template)
	if code, ok := req.Data["code"].(string); ok {
		fmt.Fprintf(&b, "Code: %s\n", code)
	}
	keys := make([]string, 0, len(req.Data))
	for k := range req.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.WriteString("\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %v\n", k, req.Data[k])
	}
	name := fmt.Sprintf("%d.txt", time.Now().UnixNano())
	return os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600)
}

// SendRecoveryCode emails a recovery code. purpose is MailPurposeRecoverySetup
// (confirming a new recovery email) or MailPurposeVaultRecovery.
func SendRecoveryCode(ctx context.Context, to, code, purpose string, expires time.Duration) error {
	return SendMail(ctx, MailRequest{Template: MailRecoveryCode, To: to, Data: map[string]any{
		"code": code, "purpose": purpose, "expiresMinutes": int(expires / time.Minute),
	}})
}

// SendRecoveryReady emails the new recovery address that recovery is set up.
func SendRecoveryReady(ctx context.Context, to, source string) error {
	data := map[string]any{}
	if source != "" {
		data["source"] = source
	}
	return SendMail(ctx, MailRequest{Template: MailRecoveryReady, To: to, Data: data})
}

// MailErrorText is err as the user should read it.
func MailErrorText(err error) string {
	var me *MailError
	if errors.As(err, &me) {
		return me.msg
	}
	return mailOffline
}
