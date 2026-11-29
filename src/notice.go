package apm

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Security emails come in two groups.
//
//   - Security notices (NotifySecurity) are sent for every sensitive action:
//     master password, recovery, encryption and lockout settings, exports,
//     deleting the vault, Touch ID, assistants, browser pairing and sessions.
//     They are always sent when there is an address, whatever the alert
//     level. (APM Sync device and account changes are emailed by the server
//     itself: "New device added", "A device was removed", "Your account was
//     deleted".)
//   - Alerts (SendAlert) are the noisier, level-gated emails: item added,
//     changed or deleted. They go only to the alert email, only while
//     alerts are on, and only at a high enough level. Failed unlocks,
//     lockouts and unusual activity also use the alert email, because they
//     happen while the vault is locked and only the alert email is readable
//     then (it is kept in the vault header).
//
// Nothing is sent without an address: no account, no alert email and no
// recovery email means no email and no network call.

// Notice kinds (the server's alert kinds).
const (
	NoticeFailedUnlock     = "failed_unlock"
	NoticeLockout          = "lockout"
	NoticeUnusualActivity  = "unusual_activity"
	NoticePasswordChanged  = "password_changed"
	NoticeRecoveryUsed     = "recovery_used"
	NoticeRecoveryChanged  = "recovery_changed"
	NoticeRecoveryRemoved  = "recovery_removed"
	NoticeProfileChanged   = "profile_changed"
	NoticeAlertsChanged    = "alerts_changed"
	NoticeLockoutChanged   = "lockout_changed"
	NoticeExport           = "export"
	NoticeVaultDestroyed   = "vault_destroyed"
	NoticeTouchIDChanged   = "touch_id_changed"
	NoticeAssistantAllowed = "assistant_allowed"
	NoticeAssistantRevoked = "assistant_revoked"
	NoticeAssistantWidened = "assistant_widened"
	NoticeExtensionPaired  = "extension_paired"
	NoticeSessionIssued    = "session_issued"
	NoticeSessionRevoked   = "session_revoked"
	NoticeEntryAdded       = "entry_added"
	NoticeEntryChanged     = "entry_changed"
	NoticeEntryDeleted     = "entry_deleted"
)

// Values for Notice.Source, Method and Change.
const (
	NoticeSourceCLI       = "cli"
	NoticeSourceDesktop   = "desktop"
	NoticeSourceExtension = "extension"
	NoticeSourceMCP       = "mcp"

	RecoveryMethodEmail    = "email"
	RecoveryMethodKey      = "key"
	RecoveryMethodCodes    = "codes"
	RecoveryMethodPasskey  = "passkey"
	RecoveryMethodTrustees = "trustees"

	RecoveryChangeSetUp    = "set_up"
	RecoveryChangeReplaced = "replaced"
	RecoveryChangeRemoved  = "removed"
)

// Notice is one security email. Only the fields its kind takes are sent;
// the server rejects anything else.
type Notice struct {
	Kind    string
	Source  string
	Count   int
	Method  string
	Change  string
	Enabled *bool
	Level   int
	App     string // assistant or browser name
}

// EnabledPtr is &b, for Notice.Enabled.
func EnabledPtr(b bool) *bool { return &b }

// noticeFields lists what each kind may carry, matching the server.
var noticeFields = map[string][]string{
	NoticeFailedUnlock:     {"count", "source"},
	NoticeLockout:          {"count"},
	NoticeUnusualActivity:  {"count"},
	NoticePasswordChanged:  {"source"},
	NoticeRecoveryUsed:     {"source", "method"},
	NoticeRecoveryChanged:  {"source", "method", "change"},
	NoticeRecoveryRemoved:  {"source"},
	NoticeProfileChanged:   {"source"},
	NoticeAlertsChanged:    {"source", "enabled", "level"},
	NoticeLockoutChanged:   {"source", "count0"},
	NoticeExport:           {"source", "count"},
	NoticeVaultDestroyed:   {"source"},
	NoticeTouchIDChanged:   {"enabled"},
	NoticeAssistantAllowed: {"app"},
	NoticeAssistantRevoked: {"app"},
	NoticeAssistantWidened: {"app"},
	NoticeExtensionPaired:  {"app"},
	NoticeSessionIssued:    {},
	NoticeSessionRevoked:   {"count"},
	NoticeEntryAdded:       {"source"},
	NoticeEntryChanged:     {"source"},
	NoticeEntryDeleted:     {"source", "count"},
}

// Data is the request data for n: its kind plus the fields that kind takes
// and that are set. Names are cleaned to what the server accepts.
func (n Notice) Data() map[string]any {
	d := map[string]any{"kind": n.Kind}
	for _, f := range noticeFields[n.Kind] {
		switch f {
		case "source":
			if n.Source != "" {
				d["source"] = n.Source
			}
		case "count":
			if n.Count > 0 {
				d["count"] = n.Count
			}
		case "count0":
			d["count"] = max(n.Count, 0)
		case "method":
			if n.Method != "" {
				d["method"] = n.Method
			}
		case "change":
			if n.Change != "" {
				d["change"] = n.Change
			}
		case "enabled":
			if n.Enabled != nil {
				d["enabled"] = *n.Enabled
			}
		case "level":
			if n.Level >= 1 && n.Level <= 3 {
				d["level"] = n.Level
			}
		case "app":
			if s := MailSafeName(n.App); s != "" {
				d["app"] = s
			}
		}
	}
	return d
}

// MailSafeName keeps what the server allows in a display name: letters,
// digits, spaces and ' - _ ( ) + & , #, at most 64 characters. Anything
// else (dots, slashes, @, ...) becomes a space.
func MailSafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r > 127 && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
		case strings.ContainsRune("'’-_()+&,#", r):
			b.WriteRune(r)
		default:
			b.WriteRune(' ')
		}
	}
	out := []rune(strings.Join(strings.Fields(b.String()), " "))
	if len(out) > 64 {
		out = []rune(strings.TrimSpace(string(out[:64])))
	}
	return string(out)
}

// NoticeAddress is where v's security notices go: the APM Sync account
// email when the vault is signed in, otherwise the alert email (while
// alerts are on), otherwise the recovery email. "" means none: nothing is
// sent.
func NoticeAddress(v *Vault) string {
	if v == nil {
		return ""
	}
	if v.Sync != nil && v.Sync.SignedIn() && v.Sync.EmailVerified && strings.TrimSpace(v.Sync.Email) != "" {
		return strings.TrimSpace(v.Sync.Email)
	}
	if v.AlertsEnabled && strings.TrimSpace(v.AlertEmail) != "" {
		return strings.TrimSpace(v.AlertEmail)
	}
	return strings.TrimSpace(v.RecoveryEmail)
}

// The engine keeps the notice address of the vault it last opened or saved,
// so actions that don't hold the vault (allowing an assistant, a session)
// still reach the right inbox.
var lastNotice struct {
	sync.Mutex
	addr string
	set  bool
}

func rememberNoticeAddress(v *Vault) {
	addr := NoticeAddress(v)
	lastNotice.Lock()
	lastNotice.addr, lastNotice.set = addr, true
	lastNotice.Unlock()
}

// CurrentNoticeAddress is the notice address of the vault this process last
// opened or saved. Before any, it is the alert email in the vault file's
// header (readable while locked), when alerts are on.
func CurrentNoticeAddress() string {
	lastNotice.Lock()
	addr, set := lastNotice.addr, lastNotice.set
	lastNotice.Unlock()
	if set {
		return addr
	}
	if stateVaultPath == "" {
		return ""
	}
	data, err := os.ReadFile(stateVaultPath)
	if err != nil {
		return ""
	}
	return HeaderNoticeAddress(data)
}

// HeaderNoticeAddress is the alert email in a locked vault's header, when
// alerts are on, or "".
func HeaderNoticeAddress(data []byte) string {
	if rec, ok := ParseVaultHeaderRecovery(data); ok && rec.AlertsEnabled {
		return strings.TrimSpace(rec.AlertEmail)
	}
	return ""
}

// NotifySecurityNow is NotifySecurity for the vault in use
// (CurrentNoticeAddress).
func NotifySecurityNow(n Notice) string {
	to := CurrentNoticeAddress()
	NotifySecurityTo(to, n)
	return MaskEmailHint(to)
}

// NoticeAddressHint is NoticeAddress masked for display ("a•••@gmail.com"),
// or "" when there is none.
func NoticeAddressHint(v *Vault) string { return MaskEmailHint(NoticeAddress(v)) }

var (
	noticeWG sync.WaitGroup
	// noticeSend delivers one notice. Tests replace it.
	noticeSend = func(ctx context.Context, to string, n Notice) error {
		return SendMail(ctx, MailRequest{Template: MailAlert, To: to, Data: n.Data()})
	}
)

// NotifySecurity emails v's notice address about n, in the background, and
// returns that address masked ("" when there is none and nothing is sent).
// Call it after the action succeeded: a failed email never undoes or blocks
// the action. Failures are written to the audit log.
func NotifySecurity(v *Vault, n Notice) string {
	to := NoticeAddress(v)
	NotifySecurityTo(to, n)
	return MaskEmailHint(to)
}

// NotifySecurityTo is NotifySecurity with the address chosen by the caller,
// for actions that change the address itself (taken from before the change).
func NotifySecurityTo(to string, n Notice) {
	to = strings.TrimSpace(to)
	if to == "" || n.Kind == "" || !noticesOn() {
		return
	}
	noticeWG.Add(1)
	go func() {
		defer noticeWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := noticeSend(ctx, to, n); err != nil && !errors.Is(err, errMailOffInTests) {
			LogAction("SECURITY_EMAIL_FAILED", n.Kind+": "+MailErrorText(err))
		}
	}()
}

// NotifyRecoveryReady emails the new recovery address that recovery is set
// up, in the background, like NotifySecurity.
func NotifyRecoveryReady(to, source string) {
	to = strings.TrimSpace(to)
	if to == "" || !noticesOn() {
		return
	}
	noticeWG.Add(1)
	go func() {
		defer noticeWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := recoveryReadySend(ctx, to, source); err != nil && !errors.Is(err, errMailOffInTests) {
			LogAction("SECURITY_EMAIL_FAILED", "recovery_ready: "+MailErrorText(err))
		}
	}()
}

// recoveryReadySend delivers the "recovery is set up" email. Tests replace it.
var recoveryReadySend = SendRecoveryReady

// WaitNotices waits up to timeout for background notices to finish. The
// CLI calls it before exiting so the email isn't cut off.
func WaitNotices(timeout time.Duration) {
	done := make(chan struct{})
	go func() { noticeWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// NoticeLine is the note shown after a sensitive action: "APM will email
// a•••@gmail.com about this.", or "" when no address is set.
func NoticeLine(hint string) string {
	if hint == "" {
		return ""
	}
	return "APM will email " + hint + " about this."
}

// NoNoticeHint is shown where a notice would go when no address is set.
const NoNoticeHint = "Add an alert email to get notified about changes like this."
