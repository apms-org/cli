package main

import (
	"os"

	"github.com/fatih/color"

	src "github.com/aaravmaloo/apm/src"
)

// pm sends no email itself. Security notices, alerts and recovery codes go
// through the APM server (src/mail_client.go, POST /v1/mail/send), and only
// when the vault has an APM account, an alert email or a recovery email.

func init() { src.ClientVersion = Version }

// cliNotify sends the security notice for an action that just succeeded on
// v and prints where it goes ("APM will email a•••@gmail.com about this.").
func cliNotify(v *src.Vault, n src.Notice) {
	if n.Source == "" {
		n.Source = src.NoticeSourceCLI
	}
	printNoticeLine(src.NotifySecurity(v, n))
}

// cliNotifyTo is cliNotify with an address taken before the action changed
// it (turning alerts off, replacing the recovery email).
func cliNotifyTo(addr string, n src.Notice) {
	if n.Source == "" {
		n.Source = src.NoticeSourceCLI
	}
	src.NotifySecurityTo(addr, n)
	printNoticeLine(src.MaskEmailHint(addr))
}

// printNoticeLine prints the note on stderr, so --json output stays clean.
func printNoticeLine(hint string) {
	if line := src.NoticeLine(hint); line != "" {
		color.New(color.Faint).Fprintln(os.Stderr, line)
	}
}

// notify sends the security notice for an action that just succeeded on the
// open vault and returns the masked address for the app to show ("" when no
// address is set). The caller holds s.mu.
func (s *desktopServer) notify(n src.Notice) string {
	if n.Source == "" {
		n.Source = src.NoticeSourceDesktop
	}
	return src.NotifySecurity(s.vault, n)
}

// desktopNotifyTo is notify with an address taken before the action.
func desktopNotifyTo(addr string, n src.Notice) string {
	if n.Source == "" {
		n.Source = src.NoticeSourceDesktop
	}
	src.NotifySecurityTo(addr, n)
	return src.MaskEmailHint(addr)
}

// recoveryChange is "replaced" when the method was set up before.
func recoveryChange(had bool) string {
	if had {
		return src.RecoveryChangeReplaced
	}
	return src.RecoveryChangeSetUp
}

// noticeHintNow is where notices sent by the engine itself (assistants,
// tokens) go, masked.
func noticeHintNow() string { return src.MaskEmailHint(src.CurrentNoticeAddress()) }
