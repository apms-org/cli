//go:build apmtestserver

package apm

// pm's mail requests against the real APM Sync API (testserver), so the
// fields pm sends for every kind stay in step with what the server accepts:
//
//	go test -tags apmtestserver ./src -run TestMailTestServer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/apms-org/server/testserver"
)

func TestMailTestServerAcceptsEveryKind(t *testing.T) {
	ts := testserver.New(t, testserver.WithoutRateLimits())
	t.Setenv("APM_SYNC_URL", ts.URL)
	t.Setenv(EnvMailDir, "")
	ctx := context.Background()
	on := true
	if err := SendRecoveryCode(ctx, "rec@example.com", "482913", MailPurposeRecoverySetup, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := SendRecoveryCode(ctx, "rec@example.com", "482913", MailPurposeVaultRecovery, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := SendRecoveryReady(ctx, "rec@example.com", NoticeSourceDesktop); err != nil {
		t.Fatal(err)
	}
	full := Notice{Source: NoticeSourceCLI, Count: 3, Method: RecoveryMethodKey, Change: RecoveryChangeReplaced, Enabled: &on, Level: 2, App: "Claude Desktop 1.2"}
	for kind := range noticeFields {
		n := full
		n.Kind = kind
		if err := SendMail(ctx, MailRequest{Template: MailAlert, To: "alerts@example.com", Data: n.Data()}); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	emails := ts.Emails()
	if len(emails) != 3+len(noticeFields) {
		t.Fatalf("%d emails, want %d", len(emails), 3+len(noticeFields))
	}
	if !strings.Contains(emails[0].Text, "\n482913\n") || emails[0].Subject != "Verify your recovery email" {
		t.Errorf("setup code email: %+v", emails[0])
	}
}
