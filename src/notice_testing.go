package apm

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

// Under go test, security emails are off unless a test turns them on, so a
// test that changes a password never emails anyone.
var noticesInTests atomic.Bool

func noticesOn() bool { return !testing.Testing() || noticesInTests.Load() }

// SentNotice is one email captured by CaptureNotices.
type SentNotice struct {
	To       string
	Template string // MailAlert or MailRecoveryReady
	Notice   Notice // for MailAlert
	Source   string // for MailRecoveryReady
}

// CaptureNotices (tests only) turns security emails on and keeps them in
// memory instead of sending them. sent waits for background sends first.
func CaptureNotices() (sent func() []SentNotice, restore func()) {
	var mu sync.Mutex
	var out []SentNotice
	prevSend, prevReady, prevOn := noticeSend, recoveryReadySend, noticesInTests.Load()
	noticeSend = func(_ context.Context, to string, n Notice) error {
		mu.Lock()
		defer mu.Unlock()
		out = append(out, SentNotice{To: to, Template: MailAlert, Notice: n})
		return nil
	}
	recoveryReadySend = func(_ context.Context, to, source string) error {
		mu.Lock()
		defer mu.Unlock()
		out = append(out, SentNotice{To: to, Template: MailRecoveryReady, Source: source})
		return nil
	}
	noticesInTests.Store(true)
	sent = func() []SentNotice {
		noticeWG.Wait()
		mu.Lock()
		defer mu.Unlock()
		return append([]SentNotice(nil), out...)
	}
	restore = func() {
		noticeWG.Wait()
		noticeSend, recoveryReadySend = prevSend, prevReady
		noticesInTests.Store(prevOn)
	}
	return sent, restore
}

// EnableNoticesForTest (tests only) turns security emails on with the real
// sender, for end-to-end tests against a fake server (APM_SYNC_URL).
func EnableNoticesForTest() (restore func()) {
	prev := noticesInTests.Load()
	noticesInTests.Store(true)
	return func() {
		noticeWG.Wait()
		noticesInTests.Store(prev)
	}
}

// ResetNoticeAddressForTest forgets the remembered notice address.
func ResetNoticeAddressForTest() {
	lastNotice.Lock()
	lastNotice.addr, lastNotice.set = "", false
	lastNotice.Unlock()
}
