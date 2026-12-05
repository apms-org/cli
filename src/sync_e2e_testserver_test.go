//go:build apmtestserver

package apm

// The end-to-end sync tests against the real APM Sync API, through the
// server's testserver package. They need the server module next to this one
// in a go.work (apm_master/go.work: use ./CLI and ./server), so they only
// build with the apmtestserver tag:
//
//	go test -tags apmtestserver ./src -run TestSyncTestServer
//
// Without the tag (the default go test ./...) they are left out, and the
// same scenarios run against the in-process fake instead.

import (
	"github.com/aaravmaloo/apm/internal/syncfake"
	"testing"

	"github.com/apms-org/server/testserver"
)

func testServerEnv(t *testing.T) syncTestEnv {
	ts := testserver.New(t, testserver.WithoutRateLimits())
	fake := syncfake.New(t)
	fake.TokenFor = ts.NewUserToken
	t.Setenv("APM_SYNC_URL", ts.URL)
	return syncTestEnv{auth: fake, deviceCode: ts.LastEmailCode}
}

func TestSyncTestServerEndToEnd(t *testing.T) {
	runSyncEndToEnd(t, testServerEnv(t))
}

func TestSyncTestServerEmailCodeAndEvents(t *testing.T) {
	runSyncEmailCodeAndEvents(t, testServerEnv(t))
}

func TestSyncTestServerFirstSyncDedupe(t *testing.T) {
	runSyncFirstSyncDedupe(t, testServerEnv(t))
}

func TestSyncTestServerMedia(t *testing.T) {
	runMediaEndToEnd(t, testServerEnv(t))
}
