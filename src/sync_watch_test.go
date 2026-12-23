package apm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aaravmaloo/apm/internal/syncfake"
)

type emitted struct {
	name string
	data map[string]any
}

func pendingEvent(t *testing.T, ch chan emitted, within time.Duration) map[string]any {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case e := <-ch:
			if e.name == "device.pending" {
				return e.data
			}
		case <-deadline:
			t.Fatal("no device.pending")
		}
	}
}

func (h *testHost) lock() {
	h.mu.Lock()
	h.v = nil
	h.mu.Unlock()
}

// A locked desktop still hears a new device's sign-in request (marked
// locked), and unlocking reports the device again for the prompt.
func TestSyncWatchWhileLocked(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	fake := syncfake.New(t)
	_ = fake
	ctx := context.Background()
	const email = "watch@example.com"
	const pw = "watch master password"
	ha, sa := newTestDevice(t, pw, "Mac", map[string]string{"One": "1"})
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	sa.WatchWhileLocked = true
	events := make(chan emitted, 64)
	sa.Emit = func(name string, data map[string]any) { events <- emitted{name, data} }
	sa.Start()
	defer sa.Close()
	time.Sleep(200 * time.Millisecond) // let A's listener connect

	// Lock: the loop stops, the listener reconnects on the session alone.
	ha.lock()
	sa.Stop()
	time.Sleep(200 * time.Millisecond)

	_, sb := newTestDevice(t, pw, "Pixel 9", nil)
	if err := sb.SignIn(ctx, email); err != nil {
		t.Fatal(err)
	}
	d := pendingEvent(t, events, 5*time.Second)
	if d["locked"] != true {
		t.Fatalf("event while locked = %+v", d)
	}
	dev, _ := d["device"].(map[string]any)
	if dev["name"] != "Pixel 9" || dev["status"] != DeviceStatusPending {
		t.Fatalf("device = %+v", dev)
	}
	if _, ok := dev["words"]; !ok {
		t.Fatal("the prompt needs the words")
	}

	// Unlock: the device is reported again, now unlocked, for the prompt.
	ha.reopen(t)
	sa.Start()
	d = pendingEvent(t, events, 5*time.Second)
	if d["locked"] != false {
		t.Fatalf("event after unlock = %+v", d)
	}
}

// Without WatchWhileLocked (pm on the command line), Stop ends the listener.
func TestSyncStopEndsListenerByDefault(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	syncfake.New(t)
	ctx := context.Background()
	ha, sa := newTestDevice(t, "pw pw pw pw pw", "Mac", nil)
	if err := sa.SignUp(ctx, "cli@example.com"); err != nil {
		t.Fatal(err)
	}
	events := make(chan emitted, 64)
	sa.Emit = func(name string, data map[string]any) { events <- emitted{name, data} }
	sa.Start()
	time.Sleep(200 * time.Millisecond)
	ha.lock()
	sa.Stop()
	_, sb := newTestDevice(t, "pw pw pw pw pw", "Phone", nil)
	if err := sb.SignIn(ctx, "cli@example.com"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(700 * time.Millisecond)
	for {
		select {
		case e := <-events:
			if e.name == "device.pending" {
				t.Fatal("a stopped CLI syncer must not listen")
			}
		case <-deadline:
			return
		}
	}
}

// A device that signed in while this one's stream was down is reported as
// soon as the stream connects again.
func TestSyncCatchUpOnReconnect(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	syncfake.New(t)
	ctx := context.Background()
	const email = "catchup@example.com"
	const pw = "catch up master password"
	_, sa := newTestDevice(t, pw, "Mac", nil)
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	// B asks before A listens at all.
	_, sb := newTestDevice(t, pw, "Laptop", nil)
	if err := sb.SignIn(ctx, email); err != nil {
		t.Fatal(err)
	}
	events := make(chan emitted, 64)
	sa.Emit = func(name string, data map[string]any) { events <- emitted{name, data} }
	sa.Start()
	defer sa.Close()
	pendingEvent(t, events, 5*time.Second)
	// And again after the stream drops.
	sa.relisten()
	pendingEvent(t, events, 5*time.Second)
}

// While the stream is connected the fallback sync is rare; without it, every
// tick syncs.
func TestSyncFallbackDue(t *testing.T) {
	now := time.Now()
	s := &Syncer{lastSync: now.Add(-time.Hour)}
	if !s.fallbackDue(now) {
		t.Fatal("no stream: every tick should sync")
	}
	s.setStreamOpen(true)
	if s.fallbackDue(now) {
		t.Fatal("connected and synced an hour ago: should wait")
	}
	if !s.fallbackDue(now.Add(syncConnectedInterval)) {
		t.Fatal("connected for longer than the interval: should sync")
	}
}

// Changes made while the stream was down are pulled as soon as it connects
// again, not at the next fallback.
func TestSyncOnReconnect(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	syncfake.New(t)
	_, sa := newTestDevice(t, "reconnect master password", "Mac", nil)
	if err := sa.SignUp(context.Background(), "reconnect@example.com"); err != nil {
		t.Fatal(err)
	}
	state := func() (bool, time.Time) {
		sa.mu.Lock()
		defer sa.mu.Unlock()
		return sa.streamOpen, sa.lastSync
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	sa.Start()
	defer sa.Close()
	waitFor("never connected", func() bool { open, last := state(); return open && !last.IsZero() })
	time.Sleep(300 * time.Millisecond) // let the first syncs finish
	_, before := state()
	sa.relisten()
	waitFor("no sync after reconnecting", func() bool { _, last := state(); return last.After(before) })
}

// A stream that goes silent (no pings: the connection died) is ended so
// the listener reconnects.
func TestEventsSilentStreamEnds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(": ok\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	api := NewSyncAPI(srv.URL, "dev", func(context.Context, bool) (string, error) { return "jwt", nil })
	api.StreamIdle = 200 * time.Millisecond
	opened := false
	start := time.Now()
	err := api.EventsOpen(context.Background(), func() { opened = true }, func(SyncEvent) {})
	if !errors.Is(err, errStreamIdle) || !opened {
		t.Fatalf("err %v, opened %v", err, opened)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the watchdog took too long")
	}
}

func TestDeviceNameFrom(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"Aarav's Pixel", "", "localhost"}, "Aarav's Pixel"},
		{[]string{"", "Aarav's MacBook Air", "Aaravs-MacBook-Air"}, "Aarav's MacBook Air"},
		{[]string{"", "", "localhost"}, genericDeviceName},
		{[]string{"  ", "", "work-pc"}, "work-pc"},
		{[]string{"a\nb\tc"}, "a b c"},
	}
	for _, c := range cases {
		if got := DeviceNameFrom(c.in...); got != c.want {
			t.Errorf("DeviceNameFrom(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if !BetterDeviceName("localhost", "Aarav's Pixel") || BetterDeviceName("Work laptop", "Aarav's Pixel") || BetterDeviceName("localhost", "localhost") {
		t.Fatal("BetterDeviceName")
	}
	if host := hostnameDeviceName(); host != "" && !poorDeviceName(host) && !BetterDeviceName(host, "A nicer name") {
		t.Fatal("the bare hostname should give way to a real name")
	}
}
