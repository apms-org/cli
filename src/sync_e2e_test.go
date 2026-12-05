package apm

import (
	"context"
	"errors"
	"fmt"
	"github.com/aaravmaloo/apm/internal/syncfake"
	"strings"
	"sync"
	"testing"
	"time"
)

// testHost is a SyncHost over an in-memory vault. A save runs the real
// EncryptVault, so updatedAt stamping and tombstones happen as in pm.
type testHost struct {
	mu       sync.Mutex
	v        *Vault
	password string
	saves    int
	data     []byte
}

func (h *testHost) UseVault(fn func(v *Vault, password string) (bool, error)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.v == nil {
		return ErrSyncLocked
	}
	save, err := fn(h.v, h.password)
	if save {
		data, serr := EncryptVault(h.v, h.password)
		if serr != nil {
			return serr
		}
		h.data = data
		h.saves++
	}
	return err
}

// edit changes the vault the way a pm command does: change, then save.
func (h *testHost) edit(t *testing.T, fn func(v *Vault)) {
	t.Helper()
	if err := h.UseVault(func(v *Vault, _ string) (bool, error) { fn(v); return true, nil }); err != nil {
		t.Fatal(err)
	}
}

func (h *testHost) read(fn func(v *Vault)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(h.v)
}

// reopen decrypts the last saved bytes, as unlocking again would.
func (h *testHost) reopen(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	v, err := DecryptVault(h.data, h.password, 1)
	if err != nil {
		t.Fatal(err)
	}
	h.v = v
}

func newTestDevice(t *testing.T, password, name string, items map[string]string) (*testHost, *Syncer) {
	t.Helper()
	v := &Vault{Spaces: []string{"default"}, Profile: "standard"}
	for title, pw := range items {
		if _, err := v.AddItem("password", "", map[string]any{"account": title, "username": "me", "password": pw}); err != nil {
			t.Fatal(err)
		}
	}
	h := &testHost{v: v, password: password}
	data, err := EncryptVault(v, password)
	if err != nil {
		t.Fatal(err)
	}
	h.data = data
	h.reopen(t)
	s := NewSyncer(h)
	s.DeviceName = name
	s.Platform = "macos"
	return h, s
}

func passwordOf(h *testHost, account string) (string, bool) {
	out, ok := "", false
	h.read(func(v *Vault) {
		for _, e := range v.Entries {
			if e.Account == account {
				out, ok = e.Password, true
			}
		}
	})
	return out, ok
}

func mustSync(t *testing.T, s *Syncer) {
	t.Helper()
	if err := s.SyncNow(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

// syncTestEnv is the server an end-to-end test runs against: the in-process
// fake, or the real API from the server's testserver package (see
// sync_e2e_testserver_test.go). Neon Auth is always the fake.
type syncTestEnv struct {
	auth *syncfake.Server
	// stored returns the server's copy of a record, when the test can see it.
	stored func(email, id string) *syncfake.Record
	// deviceCode returns the last device email code sent to email.
	deviceCode func(email string) string
}

func fakeEnv(t *testing.T) syncTestEnv {
	fake := syncfake.New(t)
	return syncTestEnv{auth: fake, stored: fake.StoredRecord, deviceCode: func(string) string { return "654321" }}
}

func TestSyncEndToEnd(t *testing.T) {
	runSyncEndToEnd(t, fakeEnv(t))
}

func TestSyncDeviceEmailCodeAndEvents(t *testing.T) {
	runSyncEmailCodeAndEvents(t, fakeEnv(t))
}

func runSyncEndToEnd(t *testing.T, env syncTestEnv) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	fake := env.auth
	fake.RequireVerification = true
	ctx := context.Background()
	const email = "Owner@Example.com"
	const pw = "the master password 1"

	// Device A signs up; the email needs its code first.
	ha, sa := newTestDevice(t, pw, "Mac", map[string]string{"GitHub": "gh-1", "Mail": "mail-1"})
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	st := sa.Status()
	if !st.SignedIn || !st.NeedsEmailVerification || st.Sync.State != SyncStateOff {
		t.Fatalf("after sign-up: %+v", st)
	}
	if err := sa.VerifyEmail(ctx, "000000"); err == nil {
		t.Fatal("a wrong verification code should fail")
	}
	if err := sa.VerifyEmail(ctx, fake.OTP); err != nil {
		t.Fatal(err)
	}
	st = sa.Status()
	if st.NeedsEmailVerification || st.Device.Status != DeviceStatusApproved || !st.Sync.Enabled {
		t.Fatalf("first device should be approved: %+v", st)
	}
	mustSync(t, sa)
	if !SyncMarkerOn() {
		t.Fatal("the sync marker should be on")
	}
	var githubID string
	ha.read(func(v *Vault) {
		for _, e := range v.Entries {
			if e.Account == "GitHub" {
				githubID = e.ID
			}
		}
	})
	if env.stored != nil {
		if r := env.stored(email, githubID); r == nil || r.Deleted || len(r.Blob) == 0 {
			t.Fatal("GitHub was not pushed")
		}
		if r := env.stored(email, githubID); strings.Contains(string(r.Blob), "gh-1") || strings.Contains(string(r.Blob), "GitHub") {
			t.Fatal("the server must only see ciphertext")
		}
	}

	// A different master password can't join the account.
	_, sx := newTestDevice(t, "some other password", "Intruder", nil)
	if err := sx.SignIn(ctx, email); err == nil {
		t.Fatal("sign-in with another master password should fail")
	}

	// Device B signs in with the same master password: pending until
	// approved with a link code.
	hb, sb := newTestDevice(t, pw, "Laptop", map[string]string{"Bank": "bank-1"})
	if err := sb.SignIn(ctx, " owner@example.com "); err != nil {
		t.Fatal(err)
	}
	st = sb.Status()
	if st.Device.Status != DeviceStatusPending || len(st.Device.Words) != 4 {
		t.Fatalf("second device should be pending with words: %+v", st)
	}
	if err := sb.SyncNow(ctx); !errors.Is(err, ErrSyncPending) {
		t.Fatalf("a pending device must not sync, got %v", err)
	}
	devices, err := sa.Devices(ctx)
	if err != nil || len(devices) != 2 {
		t.Fatalf("devices: %v %v", devices, err)
	}
	payload, code, exp, err := sa.CreateLink(ctx)
	if err != nil || !strings.HasPrefix(payload, "apm-link:1:") || !strings.HasSuffix(payload, ":"+code) || time.Until(exp) < 9*time.Minute {
		t.Fatalf("link: %q %q %v %v", payload, code, exp, err)
	}
	if err := sb.RedeemLink(ctx, LinkPayload("someone@else.com", code)); err == nil {
		t.Fatal("a link code for another email should be refused")
	}
	if err := sb.RedeemLink(ctx, payload); err != nil {
		t.Fatal(err)
	}
	if sb.Status().Device.Status != DeviceStatusApproved {
		t.Fatal("link code should approve the device")
	}
	mustSync(t, sb)
	mustSync(t, sa)
	for _, h := range []*testHost{ha, hb} {
		for _, acct := range []string{"GitHub", "Mail", "Bank"} {
			if _, ok := passwordOf(h, acct); !ok {
				t.Fatalf("%s missing after first sync", acct)
			}
		}
	}

	// Edits on both sides.
	ha.edit(t, func(v *Vault) {
		ref, _ := v.RefBySyncID(githubID)
		_, _, _ = v.UpdateItem(ref.ID, map[string]any{"password": "gh-2"}, nil)
	})
	hb.edit(t, func(v *Vault) {
		for i := range v.Entries {
			if v.Entries[i].Account == "Bank" {
				v.Entries[i].Password = "bank-2"
			}
		}
	})
	mustSync(t, sa)
	mustSync(t, sb)
	mustSync(t, sa)
	for _, h := range []*testHost{ha, hb} {
		if p, _ := passwordOf(h, "GitHub"); p != "gh-2" {
			t.Fatalf("GitHub edit not synced: %q", p)
		}
		if p, _ := passwordOf(h, "Bank"); p != "bank-2" {
			t.Fatalf("Bank edit not synced: %q", p)
		}
	}

	// Conflict: both edit GitHub; B's edit is later and wins everywhere,
	// and A's losing version is kept in the item's history.
	ha.edit(t, func(v *Vault) {
		ref, _ := v.RefBySyncID(githubID)
		_, _, _ = v.UpdateItem(ref.ID, map[string]any{"password": "from-a"}, nil)
	})
	time.Sleep(5 * time.Millisecond)
	hb.edit(t, func(v *Vault) {
		ref, _ := v.RefBySyncID(githubID)
		_, _, _ = v.UpdateItem(ref.ID, map[string]any{"password": "from-b"}, nil)
	})
	mustSync(t, sa) // A pushes first
	mustSync(t, sb) // B sees the conflict, wins, pushes again
	mustSync(t, sa)
	for name, h := range map[string]*testHost{"A": ha, "B": hb} {
		if p, _ := passwordOf(h, "GitHub"); p != "from-b" {
			t.Fatalf("%s: conflict winner should be B's later edit, got %q", name, p)
		}
		h.read(func(v *Vault) {
			ref, _ := v.RefBySyncID(githubID)
			hist := v.Desktop.Versions[ref.ID]
			found := false
			for _, ver := range hist {
				if ver.F["password"] == "from-a" {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: A's losing edit should be in the item's history: %+v", name, hist)
			}
		})
	}

	// Deletes: A moves Mail to the Trash (an edit), then empties the Trash
	// (a delete).
	var mailID string
	ha.edit(t, func(v *Vault) {
		for _, e := range v.Entries {
			if e.Account == "Mail" {
				mailID = e.ID
			}
		}
		ref, _ := v.RefBySyncID(mailID)
		tr, err := v.RemoveItem(ref.ID)
		if err != nil {
			t.Fatal(err)
		}
		v.ensureDesktop().Trash = append(v.Desktop.Trash, tr)
	})
	mustSync(t, sa)
	mustSync(t, sb)
	hb.read(func(v *Vault) {
		slot, ok := v.findItemSlot(mailID)
		if !ok || !slot.Trash {
			t.Fatal("B should see Mail in the Trash")
		}
	})
	ha.edit(t, func(v *Vault) { v.Desktop.Trash = nil })
	mustSync(t, sa)
	mustSync(t, sb)
	hb.read(func(v *Vault) {
		if _, ok := v.findItemSlot(mailID); ok {
			t.Fatal("emptying the Trash on A should delete Mail on B")
		}
		if _, ok := v.tombstone(mailID); !ok {
			t.Fatal("B should keep a tombstone for Mail")
		}
	})
	if env.stored != nil {
		if r := env.stored(email, mailID); r == nil || !r.Deleted || len(r.Blob) != 0 {
			t.Fatal("the server should hold a tombstone with an empty blob")
		}
	}
	// A plain delete on B reaches A, and survives B unlocking again.
	hb.edit(t, func(v *Vault) { v.DeleteEntry("Bank") })
	hb.reopen(t)
	mustSync(t, sb)
	mustSync(t, sa)
	if _, ok := passwordOf(ha, "Bank"); ok {
		t.Fatal("B's delete did not reach A")
	}

	// Password change on A re-wraps the account key; B gets keys.changed and
	// moves to the new password, then keeps syncing.
	const newPW = "a brand new master password 2"
	var cp *SyncState
	ha.read(func(v *Vault) { cp = SyncConfigCopy(v) })
	next, err := sa.ChangeSyncPassword(ctx, *cp, newPW)
	if err != nil {
		t.Fatal(err)
	}
	ha.edit(t, func(v *Vault) { AdoptSyncState(v, next) })
	ha.mu.Lock()
	ha.password = newPW
	ha.mu.Unlock()
	ha.edit(t, func(v *Vault) {})
	ha.reopen(t) // the vault opens with the new password

	if err := sb.RefreshDevice(ctx); err != nil {
		t.Fatal(err)
	}
	if !sb.Status().KeysChanged {
		t.Fatal("B should know the master password changed")
	}
	if _, err := sb.CheckNewPassword(ctx, "wrong password"); !errors.Is(err, ErrSyncWrongPassword) {
		t.Fatalf("a wrong new password should be refused, got %v", err)
	}
	upd, err := sb.CheckNewPassword(ctx, newPW)
	if err != nil {
		t.Fatal(err)
	}
	hb.edit(t, func(v *Vault) { AdoptSyncState(v, upd) })
	hb.mu.Lock()
	hb.password = newPW
	hb.mu.Unlock()
	hb.edit(t, func(v *Vault) {})
	hb.reopen(t)
	if sb.Status().KeysChanged {
		t.Fatal("keysChanged should clear")
	}
	hb.edit(t, func(v *Vault) {
		_, _ = v.AddItem("note", "", map[string]any{"name": "After change", "content": "still syncing"})
	})
	mustSync(t, sb)
	mustSync(t, sa)
	found := false
	ha.read(func(v *Vault) {
		for _, n := range v.SecureNotes {
			found = found || n.Name == "After change"
		}
	})
	if !found {
		t.Fatal("sync should keep working after the password change")
	}
	// The old password no longer signs in; the new one does.
	_, sOld := newTestDevice(t, pw, "Old", nil)
	if err := sOld.SignIn(ctx, email); err == nil {
		t.Fatal("the old master password should no longer sign in")
	}
	_, sNew := newTestDevice(t, newPW, "New", nil)
	if err := sNew.SignIn(ctx, email); err != nil {
		t.Fatalf("the new master password should sign in: %v", err)
	}

	// Revoking B signs it out; its vault stays.
	if err := sa.RevokeDevice(ctx, sb.Status().Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := sb.SyncNow(ctx); err == nil {
		t.Fatal("a revoked device must not sync")
	}
	if sb.Status().SignedIn {
		t.Fatal("a revoked device should sign out")
	}
	if p, ok := passwordOf(hb, "GitHub"); !ok || p != "from-b" {
		t.Fatal("signing out must keep the local vault")
	}

	// Sign out on A, then delete: nothing is left on the server.
	if err := sa.DeleteAccount(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if sa.Status().SignedIn {
		t.Fatal("delete should sign out")
	}
	if env.stored != nil && env.stored(email, githubID) != nil {
		t.Fatal("delete should remove the server data")
	}
	if SyncMarkerOn() {
		t.Fatal("the sync marker should be gone after the account is deleted")
	}
}

func runSyncEmailCodeAndEvents(t *testing.T, env syncTestEnv) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	ctx := context.Background()
	const email = "events@example.com"
	const pw = "events master password"
	ha, sa := newTestDevice(t, pw, "Mac", map[string]string{"One": "1"})
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	events := make(chan string, 64)
	sa.Emit = func(name string, data map[string]any) { events <- name }
	sa.Start()
	defer sa.Stop()
	waitEvent := func(want string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case got := <-events:
				if got == want {
					return
				}
			case <-deadline:
				t.Fatalf("no %s event", want)
			}
		}
	}

	// A new device shows up as device.pending on A.
	_, sb := newTestDevice(t, pw, "Phone", nil)
	time.Sleep(200 * time.Millisecond) // let A's listener connect
	if err := sb.SignIn(ctx, email); err != nil {
		t.Fatal(err)
	}
	waitEvent("device.pending")

	// Approval by email code.
	if err := sb.VerifyDeviceCode(ctx, "000000"); err == nil {
		t.Fatal("verify before a code was sent should fail")
	}
	if err := sb.SendDeviceCode(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sb.VerifyDeviceCode(ctx, env.deviceCode(email)); err != nil {
		t.Fatal(err)
	}
	mustSync(t, sb)

	// B's push reaches A through a changes event, with no explicit sync.
	if err := sb.host.UseVault(func(v *Vault, _ string) (bool, error) {
		_, err := v.AddItem("password", "", map[string]any{"account": "From phone", "password": "p"})
		return true, err
	}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, sb)
	waitEvent("vault.changed")
	if _, ok := passwordOf(ha, "From phone"); !ok {
		t.Fatal("A did not pull after the changes event")
	}
}

func TestSyncOffMakesNoNetworkCalls(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	fake := syncfake.New(t)
	h, s := newTestDevice(t, "pw pw pw pw", "Mac", map[string]string{"A": "1"})
	s.Start()
	s.Kick(0)
	time.Sleep(150 * time.Millisecond)
	s.Stop()
	if err := s.SyncNow(context.Background()); !errors.Is(err, ErrSyncNotSignedIn) {
		t.Fatalf("want not signed in, got %v", err)
	}
	calls := fake.Calls()
	if calls != 0 {
		t.Fatalf("a vault without an account made %d network calls", calls)
	}
	h.read(func(v *Vault) {
		if v.Sync != nil || v.neededFormatRevision() != vaultRevisionWithoutSync {
			t.Fatal("no sync block without an account")
		}
	})
	if SyncMarkerOn() {
		t.Fatal("no marker without an account")
	}
}

func TestSyncFirstSyncDedupe(t *testing.T) {
	runSyncFirstSyncDedupe(t, fakeEnv(t))
}

// copiedVaultHost opens vault bytes from before item ids existed, as a copy
// of vault.dat on another machine would be: every open gives new ids.
func copiedVaultHost(t *testing.T, legacy []byte, password string) *testHost {
	t.Helper()
	v, err := DecryptVault(legacy, password, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := &testHost{v: v, password: password}
	h.edit(t, func(*Vault) {}) // the unlock save
	return h
}

func countEntries(h *testHost, account string) (n int, ids []string) {
	h.read(func(v *Vault) {
		for _, e := range v.Entries {
			if e.Account == account {
				n++
				ids = append(ids, e.ID)
			}
		}
	})
	return
}

func runSyncFirstSyncDedupe(t *testing.T, env syncTestEnv) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	ctx := context.Background()
	const email = "copies@example.com"
	const pw = "copied vault master password"

	// One vault from before item ids, copied to two machines.
	old := &Vault{Spaces: []string{"default", "Work"}, Profile: "standard"}
	old.Entries = []Entry{
		{Account: "GitHub", Username: "me", Password: "gh"},
		{Account: "Mail", Username: "me", Password: "mail-1", Space: "Work"},
		// Two items with the same key: ambiguous, never merged.
		{Account: "Shared", Username: "a", Password: "s1"},
		{Account: "Shared", Username: "b", Password: "s2"},
	}
	old.FormatRevision = 2
	legacy, err := encryptVaultPayload(old, pw)
	if err != nil {
		t.Fatal(err)
	}
	ha := copiedVaultHost(t, legacy, pw)
	time.Sleep(5 * time.Millisecond)
	hb := copiedVaultHost(t, legacy, pw)
	_, idsA := countEntries(ha, "GitHub")
	_, idsB := countEntries(hb, "GitHub")
	if idsA[0] == idsB[0] {
		t.Fatal("the two copies should start with different ids")
	}
	// B edits Mail after the copy, and adds a space of its own.
	time.Sleep(5 * time.Millisecond)
	hb.edit(t, func(v *Vault) {
		for i := range v.Entries {
			if v.Entries[i].Account == "Mail" {
				v.Entries[i].Password = "mail-2"
			}
		}
		v.Spaces = append(v.Spaces, "Home")
	})

	sa := NewSyncer(ha)
	if err := sa.SignUp(ctx, email); err != nil {
		t.Fatal(err)
	}
	if env.auth.RequireVerification {
		if err := sa.VerifyEmail(ctx, env.auth.OTP); err != nil {
			t.Fatal(err)
		}
	}
	mustSync(t, sa)
	sb := NewSyncer(hb)
	if err := sb.SignIn(ctx, email); err != nil {
		t.Fatal(err)
	}
	payload, _, _, err := sa.CreateLink(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.RedeemLink(ctx, payload); err != nil {
		t.Fatal(err)
	}
	mustSync(t, sb) // B's first sync: the de-duplication runs here
	mustSync(t, sa)

	seqOf := func(h *testHost, id string) int64 {
		var seq int64
		h.read(func(v *Vault) { seq = v.Sync.record(id).Seq })
		return seq
	}
	for name, h := range map[string]*testHost{"A": ha, "B": hb} {
		// Identical copy: one item, with A's id.
		n, ids := countEntries(h, "GitHub")
		if n != 1 || ids[0] != idsA[0] {
			t.Fatalf("%s: GitHub should be one item with A's id, got %d %v", name, n, ids)
		}
		// Edited copy: one item, B's later edit wins, A's in the history.
		if n, _ := countEntries(h, "Mail"); n != 1 {
			t.Fatalf("%s: Mail should be one item, got %d", name, n)
		}
		if p, _ := passwordOf(h, "Mail"); p != "mail-2" {
			t.Fatalf("%s: the later edit should win, got %q", name, p)
		}
		h.read(func(v *Vault) {
			var id string
			for _, e := range v.Entries {
				if e.Account == "Mail" {
					id = e.ID
				}
			}
			ref, _ := v.RefBySyncID(id)
			found := false
			for _, ver := range v.Desktop.Versions[ref.ID] {
				found = found || ver.F["password"] == "mail-1"
			}
			if !found {
				t.Fatalf("%s: the losing copy should be in Mail's history", name)
			}
			// Spaces merge as a union.
			if len(v.Spaces) != 3 {
				t.Fatalf("%s: spaces should be the union, got %v", name, v.Spaces)
			}
		})
		// Ambiguous: nothing merged, all four kept.
		if n, _ := countEntries(h, "Shared"); n != 4 {
			t.Fatalf("%s: ambiguous items must not be merged, got %d", name, n)
		}
	}
	// Nothing was pushed for the identical copy: both sides hold the seq A
	// pushed it with.
	if a, b := seqOf(ha, idsA[0]), seqOf(hb, idsA[0]); a == 0 || a != b {
		t.Fatalf("the identical copy was pushed again: seq A=%d B=%d", a, b)
	}
	if env.stored != nil {
		if r := env.stored(email, idsA[0]); r == nil || r.Seq != seqOf(ha, idsA[0]) {
			t.Fatal("the server copy of GitHub changed")
		}
		if r := env.stored(email, idsB[0]); r != nil {
			t.Fatal("B's own id for GitHub must never reach the server")
		}
	}
	// No tombstone for the id B gave up.
	hb.read(func(v *Vault) {
		if _, ok := v.tombstone(idsB[0]); ok {
			t.Fatal("re-keying must not leave a tombstone")
		}
	})
}

func TestSyncProgress(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(map[bool]string{false: "remaining", true: "older server"}[old], func(t *testing.T) {
			t.Setenv("APM_STATE_DIR", t.TempDir())
			env := fakeEnv(t)
			env.auth.NoRemaining = old
			ctx := context.Background()
			items := map[string]string{}
			for i := 0; i < 2500; i++ {
				items[fmt.Sprintf("item %04d", i)] = "pw"
			}
			_, sa := newTestDevice(t, "progress master password", "Mac", items)
			if err := sa.SignUp(ctx, "progress@example.com"); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var seen []SyncProgress
			collect := func(s *Syncer) {
				s.Emit = func(name string, _ map[string]any) {
					if name != "sync.changed" {
						return
					}
					if p := s.Status().Sync.Progress; p != nil {
						mu.Lock()
						seen = append(seen, *p)
						mu.Unlock()
					}
				}
			}
			collect(sa)
			mustSync(t, sa)
			if sa.Status().Sync.Progress != nil {
				t.Fatal("progress must be left out once the sync is done")
			}
			pushes := []SyncProgress{}
			for _, p := range seen {
				if p.Phase == "push" {
					pushes = append(pushes, p)
				}
			}
			if len(pushes) < 2 || pushes[0].Done != 0 || pushes[0].Total != 2501 || pushes[len(pushes)-1].Done != 2501 {
				t.Fatalf("push progress: %+v", pushes)
			}
			if len(seen) > 20 {
				t.Fatalf("progress events are not throttled: %d", len(seen))
			}

			// A second device pulls everything in three pages.
			seen = nil
			_, sb := newTestDevice(t, "progress master password", "Phone", nil)
			if err := sb.SignIn(ctx, "progress@example.com"); err != nil {
				t.Fatal(err)
			}
			payload, _, _, _ := sa.CreateLink(ctx)
			if err := sb.RedeemLink(ctx, payload); err != nil {
				t.Fatal(err)
			}
			collect(sb)
			mustSync(t, sb)
			var pulls []SyncProgress
			for _, p := range seen {
				if p.Phase == "pull" {
					pulls = append(pulls, p)
				}
			}
			last := pulls[len(pulls)-1]
			if pulls[0].Done != 0 || last.Done != 2501 {
				t.Fatalf("pull progress: %+v", pulls)
			}
			if old && last.Total != 0 || !old && last.Total != 2501 {
				t.Fatalf("pull total: %+v (older server: %v)", last, old)
			}
		})
	}
}
