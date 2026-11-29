package apm

import (
	"testing"
	"time"
)

// A failed unlock emails the count and where it came from; the failure that
// trips the lockout emails "locked" instead, even inside the quiet period.
func TestUnlockGuardNoticeFields(t *testing.T) {
	_, clock := isolate(t)
	var got []Notice
	guardAlert = func(v *Vault, n Notice) {
		if v.AlertEmail != "me@example.com" {
			t.Errorf("sent to %q", v.AlertEmail)
		}
		got = append(got, n)
	}
	v := &Vault{Profile: "standard", AlertsEnabled: true, AlertEmail: "me@example.com", LockoutAfter: 5}
	data, err := EncryptVault(v, "ValidPass123!")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_ = RecordUnlockFailure(UnlockSourceDesktop, data)
		*clock = clock.Add(time.Minute)
	}
	if len(got) != 2 {
		t.Fatalf("notices %+v", got)
	}
	if got[0].Kind != NoticeFailedUnlock || got[0].Count != 1 || got[0].Source != NoticeSourceDesktop {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].Kind != NoticeLockout || got[1].Count != 5 {
		t.Errorf("lockout: %+v", got[1])
	}

	// Alerts off in the header: nothing.
	got = nil
	v.AlertsEnabled = false
	data, _ = EncryptVault(v, "ValidPass123!")
	*clock = clock.Add(time.Hour)
	_ = RecordUnlockSuccess()
	_ = RecordUnlockFailure(UnlockSourceCLI, data)
	if len(got) != 0 {
		t.Fatalf("alerts off still emailed: %+v", got)
	}
}

// Engine actions that don't hold the vault (assistants, tokens) use the
// address of the vault last opened or saved, else the header alert email.
func TestCurrentNoticeAddress(t *testing.T) {
	dir, _ := isolate(t)
	ResetNoticeAddressForTest()
	t.Cleanup(ResetNoticeAddressForTest)
	path := dir + "/vault.dat"
	prev := stateVaultPath
	SetStateVaultPath(path)
	t.Cleanup(func() { SetStateVaultPath(prev) })
	if CurrentNoticeAddress() != "" {
		t.Fatal("no vault, no address")
	}
	v := &Vault{Profile: "standard", AlertsEnabled: true, AlertEmail: "alerts@example.com", RecoveryEmail: "rec@example.com"}
	data, err := EncryptVault(v, "ValidPass123!")
	if err != nil {
		t.Fatal(err)
	}
	ResetNoticeAddressForTest() // as if another process wrote it
	if err := SaveVault(path, data); err != nil {
		t.Fatal(err)
	}
	if got := CurrentNoticeAddress(); got != "alerts@example.com" {
		t.Fatalf("header address = %q", got)
	}
	v.Sync = &SyncState{Email: "account@example.com", SessionToken: "t", EmailVerified: true}
	if _, err := EncryptVault(v, "ValidPass123!"); err != nil {
		t.Fatal(err)
	}
	if got := CurrentNoticeAddress(); got != "account@example.com" {
		t.Fatalf("remembered address = %q", got)
	}

	sent, restore := CaptureNotices()
	defer restore()
	if _, err := AllowMCPAssistant("Claude Desktop", "claude-desktop", "claude", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RevokeMCPAssistant("Claude Desktop"); err != nil {
		t.Fatal(err)
	}
	got := sent()
	if len(got) != 1 || got[0].Notice.Kind != NoticeAssistantRevoked || got[0].Notice.App != "Claude Desktop" || got[0].To != "account@example.com" {
		t.Fatalf("sent %+v", got)
	}
}
