package apm

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Known-answer vectors for APM Sync key derivation and encryption, so other
// clients (iOS, Android, web) can check they match. They were cross-checked
// against an independent implementation (Node's crypto.argon2Sync and
// hkdfSync, and ChaCha20-Poly1305 with a hand-written HChaCha20).
//
//	email          " Alice@Example.COM "  (normalised: "alice@example.com")
//	master password "correct horse battery staple"
//	account_key    00 01 02 ... 1f
//	nonce          40 41 42 ... 57
//	record id      "0f8fad5b-d9cb-469f-a165-70867728950e"
//	record plain   {"v":1,"kind":"item"}
const (
	katEmail       = " Alice@Example.COM "
	katPassword    = "correct horse battery staple"
	katSalt        = "f48e5d80dae524784cf40b0fe8783e90"
	katMasterKey   = "479cc06f232f7a47e6abd279e14c9952a63d2b7a650a0b97a4bb3a8f9c8dfd9d"
	katAuthSecret  = "fR6_CAczTQ-ed3195XeRHJA1fgk9mj5MC7J8Fd2RKxU"
	katWrapKey     = "aba19c4e411266fdbe16592d08c3c40ed11d6d371cb2567e41dbabc65d7bc724"
	katRecordKey   = "06b31f90a1f4623c2fddef1094752c1efa5ee8ba6ce9ec7abe6115f6ccb50366"
	katWrapped     = "01404142434445464748494a4b4c4d4e4f50515253545556574caa65dea1e8fe481bcfc4019b56bb3fd845afbfaa1504000439f849d197e4fc440289e29e13a9d1ab2660634114d979"
	katRecordID    = "0f8fad5b-d9cb-469f-a165-70867728950e"
	katRecordPlain = `{"v":1,"kind":"item"}`
	katRecordBlob  = "01404142434445464748494a4b4c4d4e4f5051525354555657c17745892c660fcc69091ad57a6d2d18b23f36f407e4056453900d94128e03ce9477d2fb5c"
)

func katBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestSyncKnownAnswers(t *testing.T) {
	if got := hex.EncodeToString(syncAccountSalt(katEmail)); got != katSalt {
		t.Fatalf("salt = %s", got)
	}
	if got := hex.EncodeToString(DeriveSyncMasterKey(katPassword, katEmail)); got != katMasterKey {
		t.Fatalf("master_key = %s", got)
	}
	s := DeriveSyncSecrets(katPassword, katEmail)
	if s.AuthSecret != katAuthSecret {
		t.Fatalf("auth_secret = %s", s.AuthSecret)
	}
	if got := hex.EncodeToString(s.WrapKey); got != katWrapKey {
		t.Fatalf("wrap_key = %s", got)
	}
	ak := katBytes(0, 32)
	rk := SyncRecordKey(ak)
	if got := hex.EncodeToString(rk); got != katRecordKey {
		t.Fatalf("record_key = %s", got)
	}
	nonce := katBytes(0x40, 24)
	wrapped, err := sealSyncBlob(s.WrapKey, ak, accountKeyAD, nonce)
	if err != nil || hex.EncodeToString(wrapped) != katWrapped {
		t.Fatalf("wrapped_account_key = %x (%v)", wrapped, err)
	}
	blob, err := sealSyncBlob(rk, []byte(katRecordPlain), katRecordID, nonce)
	if err != nil || hex.EncodeToString(blob) != katRecordBlob {
		t.Fatalf("record blob = %x (%v)", blob, err)
	}

	// And the other way.
	w, _ := hex.DecodeString(katWrapped)
	got, err := UnwrapAccountKey(s.WrapKey, w)
	if err != nil || !bytes.Equal(got, ak) {
		t.Fatalf("unwrap failed: %v", err)
	}
	b, _ := hex.DecodeString(katRecordBlob)
	plain, err := OpenRecord(rk, katRecordID, b)
	if err != nil || string(plain) != katRecordPlain {
		t.Fatalf("open record failed: %v", err)
	}
}

func TestSyncCryptoRejectsWrongKeyAndID(t *testing.T) {
	ak, _ := NewAccountKey()
	wrapKey := DeriveSyncSecrets("one password", "a@b.c").WrapKey
	other := DeriveSyncSecrets("another password", "a@b.c").WrapKey
	w, err := WrapAccountKey(wrapKey, ak)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapAccountKey(other, w); err == nil {
		t.Fatal("a different master password must not unwrap the account key")
	}
	rk := SyncRecordKey(ak)
	blob, _ := SealRecord(rk, "id-1", []byte("x"))
	if _, err := OpenRecord(rk, "id-2", blob); err == nil {
		t.Fatal("a blob must not open under another record id")
	}
	if _, err := OpenRecord(rk, "id-1", blob[:10]); err == nil {
		t.Fatal("a short blob must fail")
	}
	// The email is normalised before it salts the key.
	if DeriveSyncSecrets("pw", " A@B.C ").AuthSecret != DeriveSyncSecrets("pw", "a@b.c").AuthSecret {
		t.Fatal("email normalisation differs")
	}
}
