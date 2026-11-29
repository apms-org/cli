package apm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// APM Sync key derivation (PROTOCOL.md, "Keys"). Everything here runs on the
// device; none of these values is ever logged or sent, except auth_secret,
// which is the Neon Auth password.
//
//	email_norm   = lowercase(trim(email))
//	salt         = SHA-256("apm-account-v1:" + email_norm)[0:16]
//	master_key   = Argon2id(master_password, salt, t=3, m=64 MiB, p=4, len=32)
//	auth_secret  = base64url(HKDF-SHA256(master_key, info="apm-auth-v1", len=32))
//	wrap_key     = HKDF-SHA256(master_key, info="apm-wrap-v1", len=32)
//	record_key   = HKDF-SHA256(account_key, info="apm-record-v1", len=32)
//
// HKDF uses no salt (RFC 5869: a zero-filled HashLen salt). base64url is
// unpadded (RFC 4648 section 5, no "=").

const (
	syncKDFTime    = 3
	syncKDFMemory  = 64 * 1024 // KiB
	syncKDFThreads = 4

	syncBlobVersion = 0x01
	accountKeyAD    = "apm-ak-v1"
	SyncKDFName     = "argon2id-v1"
)

var ErrSyncDecrypt = errors.New("could not decrypt the sync data")

// NormalizeSyncEmail is email_norm.
func NormalizeSyncEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func syncAccountSalt(email string) []byte {
	sum := sha256.Sum256([]byte("apm-account-v1:" + NormalizeSyncEmail(email)))
	return sum[:16]
}

// DeriveSyncMasterKey is master_key. It is slow on purpose (Argon2id, 64 MiB).
func DeriveSyncMasterKey(masterPassword, email string) []byte {
	return argon2.IDKey([]byte(masterPassword), syncAccountSalt(email), syncKDFTime, syncKDFMemory, syncKDFThreads, 32)
}

func hkdf32(secret []byte, info string) []byte {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, []byte(info)), out); err != nil {
		panic("hkdf: " + err.Error())
	}
	return out
}

// SyncSecrets are the values derived from the master password and email.
type SyncSecrets struct {
	AuthSecret string // Neon Auth password
	WrapKey    []byte // wraps the account key
}

// DeriveSyncSecrets derives auth_secret and wrap_key from the master password.
func DeriveSyncSecrets(masterPassword, email string) SyncSecrets {
	mk := DeriveSyncMasterKey(masterPassword, email)
	defer Wipe(mk)
	return SyncSecrets{
		AuthSecret: base64.RawURLEncoding.EncodeToString(hkdf32(mk, "apm-auth-v1")),
		WrapKey:    hkdf32(mk, "apm-wrap-v1"),
	}
}

// SyncRecordKey is record_key.
func SyncRecordKey(accountKey []byte) []byte {
	return hkdf32(accountKey, "apm-record-v1")
}

// NewAccountKey makes a new random account key (once, at sign-up).
func NewAccountKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, err
	}
	return k, nil
}

// sealSyncBlob is 0x01 || nonce(24) || XChaCha20-Poly1305(key, nonce, plaintext, ad).
func sealSyncBlob(key, plaintext []byte, ad string, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if nonce == nil {
		nonce = make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, err
		}
	}
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, syncBlobVersion)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, []byte(ad)), nil
}

func openSyncBlob(key, blob []byte, ad string) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < 1+chacha20poly1305.NonceSizeX+aead.Overhead() || blob[0] != syncBlobVersion {
		return nil, ErrSyncDecrypt
	}
	nonce := blob[1 : 1+chacha20poly1305.NonceSizeX]
	plain, err := aead.Open(nil, nonce, blob[1+chacha20poly1305.NonceSizeX:], []byte(ad))
	if err != nil {
		return nil, ErrSyncDecrypt
	}
	return plain, nil
}

// WrapAccountKey is wrapped_account_key.
func WrapAccountKey(wrapKey, accountKey []byte) ([]byte, error) {
	return sealSyncBlob(wrapKey, accountKey, accountKeyAD, nil)
}

// UnwrapAccountKey opens wrapped_account_key. It fails when the master
// password is not the account's.
func UnwrapAccountKey(wrapKey, wrapped []byte) ([]byte, error) {
	k, err := openSyncBlob(wrapKey, wrapped, accountKeyAD)
	if err != nil || len(k) != 32 {
		return nil, ErrSyncDecrypt
	}
	return k, nil
}

// SealRecord encrypts a record's plaintext. The record id is the associated
// data, so a blob can't be moved to another record.
func SealRecord(recordKey []byte, id string, plaintext []byte) ([]byte, error) {
	return sealSyncBlob(recordKey, plaintext, id, nil)
}

// OpenRecord decrypts a record blob.
func OpenRecord(recordKey []byte, id string, blob []byte) ([]byte, error) {
	return openSyncBlob(recordKey, blob, id)
}
