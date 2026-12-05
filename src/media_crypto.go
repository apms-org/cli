package apm

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Vault media encryption (the shared contract, "Encrypted file format").
//
// A file has a random 32-byte key and a random 16-byte fileRef. Its
// plaintext is split into MediaChunkSize chunks; chunk i is
//
//	nonce(24) || XChaCha20-Poly1305(key, nonce, plain_i, ad)
//	ad = "apm-media-v1" || fileRef || uint32be(i) || byte(isLast)
//
// so a chunk can't be changed, moved to another index or file, and the file
// can't be cut short without the last chunk failing to open.

const (
	// MediaChunkSize is the plaintext bytes per chunk (server api.MediaChunkSize).
	MediaChunkSize = 4 << 20
	// MaxMediaChunks is the most chunks one file may have (api.MaxMediaChunks).
	MaxMediaChunks = 1024
	// MaxMediaSize is the largest file the Vault takes.
	MaxMediaSize = int64(MediaChunkSize) * MaxMediaChunks

	mediaChunkAD    = "apm-media-v1"
	mediaKeyAD      = "apm-media-key-v1"
	mediaGateAD     = "apm-media-gate-v1"
	mediaNonceSize  = chacha20poly1305.NonceSizeX
	mediaChunkExtra = mediaNonceSize + chacha20poly1305.Overhead
)

var (
	// ErrMediaCorrupt is a chunk that does not open: changed, reordered or cut short.
	ErrMediaCorrupt = errors.New("this file is damaged or was changed")
	// ErrFilePassword is a wrong per-file password.
	ErrFilePassword = errors.New("that file password is not correct")
)

// MediaRef says where a file's encrypted chunks live in object storage.
type MediaRef struct {
	ObjectID   string  `json:"objectId"`
	FileRef    []byte  `json:"fileRef"`
	Key        []byte  `json:"key,omitempty"` // empty when the file has a password (Lock)
	Chunks     int     `json:"chunks"`
	ChunkSizes []int64 `json:"chunkSizes"` // ciphertext bytes per chunk
}

// Argon2Params are the Argon2id costs a key was derived with.
type Argon2Params struct {
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"`
	Threads uint8  `json:"p"`
}

// FileLock is a file's own password: its key wrapped with Argon2id(password).
type FileLock struct {
	Salt       []byte       `json:"salt"`
	Params     Argon2Params `json:"params"`
	WrappedKey []byte       `json:"wrappedKey"`
	FileRef    []byte       `json:"fileRef"`
}

// MediaLock is the Vault gate. It only hides the Vault: files stay
// decryptable with the master password.
type MediaLock struct {
	Mode     string       `json:"mode"` // none, master, password
	Salt     []byte       `json:"salt,omitempty"`
	Params   Argon2Params `json:"params,omitempty"`
	Verifier []byte       `json:"verifier,omitempty"`
}

const (
	MediaLockNone     = "none"
	MediaLockMaster   = "master"
	MediaLockPassword = "password"
)

// MediaArgonParams are the vault's current Argon2 costs, or the standard
// profile's when the vault uses another KDF.
func (v *Vault) MediaArgonParams() Argon2Params {
	p := GetProfile(v.Profile)
	if v.CurrentProfileParams != nil {
		p = *v.CurrentProfileParams
	}
	if p.KDF != "argon2id" || p.Time == 0 || p.Memory == 0 || p.Parallelism == 0 {
		p = ProfileStandard
	}
	return Argon2Params{Time: p.Time, Memory: p.Memory, Threads: p.Parallelism}
}

func deriveMediaKey(password string, salt []byte, p Argon2Params) []byte {
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, 32)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

// NewMediaKeys returns a new file key and fileRef.
func NewMediaKeys() (key, fileRef []byte) {
	return randomBytes(32), randomBytes(16)
}

// MediaChunkCount is how many chunks a file of size plaintext bytes has. An
// empty file is one empty chunk.
func MediaChunkCount(size int64) int {
	if size <= 0 {
		return 1
	}
	return int((size + MediaChunkSize - 1) / MediaChunkSize)
}

// MediaCipherSizes are the ciphertext sizes of a file's chunks.
func MediaCipherSizes(size int64) []int64 {
	n := MediaChunkCount(size)
	out := make([]int64, n)
	for i := range out {
		plain := int64(MediaChunkSize)
		if i == n-1 {
			plain = size - int64(i)*MediaChunkSize
		}
		out[i] = plain + mediaChunkExtra
	}
	return out
}

func mediaChunkAAD(fileRef []byte, i int, last bool) []byte {
	ad := make([]byte, 0, len(mediaChunkAD)+len(fileRef)+5)
	ad = append(ad, mediaChunkAD...)
	ad = append(ad, fileRef...)
	ad = binary.BigEndian.AppendUint32(ad, uint32(i))
	if last {
		return append(ad, 1)
	}
	return append(ad, 0)
}

// SealMediaChunk encrypts chunk i of a file.
func SealMediaChunk(key, fileRef []byte, i int, last bool, plain []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := randomBytes(mediaNonceSize)
	return aead.Seal(nonce, nonce, plain, mediaChunkAAD(fileRef, i, last)), nil
}

// OpenMediaChunk decrypts chunk i of a file.
func OpenMediaChunk(key, fileRef []byte, i int, last bool, chunk []byte) ([]byte, error) {
	if len(chunk) < mediaChunkExtra {
		return nil, ErrMediaCorrupt
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, chunk[:mediaNonceSize], chunk[mediaNonceSize:], mediaChunkAAD(fileRef, i, last))
	if err != nil {
		return nil, ErrMediaCorrupt
	}
	return plain, nil
}

// EncryptMedia encrypts a whole file into concatenated chunks.
func EncryptMedia(key, fileRef, plain []byte) ([]byte, error) {
	n := MediaChunkCount(int64(len(plain)))
	out := make([]byte, 0, len(plain)+n*mediaChunkExtra)
	for i := 0; i < n; i++ {
		end := min((i+1)*MediaChunkSize, len(plain))
		c, err := SealMediaChunk(key, fileRef, i, i == n-1, plain[i*MediaChunkSize:end])
		if err != nil {
			return nil, err
		}
		out = append(out, c...)
	}
	return out, nil
}

// DecryptMedia decrypts concatenated chunks of a file of size plaintext bytes.
func DecryptMedia(key, fileRef, data []byte, size int64) ([]byte, error) {
	sizes := MediaCipherSizes(size)
	var total int64
	for _, s := range sizes {
		total += s
	}
	if int64(len(data)) != total {
		return nil, ErrMediaCorrupt
	}
	out := make([]byte, 0, size)
	var off int64
	for i, s := range sizes {
		p, err := OpenMediaChunk(key, fileRef, i, i == len(sizes)-1, data[off:off+s])
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
		off += s
	}
	return out, nil
}

func mediaKeyAAD(fileRef []byte) []byte {
	return append([]byte(mediaKeyAD), fileRef...)
}

// LockMediaKey wraps a file key with a file password.
func LockMediaKey(password string, key, fileRef []byte, p Argon2Params) (*FileLock, error) {
	salt := randomBytes(16)
	wk := deriveMediaKey(password, salt, p)
	defer Wipe(wk)
	aead, err := chacha20poly1305.NewX(wk)
	if err != nil {
		return nil, err
	}
	nonce := randomBytes(mediaNonceSize)
	wrapped := aead.Seal(nonce, nonce, key, mediaKeyAAD(fileRef))
	return &FileLock{Salt: salt, Params: p, WrappedKey: wrapped, FileRef: append([]byte(nil), fileRef...)}, nil
}

// UnlockMediaKey unwraps a file key with its password.
func UnlockMediaKey(l *FileLock, password string) ([]byte, error) {
	if l == nil || len(l.WrappedKey) < mediaChunkExtra {
		return nil, ErrMediaCorrupt
	}
	wk := deriveMediaKey(password, l.Salt, l.Params)
	defer Wipe(wk)
	aead, err := chacha20poly1305.NewX(wk)
	if err != nil {
		return nil, err
	}
	key, err := aead.Open(nil, l.WrappedKey[:mediaNonceSize], l.WrappedKey[mediaNonceSize:], mediaKeyAAD(l.FileRef))
	if err != nil {
		return nil, ErrFilePassword
	}
	return key, nil
}

// NewMediaLock makes the Vault gate for mode. password is the Vault
// password for mode "password".
func NewMediaLock(mode, password string, p Argon2Params) (*MediaLock, error) {
	switch mode {
	case MediaLockNone, MediaLockMaster:
		return &MediaLock{Mode: mode}, nil
	case MediaLockPassword:
		if len(password) < 4 {
			return nil, errors.New("the Vault password needs at least 4 characters")
		}
		salt := randomBytes(16)
		return &MediaLock{Mode: mode, Salt: salt, Params: p, Verifier: mediaGateVerifier(password, salt, p)}, nil
	}
	return nil, errors.New("the Vault lock must be none, master or password")
}

func mediaGateVerifier(password string, salt []byte, p Argon2Params) []byte {
	k := deriveMediaKey(password, append([]byte(mediaGateAD), salt...), p)
	return k
}

// CheckPassword reports whether password is the Vault password.
func (l *MediaLock) CheckPassword(password string) bool {
	if l == nil || l.Mode != MediaLockPassword || len(l.Verifier) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(mediaGateVerifier(password, l.Salt, l.Params), l.Verifier) == 1
}

// LockMode is the gate's mode, "none" when there is none.
func (l *MediaLock) LockMode() string {
	if l == nil || l.Mode == "" {
		return MediaLockNone
	}
	return l.Mode
}
