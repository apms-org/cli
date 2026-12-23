package apm

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// The Vault: any file; photos, videos and audio get their own type. Without an
// account a file's bytes stay inside the vault (MediaEntry.Content). With
// one they live in object storage as encrypted chunks and the item only
// keeps the key, the chunk sizes and a thumbnail.
//
// Every operation runs through a Syncer, which gives it the host's vault
// (UseVault) and the account's API. Network work never holds the host lock.

var (
	// ErrMediaLocked is the Vault gate being closed.
	ErrMediaLocked = errors.New("the Vault is locked")
	// ErrFileLocked is a file with its own password that was not unlocked.
	ErrFileLocked = errors.New("this file has its own password")
	// ErrMediaNotFound is an unknown media id.
	ErrMediaNotFound = errors.New("that file is no longer in the Vault")
)

// MediaItem is one Vault file as the app and pm list it.
type MediaItem struct {
	ID       string
	Type     string // photo, video, audio, file
	Name     string
	FileName string
	Mime     string
	Size     int64
	Duration float64 // seconds, 0 when unknown
	AddedAt  string
	Thumb    []byte
	Locked   bool
	Remote   bool
	Space    string
	Tags     []string
	Expiry   string
}

type mediaSlot struct {
	typ string
	e   *MediaEntry
}

func (v *Vault) mediaSlots() []mediaSlot {
	var out []mediaSlot
	for i := range v.PhotoFiles {
		out = append(out, mediaSlot{"photo", (*MediaEntry)(&v.PhotoFiles[i])})
	}
	for i := range v.VideoFiles {
		out = append(out, mediaSlot{"video", (*MediaEntry)(&v.VideoFiles[i])})
	}
	for i := range v.AudioFiles {
		out = append(out, mediaSlot{"audio", (*MediaEntry)(&v.AudioFiles[i])})
	}
	for i := range v.OtherFiles {
		out = append(out, mediaSlot{"file", (*MediaEntry)(&v.OtherFiles[i])})
	}
	return out
}

func (v *Vault) mediaByID(id string) (mediaSlot, bool) {
	id = normalizeItemID(id)
	for _, m := range v.mediaSlots() {
		if id != "" && m.e.ID == id {
			return m, true
		}
	}
	return mediaSlot{}, false
}

func (m mediaSlot) item() MediaItem {
	e := m.e
	mime := e.Mime
	if mime == "" {
		mime = MimeForFileName(e.FileName)
	}
	size := e.Size
	if size == 0 && e.Lock == nil {
		size = int64(len(e.Content))
	}
	return MediaItem{
		ID: e.ID, Type: m.typ, Name: e.Name, FileName: e.FileName, Mime: mime, Size: size, Duration: e.Duration,
		AddedAt: e.AddedAt, Thumb: e.Thumb, Locked: e.Lock != nil, Remote: e.Remote != nil && len(e.Content) == 0, Space: e.Space, Tags: e.Tags, Expiry: e.Expiry,
	}
}

// MediaItems lists the Vault, newest first.
func (v *Vault) MediaItems() []MediaItem {
	var out []MediaItem
	for _, m := range v.mediaSlots() {
		out = append(out, m.item())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].AddedAt > out[j].AddedAt })
	return out
}

// MediaItem returns one file by id.
func (v *Vault) MediaItem(id string) (MediaItem, bool) {
	m, ok := v.mediaByID(id)
	if !ok {
		return MediaItem{}, false
	}
	return m.item(), true
}

// MediaRemote reports whether new files go to object storage: the vault has
// an account.
func (v *Vault) MediaRemote() bool {
	return v.Sync.SignedIn()
}

// usesMediaFormat reports whether the vault holds media data an older pm
// would drop on save.
func (v *Vault) usesMediaFormat() bool {
	if v.MediaLock != nil {
		return true
	}
	for _, m := range v.mediaSlots() {
		if m.e.Remote != nil || m.e.Lock != nil {
			return true
		}
	}
	return false
}

// MediaTypeFor is the item type for a MIME type.
func MediaTypeFor(mime string) string {
	switch {
	case strings.HasPrefix(mime, "image/"):
		return "photo"
	case strings.HasPrefix(mime, "video/"):
		return "video"
	case strings.HasPrefix(mime, "audio/"):
		return "audio"
	}
	return "file"
}

// DetectMediaMime works out a file's MIME type from its extension, or its
// first bytes when the extension says nothing useful.
func DetectMediaMime(name string, head []byte) string {
	byExt := MimeForFileName(name)
	if byExt != "" && byExt != "application/octet-stream" {
		return byExt
	}
	return strings.Split(http.DetectContentType(head), ";")[0]
}

// ---- session: the gate, unlocked file keys, decrypted chunks and URLs ----

const (
	mediaCacheMaxBytes       = 64 << 20
	mediaAddCacheMaxSize     = 16 << 20
	mediaPrefetchMaxSize     = 4 << 20
	mediaPrefetchWorkers     = 3
	mediaInlineUploadWorkers = 3
)

// MediaSession is what the Vault remembers while the vault is unlocked: the
// gate, keys unlocked with file passwords, decrypted chunks (up to 64 MiB
// LRU), short-lived presigned GET URLs and last known cloud usage.
// Reset it when the vault locks.
type MediaSession struct {
	mu         sync.Mutex
	gen        uint64
	open       bool
	keys       map[string][]byte
	cache      []cachedChunk
	cacheBytes int64
	urls       map[string]cachedMediaURL
	inflight   map[string]*mediaChunkCall
	usage      *MediaUsage
	usageAt    time.Time
}

type cachedChunk struct {
	key  string
	data []byte
}

type cachedMediaURL struct {
	url       MediaURL
	expiresAt time.Time
}

type mediaChunkCall struct {
	done chan struct{}
	data []byte
	err  error
}

// Reset forgets everything: the gate closes and keys, chunks, URLs and usage
// are wiped.
func (m *MediaSession) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gen++
	m.open = false
	for _, k := range m.keys {
		Wipe(k)
	}
	m.keys = nil
	for _, c := range m.cache {
		Wipe(c.data)
	}
	m.cache = nil
	m.cacheBytes = 0
	m.urls = nil
	m.inflight = nil
	m.usage = nil
	m.usageAt = time.Time{}
}

func (m *MediaSession) generation() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen
}

// Generation returns the session's current generation, which increments on Reset.
func (m *MediaSession) Generation() uint64 { return m.generation() }

// CachedUsage returns the last fetched cloud usage, if any.
func (m *MediaSession) CachedUsage() (MediaUsage, time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usage == nil {
		return MediaUsage{}, time.Time{}, false
	}
	return *m.usage, m.usageAt, true
}

// SetUsage records cloud usage for the current session generation.
func (m *MediaSession) SetUsage(gen uint64, u MediaUsage) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != gen {
		return false
	}
	changed := m.usage == nil || *m.usage != u
	cp := u
	m.usage = &cp
	m.usageAt = time.Now()
	return changed
}

// GateOpen reports whether the Vault may be listed and read.
func (m *MediaSession) GateOpen(l *MediaLock) bool {
	if l.LockMode() == MediaLockNone {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.open
}

// SetGate opens or closes the gate.
func (m *MediaSession) SetGate(open bool) {
	m.mu.Lock()
	m.open = open
	m.mu.Unlock()
}

func (m *MediaSession) rememberKey(fileRef, key []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = map[string][]byte{}
	}
	m.keys[hex.EncodeToString(fileRef)] = append([]byte(nil), key...)
}

func (m *MediaSession) key(fileRef []byte) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keys[hex.EncodeToString(fileRef)]
}

func (m *MediaSession) cached(key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, c := range m.cache {
		if c.key == key {
			if i > 0 {
				copy(m.cache[1:i+1], m.cache[:i])
				m.cache[0] = c
			}
			return c.data
		}
	}
	return nil
}

func (m *MediaSession) store(key string, data []byte) {
	m.storeIfGen(m.generation(), key, data)
}

func (m *MediaSession) storeIfGen(gen uint64, key string, data []byte) {
	if int64(len(data)) > mediaCacheMaxBytes {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != gen {
		return
	}
	for i, c := range m.cache {
		if c.key == key {
			m.cacheBytes -= int64(len(c.data))
			m.cache = append(m.cache[:i], m.cache[i+1:]...)
			break
		}
	}
	m.cache = append([]cachedChunk{{key: key, data: data}}, m.cache...)
	m.cacheBytes += int64(len(data))
	for m.cacheBytes > mediaCacheMaxBytes && len(m.cache) > 1 {
		last := m.cache[len(m.cache)-1]
		m.cache = m.cache[:len(m.cache)-1]
		m.cacheBytes -= int64(len(last.data))
		Wipe(last.data)
	}
}

func mediaURLKey(objectID string, index int) string {
	return fmt.Sprintf("%s:%d", objectID, index)
}

func (m *MediaSession) cachedURL(objectID string, index int, now time.Time) (MediaURL, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.urls[mediaURLKey(objectID, index)]
	if !ok || !now.Add(mediaURLSafetyMargin).Before(c.expiresAt) {
		return MediaURL{}, false
	}
	return c.url, true
}

func (m *MediaSession) storeURLs(objectID string, chunks []MediaURL, expiresAt time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.urls == nil {
		m.urls = map[string]cachedMediaURL{}
	}
	for _, u := range chunks {
		m.urls[mediaURLKey(objectID, u.Index)] = cachedMediaURL{url: u, expiresAt: expiresAt}
	}
}

func (m *MediaSession) dropURLs(objectID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := objectID + ":"
	for k := range m.urls {
		if strings.HasPrefix(k, prefix) {
			delete(m.urls, k)
		}
	}
}

// fileKey is the key that decrypts e, or nil for an inline plaintext file.
func (m *MediaSession) fileKey(e *MediaEntry) ([]byte, error) {
	if e.Lock != nil {
		if k := m.key(e.Lock.FileRef); k != nil {
			return k, nil
		}
		return nil, ErrFileLocked
	}
	if len(e.Content) == 0 && e.Remote != nil {
		return e.Remote.Key, nil
	}
	return nil, nil
}

// ---- reading ----

// mediaSource is what reading a file needs, copied under the host's lock.
type mediaSource struct {
	size     int64
	mime     string
	fileName string
	plain    []byte // inline plaintext
	cipher   []byte // inline chunks (a file with a password)
	objectID string
	fileRef  []byte
	key      []byte
}

func (m *MediaSession) source(slot mediaSlot) (*mediaSource, error) {
	e := slot.e
	it := slot.item()
	src := &mediaSource{size: it.Size, mime: it.Mime, fileName: e.FileName}
	key, err := m.fileKey(e)
	if err != nil {
		return nil, err
	}
	switch {
	case len(e.Content) > 0 && e.Lock == nil:
		src.plain = e.Content
	case len(e.Content) > 0:
		src.cipher, src.fileRef, src.key = e.Content, e.Lock.FileRef, key
	case e.Remote != nil:
		src.objectID, src.fileRef, src.key = e.Remote.ObjectID, e.Remote.FileRef, key
	default:
		src.plain = []byte{}
	}
	return src, nil
}

func (s *Syncer) mediaSourceFor(m *MediaSession, id string) (*mediaSource, error) {
	var src *mediaSource
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		slot, ok := v.mediaByID(id)
		if !ok {
			return false, ErrMediaNotFound
		}
		var err error
		src, err = m.source(slot)
		return false, err
	})
	return src, err
}

// ReadMedia returns up to length plaintext bytes of a file from offset, the
// file's size and its MIME type. Only the chunks covering the range are
// fetched and decrypted.
func (s *Syncer) ReadMedia(ctx context.Context, m *MediaSession, id string, offset, length int64) ([]byte, int64, string, error) {
	src, err := s.mediaSourceFor(m, id)
	if err != nil {
		return nil, 0, "", err
	}
	data, err := s.readRange(ctx, m, src, offset, length)
	return data, src.size, src.mime, err
}

func (s *Syncer) readRange(ctx context.Context, m *MediaSession, src *mediaSource, offset, length int64) ([]byte, error) {
	if offset < 0 || length < 0 {
		return nil, errors.New("invalid range")
	}
	end := min(offset+length, src.size)
	if offset >= end {
		return []byte{}, nil
	}
	if src.plain != nil {
		return append([]byte(nil), src.plain[offset:end]...), nil
	}
	n := MediaChunkCount(src.size)
	first, last := int(offset/MediaChunkSize), int((end-1)/MediaChunkSize)
	ref := hex.EncodeToString(src.fileRef)
	chunks := make([][]byte, last-first+1)

	type waitItem struct {
		idx  int
		call *mediaChunkCall
	}
	var waits []waitItem
	owned := map[int]*mediaChunkCall{}
	ownFrom, ownTo := -1, -1

	m.mu.Lock()
	gen := m.gen
	if m.inflight == nil {
		m.inflight = map[string]*mediaChunkCall{}
	}
	for i := first; i <= last; i++ {
		k := fmt.Sprintf("%s:%d", ref, i)
		found := false
		for ci, c := range m.cache {
			if c.key == k {
				if ci > 0 {
					copy(m.cache[1:ci+1], m.cache[:ci])
					m.cache[0] = c
				}
				chunks[i-first] = c.data
				found = true
				break
			}
		}
		if found {
			continue
		}
		if call, ok := m.inflight[k]; ok {
			waits = append(waits, waitItem{idx: i, call: call})
			continue
		}
		call := &mediaChunkCall{done: make(chan struct{})}
		m.inflight[k] = call
		owned[i] = call
		if ownFrom < 0 {
			ownFrom = i
		}
		ownTo = i
	}
	m.mu.Unlock()

	if len(owned) > 0 {
		finishOwned := func(err error) {
			m.mu.Lock()
			for i, call := range owned {
				if call.data == nil && call.err == nil {
					call.err = err
				}
				k := fmt.Sprintf("%s:%d", ref, i)
				if m.inflight != nil && m.inflight[k] == call {
					delete(m.inflight, k)
				}
				close(call.done)
			}
			m.mu.Unlock()
		}
		cts, err := s.cipherChunks(ctx, m, src, ownFrom, ownTo, n)
		if err != nil {
			finishOwned(err)
			return nil, err
		}
		var decryptErr error
		for j, ct := range cts {
			i := ownFrom + j
			call, isOwned := owned[i]
			if !isOwned {
				continue
			}
			p, err := OpenMediaChunk(src.key, src.fileRef, i, i == n-1, ct)
			if err != nil {
				call.err = err
				if decryptErr == nil {
					decryptErr = err
				}
				continue
			}
			call.data = p
			m.storeIfGen(gen, fmt.Sprintf("%s:%d", ref, i), p)
			chunks[i-first] = p
		}
		finishOwned(decryptErr)
		if decryptErr != nil {
			return nil, decryptErr
		}
	}

	for _, w := range waits {
		select {
		case <-w.call.done:
			if w.call.err != nil {
				return nil, w.call.err
			}
			chunks[w.idx-first] = w.call.data
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	out := make([]byte, 0, end-offset)
	for j, c := range chunks {
		start := int64(first+j) * MediaChunkSize
		lo := max(offset-start, 0)
		hi := min(end-start, int64(len(c)))
		if lo > int64(len(c)) || hi < lo {
			return nil, ErrMediaCorrupt
		}
		out = append(out, c[lo:hi]...)
	}
	return out, nil
}

// cipherChunks returns the encrypted chunks from..to (inclusive).
func (s *Syncer) cipherChunks(ctx context.Context, m *MediaSession, src *mediaSource, from, to, totalChunks int) ([][]byte, error) {
	if src.objectID != "" {
		return s.fetchMediaChunks(ctx, m, src.objectID, from, to, totalChunks)
	}
	sizes := MediaCipherSizes(src.size)
	var off int64
	for i := 0; i < from; i++ {
		off += sizes[i]
	}
	var out [][]byte
	for i := from; i <= to; i++ {
		if off+sizes[i] > int64(len(src.cipher)) {
			return nil, ErrMediaCorrupt
		}
		out = append(out, src.cipher[off:off+sizes[i]])
		off += sizes[i]
	}
	return out, nil
}

// PrefetchMedia warms the session RAM cache for unlocked remote files up to
// mediaPrefetchMaxSize (chunk 0 / full file). Errors are ignored because
// prefetch is best-effort.
func (s *Syncer) PrefetchMedia(ctx context.Context, m *MediaSession, ids []string) {
	if len(ids) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(ids))
	var todo []*mediaSource
	_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) || !v.Sync.Approved() {
			return false, nil
		}
		for _, raw := range ids {
			id := normalizeItemID(raw)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			slot, ok := v.mediaByID(id)
			if !ok {
				continue
			}
			e := slot.e
			if e.Lock != nil || e.Remote == nil || len(e.Content) > 0 || e.Size <= 0 || e.Size > mediaPrefetchMaxSize {
				continue
			}
			refKey := fmt.Sprintf("%s:0", hex.EncodeToString(e.Remote.FileRef))
			if m.cached(refKey) != nil {
				continue
			}
			src, err := m.source(slot)
			if err != nil {
				continue
			}
			todo = append(todo, src)
		}
		return false, nil
	})
	if len(todo) == 0 {
		return
	}
	jobs := make(chan *mediaSource, len(todo))
	for _, src := range todo {
		jobs <- src
	}
	close(jobs)
	workers := min(mediaPrefetchWorkers, len(todo))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for src := range jobs {
				if ctx.Err() != nil {
					return
				}
				_, _ = s.readRange(ctx, m, src, 0, src.size)
			}
		}()
	}
	wg.Wait()
}

// ExportMedia writes a file's plaintext to path.
func (s *Syncer) ExportMedia(ctx context.Context, m *MediaSession, id, path string) error {
	src, err := s.mediaSourceFor(m, id)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	for off := int64(0); off < src.size; off += MediaChunkSize {
		data, err := s.readRange(ctx, m, src, off, MediaChunkSize)
		if err == nil {
			_, err = f.Write(data)
		}
		if err != nil {
			f.Close()
			_ = os.Remove(path)
			return err
		}
	}
	return f.Close()
}

// ---- adding ----

// NewMedia describes a file to add.
type NewMedia struct {
	ID       string // the new item's id; made here when empty
	Name     string // shown name; the file name without extension when empty
	Mime     string // detected when empty
	Space    string
	Thumb    []byte // made here for images when empty
	Duration float64
	Password string // optional file password
	Tags     []string
	Expiry   string
}

// MediaProgress reports a long operation: phase, chunks done and total.
type MediaProgress func(phase string, done, total int)

// maxThumbSource is the largest image a thumbnail is made from.
const maxThumbSource = 64 << 20

// AddMedia adds the file at path to the Vault and returns its id. With an
// account the file is encrypted and uploaded first; without one it goes into
// the vault.
func (s *Syncer) AddMedia(ctx context.Context, m *MediaSession, path string, in NewMedia, progress MediaProgress) (string, error) {
	if progress == nil {
		progress = func(string, int, int) {}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s is a folder", filepath.Base(path))
	}
	size := st.Size()
	if size > MaxMediaSize {
		return "", fmt.Errorf("files can be at most %d GB", MaxMediaSize>>30)
	}
	head := make([]byte, 512)
	nh, _ := io.ReadFull(f, head)
	mime := strings.TrimSpace(in.Mime)
	if mime == "" {
		mime = DetectMediaMime(path, head[:nh])
	}
	typ := MediaTypeFor(mime)

	var remote bool
	var params Argon2Params
	err = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		remote = v.MediaRemote()
		if remote && !v.Sync.Approved() {
			return false, ErrSyncPending
		}
		params = v.MediaArgonParams()
		return false, nil
	})
	if err != nil {
		return "", err
	}

	key, fileRef := NewMediaKeys()
	defer Wipe(key)
	e := MediaEntry{
		ID:       normalizeItemID(in.ID),
		FileName: filepath.Base(path),
		Mime:     mime,
		Size:     size,
		AddedAt:  syncTimestamp(time.Now()),
		Space:    in.Space,
		Tags:     in.Tags,
		Expiry:   in.Expiry,
	}
	if (typ == "video" || typ == "audio") && in.Duration > 0 {
		e.Duration = in.Duration
	}
	e.Name = strings.TrimSpace(in.Name)
	if e.Name == "" {
		e.Name = strings.TrimSuffix(e.FileName, filepath.Ext(e.FileName))
	}
	if in.Password != "" {
		if e.Lock, err = LockMediaKey(in.Password, key, fileRef, params); err != nil {
			return "", err
		}
	}

	var plain []byte
	readAll := func() ([]byte, error) {
		if plain == nil {
			plain = make([]byte, size)
			if _, err := f.ReadAt(plain, 0); err != nil && err != io.EOF {
				return nil, err
			}
		}
		return plain, nil
	}
	gen := m.generation()
	var thumbDone chan struct{}
	var thumbResult []byte
	switch {
	case e.Lock != nil:
	case len(in.Thumb) > 0:
		e.Thumb = in.Thumb
	case typ == "photo" && size <= maxThumbSource:
		if b, err := readAll(); err == nil {
			if remote {
				thumbDone = make(chan struct{})
				go func() {
					thumbResult, _ = MakeThumbnail(b)
					close(thumbDone)
				}()
			} else {
				e.Thumb, _ = MakeThumbnail(b)
			}
		}
	}

	n := MediaChunkCount(size)
	if remote {
		// Small/medium files (<= 16 MiB) are read once so upload chunks and
		// the post-upload RAM cache avoid a second disk read.
		if plain == nil && size <= mediaAddCacheMaxSize {
			_, _ = readAll()
		}
		sizes := MediaCipherSizes(size)
		id, err := s.uploadMedia(ctx, sizes, func(i int) ([]byte, error) {
			plainLen := sizes[i] - mediaChunkExtra
			start := int64(i) * MediaChunkSize
			if plain != nil {
				return SealMediaChunk(key, fileRef, i, i == n-1, plain[start:start+plainLen])
			}
			buf := make([]byte, plainLen)
			defer Wipe(buf)
			if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
				return nil, err
			}
			return SealMediaChunk(key, fileRef, i, i == n-1, buf)
		}, func(done, total int) { progress("uploading", done, total) })
		if thumbDone != nil {
			<-thumbDone
		}
		if err != nil {
			if plain != nil {
				Wipe(plain)
			}
			return "", err
		}
		if thumbDone != nil {
			e.Thumb = thumbResult
		}
		e.Remote = &MediaRef{ObjectID: id, FileRef: fileRef, Chunks: n, ChunkSizes: sizes}
		if e.Lock == nil {
			e.Remote.Key = append([]byte(nil), key...)
		}
	} else {
		b, err := readAll()
		if err != nil {
			return "", err
		}
		if e.Lock != nil {
			progress("encrypting", 0, n)
			if e.Content, err = EncryptMedia(key, fileRef, b); err != nil {
				return "", err
			}
			progress("encrypting", n, n)
		} else {
			e.Content = b
		}
	}

	id, err := s.insertMedia(typ, e)
	if err != nil && e.Remote != nil {
		_ = s.deleteRemoteMedia(ctx, e.Remote.ObjectID)
	}
	if err == nil {
		if e.Lock != nil {
			m.rememberKey(fileRef, key)
		}
		if remote && plain != nil && size > 0 && size <= mediaAddCacheMaxSize {
			refHex := hex.EncodeToString(fileRef)
			for i := 0; i < n; i++ {
				start := int64(i) * MediaChunkSize
				end := min(start+MediaChunkSize, size)
				cp := append([]byte(nil), plain[start:end]...)
				m.storeIfGen(gen, fmt.Sprintf("%s:%d", refHex, i), cp)
			}
		}
	}
	if remote && plain != nil {
		Wipe(plain)
	}
	return id, err
}

// insertMedia puts a new entry in the vault under a free name.
func (s *Syncer) insertMedia(typ string, e MediaEntry) (string, error) {
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		spec, _ := ItemTypeByID(typ)
		base := e.Name
		for n := 2; v.titleTaken(spec, e.Space, e.Name, -1); n++ {
			e.Name = fmt.Sprintf("%s (%d)", base, n)
		}
		if e.ID == "" {
			e.ID = NewItemID()
		}
		v.appendMedia(typ, e)
		v.LogItemEvent("ADD", spec, e.Name, e.Space)
		return true, nil
	})
	return e.ID, err
}

// ---- changing and removing ----

// RenameMedia changes a file's shown name.
func (s *Syncer) RenameMedia(m *MediaSession, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("%w: a name is required", ErrItemInvalid)
	}
	return s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		slot, ok := v.mediaByID(id)
		if !ok {
			return false, ErrMediaNotFound
		}
		spec, _ := ItemTypeByID(slot.typ)
		if !strings.EqualFold(slot.e.Name, name) && v.titleTaken(spec, slot.e.Space, name, -1) {
			return false, ErrItemExists
		}
		slot.e.Name = name
		v.LogItemEvent("EDIT", spec, name, slot.e.Space)
		return true, nil
	})
}

// DeleteMedia removes a file from the Vault and its chunks from object
// storage. A delete the server could not take is retried after the next
// sync.
func (s *Syncer) DeleteMedia(ctx context.Context, m *MediaSession, id string) error {
	var objectID string
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		slot, ok := v.mediaByID(id)
		if !ok {
			return false, ErrMediaNotFound
		}
		if slot.e.Remote != nil {
			objectID = slot.e.Remote.ObjectID
		}
		v.removeMedia(slot)
		return true, nil
	})
	if err != nil || objectID == "" {
		return err
	}
	s.DeleteRemoteMedia(ctx, []string{objectID})
	return nil
}

func (v *Vault) removeMedia(slot mediaSlot) {
	spec, _ := ItemTypeByID(slot.typ)
	v.RemoveSecretTelemetry(spec.Category, slot.e.Name)
	v.LogItemEvent("DEL", spec, slot.e.Name, slot.e.Space)
	id := slot.e.ID
	list := v.itemSlice(spec)
	for i := 0; i < list.Len(); i++ {
		if elemString(list.Index(i), "ID") == id {
			list.Set(reflect.AppendSlice(list.Slice(0, i), list.Slice(i+1, list.Len())))
			return
		}
	}
}

// dropRemoteRefs forgets the object storage refs of files whose bytes are
// back inside the vault (after DownloadRemoteMedia).
func (v *Vault) dropRemoteRefs() {
	for _, m := range v.mediaSlots() {
		if len(m.e.Content) > 0 || m.e.Size == 0 {
			m.e.Remote = nil
		}
	}
}

// RemoteMediaIDs are the object ids a removed item or trash entry pointed
// at, for deleting them after a purge.
func RemoteMediaIDs(items []TrashedItem) []string {
	var out []string
	for _, t := range items {
		if spec, elem, ok := decodeTrashElem(t); ok && spec.Media {
			if r, ok := elem.FieldByName("Remote").Interface().(*MediaRef); ok && r != nil {
				out = append(out, r.ObjectID)
			}
		}
	}
	return out
}

// DeleteRemoteMedia deletes objects from object storage. Deletes that fail
// are kept in the sync block and retried after the next sync.
func (s *Syncer) DeleteRemoteMedia(ctx context.Context, ids []string) {
	var failed []string
	for _, id := range ids {
		if err := s.deleteRemoteMedia(ctx, id); err != nil && APIErrorCode(err) != "not_found" {
			failed = append(failed, id)
		}
	}
	if len(failed) > 0 {
		_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
			if v.Sync == nil {
				return false, nil
			}
			v.Sync.MediaDeletes = append(v.Sync.MediaDeletes, failed...)
			return true, nil
		})
	}
}

// flushMediaDeletes retries the deletes that failed earlier.
func (s *Syncer) flushMediaDeletes(ctx context.Context) {
	var ids []string
	_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if v.Sync == nil || len(v.Sync.MediaDeletes) == 0 {
			return false, nil
		}
		ids = v.Sync.MediaDeletes
		v.Sync.MediaDeletes = nil
		return true, nil
	})
	if len(ids) > 0 {
		s.DeleteRemoteMedia(ctx, ids)
	}
}

// UnlockMediaFile unlocks a file with its password until the session resets.
func (s *Syncer) UnlockMediaFile(m *MediaSession, id, password string) error {
	return s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		slot, ok := v.mediaByID(id)
		if !ok {
			return false, ErrMediaNotFound
		}
		if slot.e.Lock == nil {
			return false, nil
		}
		key, err := UnlockMediaKey(slot.e.Lock, password)
		if err != nil {
			return false, err
		}
		m.rememberKey(slot.e.Lock.FileRef, key)
		Wipe(key)
		return false, nil
	})
}

// SetMediaPassword sets, changes (password non-nil) or removes (nil) a
// file's own password. current is the file's password when it has one and
// was not unlocked in this session.
func (s *Syncer) SetMediaPassword(ctx context.Context, m *MediaSession, id string, password *string, current string) error {
	if password != nil && *password == "" {
		return fmt.Errorf("%w: the file password can't be empty", ErrItemInvalid)
	}
	remoteImage := false
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !m.GateOpen(v.MediaLock) {
			return false, ErrMediaLocked
		}
		slot, ok := v.mediaByID(id)
		if !ok {
			return false, ErrMediaNotFound
		}
		e := slot.e
		if e.Lock == nil && password == nil {
			return false, nil
		}
		key, err := m.fileKey(e)
		if errors.Is(err, ErrFileLocked) {
			if current == "" {
				return false, ErrFileLocked
			}
			key, err = UnlockMediaKey(e.Lock, current)
		}
		if err != nil {
			return false, err
		}
		inline := len(e.Content) > 0 || e.Remote == nil
		if e.Size == 0 && e.Lock == nil {
			e.Size = int64(len(e.Content))
		}
		if password != nil {
			fileRef := []byte(nil)
			switch {
			case e.Lock != nil:
				fileRef = e.Lock.FileRef
			case !inline:
				fileRef = e.Remote.FileRef
			default:
				key, fileRef = NewMediaKeys()
				if e.Content, err = EncryptMedia(key, fileRef, e.Content); err != nil {
					return false, err
				}
			}
			if e.Lock, err = LockMediaKey(*password, key, fileRef, v.MediaArgonParams()); err != nil {
				return false, err
			}
			if !inline {
				e.Remote.Key = nil
			}
			e.Thumb = nil
			m.rememberKey(fileRef, key)
		} else {
			if inline {
				if e.Content, err = DecryptMedia(key, e.Lock.FileRef, e.Content, e.Size); err != nil {
					return false, err
				}
				if slot.typ == "photo" && e.Size <= maxThumbSource {
					e.Thumb, _ = MakeThumbnail(e.Content)
				}
			} else {
				e.Remote.Key = append([]byte(nil), key...)
				remoteImage = slot.typ == "photo" && e.Size <= maxThumbSource
			}
			e.Lock = nil
		}
		spec, _ := ItemTypeByID(slot.typ)
		v.LogItemEvent("EDIT", spec, e.Name, e.Space)
		return true, nil
	})
	if err == nil && remoteImage {
		// The thumbnail came off with the password; make it again.
		if data, _, _, rerr := s.ReadMedia(ctx, m, id, 0, maxThumbSource); rerr == nil {
			if thumb, terr := MakeThumbnail(data); terr == nil {
				_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
					if slot, ok := v.mediaByID(id); ok && slot.e.Lock == nil {
						slot.e.Thumb = thumb
						return true, nil
					}
					return false, nil
				})
			}
		}
	}
	return err
}

// ---- moving bytes between the vault and object storage ----

// pendingInline is a file whose bytes are inline in a vault with an account.
type pendingInline struct {
	id      string
	content []byte
	lock    *FileLock
	size    int64
	old     string
}

// UploadInlineMedia moves files whose bytes are still inside the vault to
// object storage: files added before the account, or by an older pm. It
// returns how many it moved.
func (s *Syncer) UploadInlineMedia(ctx context.Context, progress MediaProgress) (int, error) {
	if progress == nil {
		progress = func(string, int, int) {}
	}
	var todo []pendingInline
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		if !v.Sync.Approved() {
			return false, nil
		}
		for _, m := range v.mediaSlots() {
			e := m.e
			if len(e.Content) == 0 {
				continue
			}
			p := pendingInline{id: e.ID, content: e.Content, lock: e.Lock, size: e.Size}
			if e.Lock == nil {
				p.size = int64(len(e.Content))
			}
			if e.Remote != nil {
				p.old = e.Remote.ObjectID
			}
			todo = append(todo, p)
		}
		return false, nil
	})
	if err != nil || len(todo) == 0 {
		return 0, err
	}
	moved := 0
	var stale []string
	var mu sync.Mutex
	var firstErr error
	uctx, cancel := context.WithCancel(ctx)
	defer cancel()

	progress("uploading", 0, len(todo))
	jobs := make(chan pendingInline, len(todo))
	for _, p := range todo {
		jobs <- p
	}
	close(jobs)

	workers := min(mediaInlineUploadWorkers, len(todo))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for p := range jobs {
				if uctx.Err() != nil {
					return
				}
				ref, err := s.uploadInline(uctx, p)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
				ok := false
				_ = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
					slot, found := v.mediaByID(p.id)
					if !found || len(slot.e.Content) != len(p.content) {
						return false, nil
					}
					e := slot.e
					e.Remote, e.Content, e.Size, ok = ref, nil, p.size, true
					if e.Mime == "" {
						e.Mime = MimeForFileName(e.FileName)
					}
					if e.AddedAt == "" {
						e.AddedAt = syncTimestamp(time.Now())
					}
					return true, nil
				})
				mu.Lock()
				if !ok {
					stale = append(stale, ref.ObjectID)
				} else {
					if p.old != "" {
						stale = append(stale, p.old)
					}
					moved++
					progress("uploading", moved, len(todo))
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(stale) > 0 {
		s.DeleteRemoteMedia(ctx, stale)
	}
	if firstErr != nil {
		return moved, firstErr
	}
	progress("uploading", len(todo), len(todo))
	return moved, nil
}

func (s *Syncer) uploadInline(ctx context.Context, p pendingInline) (*MediaRef, error) {
	sizes := MediaCipherSizes(p.size)
	n := len(sizes)
	if p.lock != nil {
		// Already in the chunk format: upload the chunks as they are.
		offs := make([]int64, n+1)
		for i, sz := range sizes {
			offs[i+1] = offs[i] + sz
		}
		if offs[n] != int64(len(p.content)) {
			return nil, ErrMediaCorrupt
		}
		id, err := s.uploadMedia(ctx, sizes, func(i int) ([]byte, error) { return p.content[offs[i]:offs[i+1]], nil }, nil)
		if err != nil {
			return nil, err
		}
		return &MediaRef{ObjectID: id, FileRef: p.lock.FileRef, Chunks: n, ChunkSizes: sizes}, nil
	}
	key, fileRef := NewMediaKeys()
	id, err := s.uploadMedia(ctx, sizes, func(i int) ([]byte, error) {
		end := min(int64(i+1)*MediaChunkSize, p.size)
		return SealMediaChunk(key, fileRef, i, i == n-1, p.content[int64(i)*MediaChunkSize:end])
	}, nil)
	if err != nil {
		return nil, err
	}
	return &MediaRef{ObjectID: id, FileRef: fileRef, Key: key, Chunks: n, ChunkSizes: sizes}, nil
}

// DownloadRemoteMedia brings every file in object storage back into the
// vault (deleting the account): plaintext for a file without a password,
// the chunk format for one with. It leaves the objects on the server.
func (s *Syncer) DownloadRemoteMedia(ctx context.Context, progress MediaProgress) error {
	if progress == nil {
		progress = func(string, int, int) {}
	}
	type remoteFile struct {
		id   string
		ref  MediaRef
		lock bool
		size int64
	}
	var todo []remoteFile
	err := s.host.UseVault(func(v *Vault, _ string) (bool, error) {
		for _, m := range v.mediaSlots() {
			if m.e.Remote != nil && len(m.e.Content) == 0 {
				todo = append(todo, remoteFile{m.e.ID, *m.e.Remote, m.e.Lock != nil, m.e.Size})
			}
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	for i, f := range todo {
		progress("downloading", i, len(todo))
		cts, err := s.fetchMediaChunks(ctx, nil, f.ref.ObjectID, 0, f.ref.Chunks-1, f.ref.Chunks)
		if err != nil {
			return err
		}
		var content []byte
		for j, ct := range cts {
			if f.lock {
				content = append(content, ct...)
				continue
			}
			p, err := OpenMediaChunk(f.ref.Key, f.ref.FileRef, j, j == len(cts)-1, ct)
			if err != nil {
				return err
			}
			content = append(content, p...)
		}
		if content == nil {
			content = []byte{}
		}
		err = s.host.UseVault(func(v *Vault, _ string) (bool, error) {
			slot, ok := v.mediaByID(f.id)
			if !ok {
				return false, nil
			}
			slot.e.Content = content
			return false, nil
		})
		if err != nil {
			return err
		}
	}
	progress("downloading", len(todo), len(todo))
	return nil
}
