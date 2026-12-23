package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// The Vault (photos, videos, audio) over the desktop RPC. The engine does the
// work (src/media.go); these handlers check the vault state and turn errors
// into RPC codes. Handlers that reach the engine through the syncer are
// long: the engine takes s.mu itself.

// mediaReadMax is the most media.read returns at once.
const (
	mediaReadMax           = 8 << 20
	mediaListPrefetchCount = 8
	mediaPrefetchMaxIDs    = 16
)

func init() {
	for name, m := range map[string]desktopMethod{
		"media.list":            {fn: hMediaList, long: true},
		"media.unlockGate":      {fn: hMediaUnlockGate},
		"media.lockGate":        {fn: hMediaLockGate},
		"media.setLock":         {fn: hMediaSetLock},
		"media.add":             {fn: hMediaAdd, long: true},
		"media.read":            {fn: hMediaRead, long: true},
		"media.prefetch":        {fn: hMediaPrefetch, long: true},
		"media.unlockFile":      {fn: hMediaUnlockFile, long: true},
		"media.setFilePassword": {fn: hMediaSetFilePassword, long: true},
		"media.rename":          {fn: hMediaRename, long: true},
		"media.delete":          {fn: hMediaDelete, long: true},
		"media.export":          {fn: hMediaExport, long: true},
	} {
		desktopMethods[name] = m
	}
}

// mediaRPCError turns an engine error into the RPC error the app shows.
func mediaRPCError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, src.ErrMediaLocked):
		return rpcErr("media_locked", "The Vault is locked. Unlock it to see your files.")
	case errors.Is(err, src.ErrFileLocked):
		return rpcErr("file_locked", "This file has its own password. Enter it to open the file.")
	case errors.Is(err, src.ErrFilePassword):
		return rpcErr("wrong_password", "That file password is not correct.")
	case errors.Is(err, src.ErrMediaNotFound):
		return rpcErr("not_found", "That file is no longer in the Vault.")
	case errors.Is(err, src.ErrMediaCorrupt):
		return rpcErr("media_damaged", "This file is damaged or was changed, so APM can't open it.")
	case errors.Is(err, src.ErrItemExists):
		return rpcErr("exists", "A file with that name is already in the Vault.")
	case errors.Is(err, src.ErrItemInvalid):
		return rpcErr("invalid", strings.TrimPrefix(err.Error(), src.ErrItemInvalid.Error()+": "))
	case errors.Is(err, os.ErrNotExist):
		return rpcErr("not_found", "That file doesn't exist.")
	case errors.Is(err, os.ErrPermission):
		return rpcErr("invalid", "APM can't read or write that file.")
	}
	var ae *src.APIError
	if errors.As(err, &ae) || isOfflineError(err) || errors.Is(err, src.ErrSyncPending) || errors.Is(err, src.ErrSyncNotSignedIn) || errors.Is(err, src.ErrSyncLocked) {
		return syncRPCError(err)
	}
	return rpcErr("media_failed", sentence(err.Error()))
}

func mediaItemView(it src.MediaItem) map[string]any {
	var thumb any
	if len(it.Thumb) > 0 {
		thumb = "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(it.Thumb)
	}
	space := it.Space
	if space == "" {
		space = "default"
	}
	return map[string]any{
		"id": it.ID, "type": it.Type, "name": it.Name, "fileName": it.FileName, "mime": it.Mime,
		"size": it.Size, "duration": it.Duration, "addedAt": ms(parseRFC3339(it.AddedAt)), "thumb": thumb,
		"locked": it.Locked, "remote": it.Remote, "space": space, "tags": it.Tags, "expiry": it.Expiry,
	}
}

func parseRFC3339(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// mediaChanged pushes a Vault change to the other devices soon and tells the
// app. Call it without s.mu.
func (s *desktopServer) mediaChanged() {
	s.mu.Lock()
	if s.unlocked() {
		s.syncKick()
	}
	s.mu.Unlock()
	s.emit("media.changed", map[string]any{})
}

// deleteRemoteMediaLater deletes purged files' objects in the background
// (the caller holds s.mu; the engine needs it).
func (s *desktopServer) deleteRemoteMediaLater(ids []string) {
	if len(ids) == 0 || s.syncer == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s.syncer.DeleteRemoteMedia(ctx, ids)
	}()
}

func hMediaList(s *desktopServer, p json.RawMessage) (any, error) {
	s.mu.Lock()
	if err := s.requireUnlocked(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	mode := s.vault.MediaLock.LockMode()
	open := s.media.GateOpen(s.vault.MediaLock)
	storage := "local"
	if s.vault.MediaRemote() {
		storage = "cloud"
	}
	approved := s.vault.Sync.Approved()
	items := []map[string]any{}
	var prefetchIDs []string
	if open {
		for _, it := range s.vault.MediaItems() {
			items = append(items, mediaItemView(it))
			if storage == "cloud" && approved && it.Remote && !it.Locked && it.Type == "photo" && len(prefetchIDs) < mediaListPrefetchCount {
				prefetchIDs = append(prefetchIDs, it.ID)
			}
		}
	}
	s.mu.Unlock()
	var usage any
	if storage == "cloud" && open && approved {
		if u, _, ok := s.media.CachedUsage(); ok {
			usage = map[string]any{"used": u.Used, "quota": u.Quota}
		}
		// Refresh usage and warm the RAM cache for visible photos without
		// blocking the gallery from rendering.
		go s.refreshMediaUsageAsync()
		if len(prefetchIDs) > 0 {
			go func(ids []string) {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				defer cancel()
				s.syncer.PrefetchMedia(ctx, &s.media, ids)
			}(prefetchIDs)
		}
	}
	return map[string]any{
		"items":   items,
		"storage": storage,
		"usage":   usage,
		"lock":    map[string]any{"mode": mode, "open": open},
	}, nil
}

func (s *desktopServer) refreshMediaUsageAsync() {
	gen := s.media.Generation()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u, err := s.syncer.MediaUsage(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	ok := s.unlocked() && s.vault.MediaRemote() && s.media.GateOpen(s.vault.MediaLock)
	s.mu.Unlock()
	if !ok {
		return
	}
	if s.media.SetUsage(gen, u) {
		s.emit("media.usage", map[string]any{"used": u.Used, "quota": u.Quota})
	}
}

func hMediaPrefetch(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	if len(in.IDs) > mediaPrefetchMaxIDs {
		in.IDs = in.IDs[:mediaPrefetchMaxIDs]
	}
	if len(in.IDs) > 0 {
		ids := append([]string(nil), in.IDs...)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			s.syncer.PrefetchMedia(ctx, &s.media, ids)
		}()
	}
	return map[string]any{"ok": true}, nil
}

func hMediaUnlockGate(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Password  string `json:"password"`
		Biometric bool   `json:"biometric"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	lock := s.vault.MediaLock
	ok := false
	switch lock.LockMode() {
	case src.MediaLockNone:
		ok = true
	case src.MediaLockMaster:
		// The app runs Touch ID itself first, like its Touch ID unlock.
		ok = in.Biometric || (in.Password != "" && subtle.ConstantTimeCompare([]byte(in.Password), []byte(s.password)) == 1)
	case src.MediaLockPassword:
		ok = lock.CheckPassword(in.Password)
	}
	if !ok {
		return nil, rpcErr("wrong_password", "That password is not correct.")
	}
	s.media.SetGate(true)
	return map[string]any{"open": true}, nil
}

func hMediaLockGate(s *desktopServer, p json.RawMessage) (any, error) {
	s.media.SetGate(false)
	return map[string]any{}, nil
}

func hMediaSetLock(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		Mode     string `json:"mode"`
		Password string `json:"password"`
		Current  string `json:"current"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireWritable(); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(in.Current), []byte(s.password)) != 1 {
		return nil, rpcErr("wrong_password", "Enter your master password to change the Vault lock.")
	}
	lock, err := src.NewMediaLock(in.Mode, in.Password, s.vault.MediaArgonParams())
	if err != nil {
		return nil, rpcErr("invalid", sentence(err.Error()))
	}
	if lock.Mode == src.MediaLockNone && s.vault.MediaLock == nil {
		return map[string]any{}, nil
	}
	s.vault.MediaLock = lock
	if err := s.save("Changed the Vault lock to " + lock.Mode); err != nil {
		return nil, err
	}
	s.media.SetGate(true)
	src.LogAction("MEDIA_LOCK_CHANGED", "Vault lock set to "+lock.Mode)
	s.emit("media.changed", map[string]any{})
	return map[string]any{}, nil
}

func hMediaAdd(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID       string  `json:"id"`
		Path     string  `json:"path"`
		Name     string  `json:"name"`
		Mime     string  `json:"mime"`
		Thumb    string  `json:"thumb"`
		Duration float64 `json:"duration"`
		Password string  `json:"password"`
		Space    string  `json:"space"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, rpcErr("invalid", "Choose a file to add.")
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	var thumb []byte
	if in.Thumb != "" {
		raw := in.Thumb
		if i := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && i > 0 {
			raw = raw[i+1:]
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(b) > 96<<10 {
			return nil, rpcErr("invalid", "The thumbnail must be a base64 image of 96 KB or less.")
		}
		thumb = b
	}
	id := src.NewItemID()
	progressID := strings.TrimSpace(in.ID)
	if progressID == "" {
		progressID = id
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	_, err := s.syncer.AddMedia(ctx, &s.media, in.Path, src.NewMedia{
		ID: id, Name: in.Name, Mime: in.Mime, Thumb: thumb, Duration: in.Duration, Password: in.Password, Space: normalizeSpaceParam(in.Space),
	}, func(phase string, done, total int) {
		s.emit("media.progress", map[string]any{"id": progressID, "phase": phase, "done": done, "total": total})
	})
	if err != nil {
		return nil, mediaRPCError(err)
	}
	src.LogAction("MEDIA_ADDED", "Added a file to the Vault")
	s.mediaChanged()
	return map[string]any{"id": id}, nil
}

func hMediaRead(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID     string `json:"id"`
		Offset int64  `json:"offset"`
		Length int64  `json:"length"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if in.Length <= 0 || in.Length > mediaReadMax {
		in.Length = mediaReadMax
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	data, total, mime, err := s.syncer.ReadMedia(ctx, &s.media, in.ID, in.Offset, in.Length)
	if err != nil {
		return nil, mediaRPCError(err)
	}
	return map[string]any{"data": base64.StdEncoding.EncodeToString(data), "total": total, "mime": mime}, nil
}

func hMediaUnlockFile(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID       string `json:"id"`
		Password string `json:"password"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.syncer.UnlockMediaFile(&s.media, in.ID, in.Password); err != nil {
		return nil, mediaRPCError(err)
	}
	return map[string]any{}, nil
}

func hMediaSetFilePassword(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID       string  `json:"id"`
		Password *string `json:"password"`
		Current  string  `json:"current"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.syncer.SetMediaPassword(ctx, &s.media, in.ID, in.Password, in.Current); err != nil {
		return nil, mediaRPCError(err)
	}
	s.mediaChanged()
	return map[string]any{}, nil
}

func hMediaRename(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	if err := s.syncer.RenameMedia(&s.media, in.ID, in.Name); err != nil {
		return nil, mediaRPCError(err)
	}
	s.mediaChanged()
	return map[string]any{}, nil
}

func hMediaDelete(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.syncer.DeleteMedia(ctx, &s.media, in.ID); err != nil {
		return nil, mediaRPCError(err)
	}
	src.LogAction("MEDIA_DELETED", "Deleted a file from the Vault")
	s.mediaChanged()
	return map[string]any{}, nil
}

func hMediaExport(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID   string `json:"id"`
		Path string `json:"path"`
		// Dir saves the file under its own name in a folder and never replaces
		// a file that is there: the app exports several files this way.
		Dir string `json:"dir"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if in.Dir != "" {
		name, err := s.mediaFileName(in.ID)
		if err != nil {
			return nil, err
		}
		in.Path = freePath(in.Dir, name)
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, rpcErr("invalid", "Choose where to save the file.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := s.syncer.ExportMedia(ctx, &s.media, in.ID, in.Path); err != nil {
		return nil, mediaRPCError(err)
	}
	src.LogAction("MEDIA_EXPORTED", "Saved a Vault file to disk")
	return map[string]any{"path": in.Path}, nil
}

func (s *desktopServer) mediaFileName(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlocked(); err != nil {
		return "", err
	}
	it, ok := s.vault.MediaItem(id)
	if !ok {
		return "", mediaRPCError(src.ErrMediaNotFound)
	}
	if it.FileName == "" {
		return it.Name, nil
	}
	return it.FileName, nil
}

// freePath is a path for name in dir that no file has yet: "a.jpg", then
// "a (2).jpg".
func freePath(dir, name string) string {
	name = filepath.Base(name)
	ext := filepath.Ext(name)
	path := filepath.Join(dir, name)
	for n := 2; ; n++ {
		if _, err := os.Lstat(path); err != nil {
			return path
		}
		path = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), n, ext))
	}
}
