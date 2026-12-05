package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// The Vault (photos, videos, audio) over the desktop RPC. The engine does the
// work (src/media.go); these handlers check the vault state and turn errors
// into RPC codes. Handlers that reach the engine through the syncer are
// long: the engine takes s.mu itself.

// mediaReadMax is the most media.read returns at once.
const mediaReadMax = 8 << 20

func init() {
	for name, m := range map[string]desktopMethod{
		"media.list":            {fn: hMediaList, long: true},
		"media.unlockGate":      {fn: hMediaUnlockGate},
		"media.lockGate":        {fn: hMediaLockGate},
		"media.setLock":         {fn: hMediaSetLock},
		"media.add":             {fn: hMediaAdd, long: true},
		"media.read":            {fn: hMediaRead, long: true},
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
	case errors.Is(err, src.ErrNotMedia):
		return rpcErr("invalid", "The Vault takes photos, videos and audio files.")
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
		"size": it.Size, "addedAt": ms(parseRFC3339(it.AddedAt)), "thumb": thumb,
		"locked": it.Locked, "remote": it.Remote, "space": space,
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
	if open {
		for _, it := range s.vault.MediaItems() {
			items = append(items, mediaItemView(it))
		}
	}
	s.mu.Unlock()
	var usage any
	if storage == "cloud" && open && approved {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if u, err := s.syncer.MediaUsage(ctx); err == nil {
			usage = map[string]any{"used": u.Used, "quota": u.Quota}
		}
		cancel()
	}
	return map[string]any{
		"items":   items,
		"storage": storage,
		"usage":   usage,
		"lock":    map[string]any{"mode": mode, "open": open},
	}, nil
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
		Path     string `json:"path"`
		Name     string `json:"name"`
		Mime     string `json:"mime"`
		Thumb    string `json:"thumb"`
		Password string `json:"password"`
		Space    string `json:"space"`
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	_, err := s.syncer.AddMedia(ctx, &s.media, in.Path, src.NewMedia{
		ID: id, Name: in.Name, Mime: in.Mime, Thumb: thumb, Password: in.Password, Space: normalizeSpaceParam(in.Space),
	}, func(phase string, done, total int) {
		s.emit("media.progress", map[string]any{"id": id, "phase": phase, "done": done, "total": total})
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
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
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
	return map[string]any{}, nil
}
