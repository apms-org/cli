package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	src "github.com/aaravmaloo/apm/src"
	"github.com/aaravmaloo/apm/src/touchid"

	"github.com/fatih/color"
	"github.com/fsnotify/fsnotify"
	"github.com/spf13/cobra"
)

type rpcError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

func rpcErr(code, message string) *rpcError {
	return &rpcError{Code: code, Message: message}
}

func rpcErrData(code, message string, data map[string]any) *rpcError {
	return &rpcError{Code: code, Message: message, Data: data}
}

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type desktopHandler func(s *desktopServer, p json.RawMessage) (any, error)

type desktopMethod struct {
	fn   desktopHandler
	long bool
}

type recoverState struct {
	data          []byte
	info          src.RecoveryData
	emailOK       bool
	email         string
	codeHash      [32]byte
	codeSent      time.Time
	codeAttempts  int
	codeVerified  bool
	keyAttempts   int
	dek           []byte
	via           string
	secondOK      bool
	usedCodeIndex int
}

type emailSetupState struct {
	email    string
	codeHash [32]byte
	sent     time.Time
	attempts int
}

type frameQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	queue  [][]byte
	w      io.Writer
	active bool
}

func newFrameQueue(w io.Writer) *frameQueue {
	q := &frameQueue{w: w}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

func (q *frameQueue) push(b []byte) {
	q.mu.Lock()
	q.queue = append(q.queue, b)
	q.mu.Unlock()
	q.cond.Broadcast()
}

func (q *frameQueue) run() {
	for {
		q.mu.Lock()
		for len(q.queue) == 0 {
			q.cond.Wait()
		}
		next := q.queue[0]
		q.queue = q.queue[1:]
		q.active = true
		q.mu.Unlock()
		_, _ = q.w.Write(next)
		q.mu.Lock()
		q.active = false
		q.mu.Unlock()
		q.cond.Broadcast()
	}
}

func (q *frameQueue) flush(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		q.mu.Lock()
		done := len(q.queue) == 0 && !q.active
		q.mu.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type desktopServer struct {
	mu            sync.Mutex
	frames        *frameQueue
	vaultPath     string
	password      string
	vault         *src.Vault
	readonlyUntil time.Time
	lastWriteHash string
	unlockSource  string
	rec           *recoverState
	emailSetup    *emailSetupState
	knownTx       map[string]bool
	touchAvail    int
	touchConf     int
	touchMu       sync.Mutex
	touchSeq      int64
	touchWait     map[int64]chan touchReply
	watchTimer    *time.Timer
	bridge        *desktopBridge
	sink          func(event string, data any)
	icons         *iconService
	transfers     map[string]*pendingTransfer
	syncer        *src.Syncer
	syncRun       syncRunState
	// media is the Vault's gate, unlocked file keys and chunk cache.
	media src.MediaSession
	// passkeyCancel stops the recovery passkey ceremony in progress.
	passkeyCancel context.CancelFunc
}

func newDesktopCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "desktop",
		Short:  "Run the APM desktop backend over stdio",
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			protocolOut := os.Stdout
			os.Stdout = os.Stderr
			color.Output = os.Stderr
			color.Error = os.Stderr
			if err := runDesktopServer(protocolOut, os.Stdin); err != nil {
				fmt.Fprintf(os.Stderr, "desktop backend stopped: %v\n", err)
				os.Exit(1)
			}
		},
	}
}

func newDesktopServer(out io.Writer) *desktopServer {
	// The server resolves the offline copy itself (storagePath). Given the copy
	// as its vault, it would treat it as vault.dat and delete it on sync.
	vaultPath = homeVault()
	abs, err := filepath.Abs(vaultPath)
	if err == nil {
		vaultPath = filepath.Clean(abs)
	}
	if strings.TrimSpace(os.Getenv("APM_STATE_DIR")) == "" {
		_ = os.Setenv("APM_STATE_DIR", filepath.Dir(vaultPath))
	}
	_ = os.MkdirAll(filepath.Dir(vaultPath), 0700)
	_ = os.Chdir(filepath.Dir(vaultPath))

	s := &desktopServer{
		vaultPath:  vaultPath,
		knownTx:    map[string]bool{},
		touchAvail: -1,
		touchConf:  -1,
		touchWait:  map[int64]chan touchReply{},

		unlockSource: src.UnlockSourceDesktop,
	}
	if out != nil {
		s.frames = newFrameQueue(out)
	}
	s.bridge = newDesktopBridge(s)
	s.syncer = newDesktopSyncer(s)
	s.icons = newIconService(iconCacheDir(), nil, func(hosts []string) {
		s.emit("icons.updated", map[string]any{"hosts": hosts})
	})
	return s
}

func runDesktopServer(out io.Writer, in io.Reader) error {
	s := newDesktopServer(out)
	if onMobile() {
		s.setupAndroid()
	} else {
		_ = s.bridge.start()
		go s.pollMCP()
	}
	s.startWatcher()

	reader := bufio.NewReaderSize(in, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			s.dispatch(line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.shutdown()
				s.frames.flush(5 * time.Second)
				return nil
			}
			return err
		}
	}
}

func (s *desktopServer) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropKey()
	if s.bridge != nil {
		s.bridge.stop()
	}
}

func (s *desktopServer) dispatch(line []byte) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.writeFrame(map[string]any{"id": nil, "error": rpcErr("invalid", "Malformed request.")})
		return
	}
	m, ok := desktopMethods[req.Method]
	if !ok {
		s.respond(req.ID, nil, rpcErr("unsupported", "Unknown method "+req.Method+"."))
		return
	}
	run := func() {
		defer func() {
			if r := recover(); r != nil {
				s.respond(req.ID, nil, rpcErr("internal", fmt.Sprintf("Internal error: %v", r)))
			}
		}()
		if m.long {
			res, err := m.fn(s, req.Params)
			s.respond(req.ID, res, err)
			return
		}
		s.mu.Lock()
		res, err := func() (any, error) {
			defer s.mu.Unlock()
			return m.fn(s, req.Params)
		}()
		s.respond(req.ID, res, err)
	}
	if m.long {
		go run()
	} else {
		run()
	}
}

func (s *desktopServer) respond(id json.RawMessage, result any, err error) {
	frame := map[string]any{"id": id}
	if len(id) == 0 {
		frame["id"] = nil
	}
	if err != nil {
		var re *rpcError
		if !errors.As(err, &re) {
			re = mapGoError(err)
		}
		if onMobile() {
			re = &rpcError{Code: re.Code, Message: mobileMessage(re.Message), Data: re.Data}
		}
		frame["error"] = re
	} else {
		if result == nil {
			result = map[string]any{"ok": true}
		}
		frame["result"] = result
	}
	s.writeFrame(frame)
}

func mapGoError(err error) *rpcError {
	switch {
	case errors.Is(err, src.ErrVaultNewer):
		return errVaultNewer()
	case errors.Is(err, src.ErrItemExists):
		return rpcErr("exists", err.Error())
	case errors.Is(err, src.ErrItemNotFound):
		return rpcErr("not_found", err.Error())
	case errors.Is(err, src.ErrItemInvalid):
		return rpcErr("invalid", strings.TrimPrefix(err.Error(), src.ErrItemInvalid.Error()+": "))
	case errors.Is(err, os.ErrNotExist):
		return rpcErr("not_found", err.Error())
	}
	return rpcErr("internal", err.Error())
}

func (s *desktopServer) writeFrame(frame any) {
	if s.frames == nil {
		return
	}
	data, err := json.Marshal(frame)
	if err != nil {
		data, _ = json.Marshal(map[string]any{"event": "backend.error", "data": map[string]any{"message": err.Error()}})
	}
	s.frames.push(append(data, '\n'))
}

func (s *desktopServer) emit(event string, data any) {
	if s.sink != nil {
		s.sink(event, data)
		return
	}
	s.writeFrame(map[string]any{"event": event, "data": data})
}

func decodeParams(p json.RawMessage, v any) error {
	if len(p) == 0 || string(p) == "null" {
		return nil
	}
	if err := json.Unmarshal(p, v); err != nil {
		return rpcErr("invalid", "Invalid parameters: "+err.Error())
	}
	return nil
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *desktopServer) unlocked() bool {
	return s.vault != nil && s.password != ""
}

// vaultNewer reports whether the unlocked vault was written by a newer engine.
// Such a vault stays read-only until APM is updated.
func (s *desktopServer) vaultNewer() bool {
	return s.vault != nil && s.vault.IsNewerFormat()
}

// errVaultNewer is what every mutating RPC returns for a vault from a newer pm.
func errVaultNewer() *rpcError {
	return rpcErr("vault_newer", "This vault was updated by a newer pm. Update APM to edit it.")
}

// formatView reports the vault's format revision against this engine's.
func (s *desktopServer) formatView(res map[string]any) {
	rev := 0
	if s.vault != nil {
		rev = s.vault.FormatRevision
	}
	res["newerFormat"] = s.vaultNewer()
	res["formatRevision"] = rev
	res["engineRevision"] = src.VaultFormatRevision
}

func (s *desktopServer) isReadonly() bool {
	if s.vaultNewer() {
		return true
	}
	if s.readonlyUntil.IsZero() {
		return false
	}
	if time.Now().After(s.readonlyUntil) {
		s.readonlyUntil = time.Time{}
		return false
	}
	return true
}

func (s *desktopServer) requireUnlocked() error {
	if !s.unlocked() {
		return rpcErr("locked", "The vault is locked.")
	}
	return nil
}

func (s *desktopServer) requireWritable() error {
	if err := s.requireUnlocked(); err != nil {
		return err
	}
	if s.vaultNewer() {
		return errVaultNewer()
	}
	if s.isReadonly() {
		return rpcErr("readonly", "This session is read-only.")
	}
	return nil
}

func (s *desktopServer) desktop() *src.DesktopState {
	if s.vault.Desktop == nil {
		s.vault.Desktop = &src.DesktopState{}
	}
	return s.vault.Desktop
}

func (s *desktopServer) dropKey() {
	if s.syncer != nil {
		s.syncer.Stop()
	}
	s.media.Reset()
	s.vault = nil
	s.password = ""
	s.readonlyUntil = time.Time{}
	s.transfers = nil
	s.emailSetup = nil
}

func (s *desktopServer) isCloudOnly() bool {
	return s.vault != nil && s.vault.Sync != nil && s.vault.Sync.CloudOnly
}

// storagePath is the file the vault lives in: vault.dat, or the offline copy
// (cloud-cache.dat) on a cloud-only device.
func (s *desktopServer) storagePath() string {
	return src.ResolveVaultPath(s.vaultPath)
}

// cloudConverted reports whether this cloud-only device has switched from
// vault.dat to cloud.json and the offline copy.
func (s *desktopServer) cloudConverted() bool {
	return s.isCloudOnly() && src.HasCloudPointer(s.vaultPath) && !src.VaultExists(s.vaultPath)
}

func (s *desktopServer) writeVault(data []byte, recordCommit bool, note string) error {
	if len(data) == 0 {
		return errors.New("refusing to write an empty vault")
	}
	// During account.signInNew the vault is only in memory (see
	// desktop_sync.go); nothing but its own final write may touch disk.
	if s.syncRun.signInNew != nil && !s.syncRun.finishing {
		return rpcErr("busy", "Signing in to APM Sync. Try again when it finishes.")
	}
	// While signing out of a cloud-only account nothing is written: the
	// device keeps no copy.
	if s.syncRun.droppingCloud {
		return nil
	}
	hash := sha256Hex(data)
	s.lastWriteHash = hash
	// A cloud-only device keeps its offline copy instead of vault.dat.
	if s.cloudConverted() {
		return src.WriteCloudCache(s.vaultPath, data)
	}
	if recordCommit {
		if err := src.SaveVault(s.vaultPath, data); err != nil {
			return err
		}
		if note != "" {
			if head, err := src.GetLGitHead(); err == nil && head != nil && head.DataHash == hash {
				_ = src.SetLGitNote(head.ID, note)
			}
		}
		return nil
	}
	return os.WriteFile(s.vaultPath, data, 0600)
}

func (s *desktopServer) save(note string) error {
	data, err := src.EncryptVault(s.vault, s.password)
	if err != nil {
		return err
	}
	if err := s.writeVault(data, true, note); err != nil {
		return err
	}
	s.syncKick()
	return nil
}

func (s *desktopServer) saveQuiet() error {
	data, err := src.EncryptVault(s.vault, s.password)
	if err != nil {
		return err
	}
	if err := s.writeVault(data, false, ""); err != nil {
		return err
	}
	s.syncKick()
	return nil
}

func (s *desktopServer) withSnapshot(result map[string]any) map[string]any {
	if result == nil {
		result = map[string]any{}
	}
	if _, ok := result["ok"]; !ok {
		result["ok"] = true
	}
	result["snapshot"] = s.snapshot()
	return result
}

func (s *desktopServer) reloadFromDisk() error {
	data, err := os.ReadFile(s.storagePath())
	if err != nil {
		return err
	}
	s.lastWriteHash = sha256Hex(data)
	v, err := src.DecryptVault(data, s.password, 1)
	if err != nil {
		s.dropKey()
		s.emit("vault.locked", map[string]any{"reason": "The restored vault uses a different master password. Unlock it again."})
		return rpcErr("locked", "The restored vault uses a different master password. Unlock it again.")
	}
	s.vault = v
	return nil
}

func (s *desktopServer) touchIDDisabled() bool {
	return strings.TrimSpace(os.Getenv("APM_DESKTOP_NO_TOUCHID")) != ""
}

func (s *desktopServer) touchIDAvailable() bool {
	if onMobile() {
		return !s.touchIDDisabled() && androidBiometricAvailable()
	}
	if s.touchIDDisabled() || runtime.GOOS != "darwin" {
		return false
	}
	if s.touchAvail < 0 {
		if touchid.IsAvailable() {
			s.touchAvail = 1
		} else {
			s.touchAvail = 0
		}
	}
	return s.touchAvail == 1
}

func (s *desktopServer) touchIDConfigured() bool {
	if onMobile() {
		return s.touchIDAvailable() && androidBiometricConfigured()
	}
	if s.touchIDDisabled() || runtime.GOOS != "darwin" {
		return false
	}
	if s.touchConf < 0 {
		if touchid.IsConfigured() {
			s.touchConf = 1
		} else {
			s.touchConf = 0
		}
	}
	return s.touchConf == 1
}

// touchPromptTimeout bounds how long pm waits for the app to answer a
// touchid.prompt. The lock screen keeps Touch ID armed while it has focus, so
// this is long.
const touchPromptTimeout = 30 * time.Minute

type touchReply struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Secret  string `json:"secret,omitempty"`
}

// touchIDByApp reports whether the desktop app checks fingerprints itself.
// The app sets APM_DESKTOP_TOUCHID=app; anything else (pm desktop on its own,
// the web bridge) uses osascript the way the CLI does.
func touchIDByApp() bool {
	return onMobile() || os.Getenv("APM_DESKTOP_TOUCHID") == "app"
}

// verifyTouchID asks for a fingerprint. Under the desktop app pm emits
// touchid.prompt and waits for touchid.reply, so macOS attributes the check to
// APM rather than osascript. inline asks the app to run it in the lock screen
// itself, with no system dialog. Callers must not hold s.mu.
func (s *desktopServer) verifyTouchID(reason string, inline bool) error {
	_, err := s.promptTouchID(reason, inline, false)
	return err
}

// promptTouchID runs verifyTouchID. On Android, wantSecret asks the app to
// decrypt the master password with the same fingerprint check and return it.
func (s *desktopServer) promptTouchID(reason string, inline, wantSecret bool) (string, error) {
	if !touchIDByApp() {
		if err := touchid.Authenticate(reason); err != nil {
			if errors.Is(err, touchid.ErrAuthFailed) {
				return "", rpcErr("touchid_failed", "Touch ID was cancelled or did not match.")
			}
			return "", rpcErr("touchid_failed", "Touch ID failed: "+err.Error())
		}
		return "", nil
	}
	ch := make(chan touchReply, 1)
	s.touchMu.Lock()
	s.touchSeq++
	id := s.touchSeq
	s.touchWait[id] = ch
	s.touchMu.Unlock()
	defer func() {
		s.touchMu.Lock()
		delete(s.touchWait, id)
		s.touchMu.Unlock()
	}()
	s.emit("touchid.prompt", map[string]any{"id": id, "reason": reason, "inline": inline, "secret": wantSecret})
	var r touchReply
	select {
	case r = <-ch:
	case <-time.After(touchPromptTimeout):
		s.emit("touchid.cancel", map[string]any{"id": id})
		r = touchReply{Code: "cancelled"}
	}
	if r.OK {
		return r.Secret, nil
	}
	if onMobile() {
		return "", biometricReplyErr(r)
	}
	switch r.Code {
	case "cancelled":
		return "", rpcErr("touchid_cancelled", "Touch ID was cancelled.")
	case "lockout":
		return "", rpcErr("touchid_locked", "Touch ID is locked after too many tries. Unlock with your master password.")
	case "unavailable":
		return "", rpcErr("touchid_unavailable", "Touch ID is not available on this Mac.")
	}
	return "", rpcErr("touchid_failed", "Touch ID did not recognise that fingerprint.")
}

// hTouchIDReply answers a pending touchid.prompt. Electron's main process sends
// it and refuses to forward it from the renderer.
func hTouchIDReply(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		ID int64 `json:"id"`
		touchReply
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	s.touchMu.Lock()
	ch := s.touchWait[in.ID]
	delete(s.touchWait, in.ID)
	s.touchMu.Unlock()
	if ch != nil {
		ch <- in.touchReply
	}
	return map[string]any{"ok": true}, nil
}

func (s *desktopServer) startWatcher() {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return
	}
	if err := w.Add(filepath.Dir(s.vaultPath)); err != nil {
		w.Close()
		return
	}
	go func() {
		for {
			select {
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if name := filepath.Clean(ev.Name); name != s.vaultPath && name != src.CloudCachePath(s.vaultPath) {
					continue
				}
				s.mu.Lock()
				if s.watchTimer != nil {
					s.watchTimer.Stop()
				}
				s.watchTimer = time.AfterFunc(300*time.Millisecond, s.onVaultFileChanged)
				s.mu.Unlock()
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
			}
		}
	}()
}

func (s *desktopServer) onVaultFileChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked() {
		return
	}
	data, err := os.ReadFile(s.storagePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !s.isCloudOnly() {
			s.dropKey()
			s.emit("vault.locked", map[string]any{"reason": "The vault file was removed."})
		}
		return
	}
	hash := sha256Hex(data)
	if hash == s.lastWriteHash {
		return
	}
	v, err := src.DecryptVault(data, s.password, 1)
	if err != nil {
		s.dropKey()
		s.emit("vault.locked", map[string]any{"reason": "The vault was re-encrypted with a different master password."})
		return
	}
	s.lastWriteHash = hash
	// pm records each save in the vault's local history, and the app and MCP
	// log what they change. A change with neither came from somewhere else.
	// The event is saved with the next write.
	head, _ := src.GetLGitHead()
	if (head == nil || head.DataHash != hash) && !src.RecentAuditActivity(time.Now(), time.Minute) {
		src.RecordExternalModification(v, "")
	}
	s.vault = v
	s.emit("vault.changed", map[string]any{"snapshot": s.snapshot()})
}

// pollMCP announces new MCP requests and their outcomes whether or not the
// vault is unlocked, so the approval prompt can show over every window. While
// the vault is unlocked and writable it also applies approved requests that
// nobody has claimed, such as ones approved while it was locked.
func (s *desktopServer) pollMCP() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		s.pollMCPOnce()
		s.mu.Unlock()
	}
}

func (s *desktopServer) pollMCPOnce() {
	txs, err := src.ListMCPTransactions(0)
	if err != nil {
		return
	}
	byID := make(map[string]src.MCPTransaction, len(txs))
	for _, tx := range txs {
		byID[tx.ID] = tx
	}
	for id := range s.knownTx {
		tx, ok := byID[id]
		if ok && tx.Status == src.MCPTxPending {
			continue
		}
		status := "expired"
		if ok {
			status = tx.Status
			if status == src.MCPTxApplying {
				status = src.MCPTxApproved
			}
		}
		delete(s.knownTx, id)
		s.emit("mcp.resolved", map[string]any{"id": id, "status": status})
	}
	// Oldest first, so the prompt queue keeps the order requests arrived in.
	for i := len(txs) - 1; i >= 0; i-- {
		tx := txs[i]
		if tx.Status != src.MCPTxPending || s.knownTx[tx.ID] {
			continue
		}
		s.knownTx[tx.ID] = true
		s.emit("mcp.pending", map[string]any{"tx": mcpTxView(tx)})
	}
	// Allowing an assistant needs no vault, so it is completed even while
	// locked, for example when pm mcp serve stopped before the answer came.
	for i := len(txs) - 1; i >= 0; i-- {
		tx := txs[i]
		if tx.Tool == src.MCPConnectTool && tx.Status == src.MCPTxApproved && tx.ClaimedBy == "" {
			_, _, _ = src.CompleteMCPConnect(tx.ID, "desktop")
		}
	}
	if s.requireWritable() != nil {
		return
	}
	for i := len(txs) - 1; i >= 0; i-- {
		tx := txs[i]
		// Only changes are applied here. A connect request is completed above;
		// a read request is closed by the pm mcp serve waiting on it, or expires.
		if !src.IsMCPWriteTool(tx.Tool) || tx.Status != src.MCPTxApproved || tx.ClaimedBy != "" {
			continue
		}
		claimed, ok, err := src.ClaimMCPTransaction(tx.ID, "desktop")
		if err != nil || !ok {
			continue
		}
		if _, err := s.applyMCPTx(claimed); err == nil {
			s.emit("vault.changed", map[string]any{"snapshot": s.snapshot()})
		}
	}
}

// markKnownTx treats requests already pending as announced, for front ends
// that list them on their own instead of waiting for mcp.pending.
func (s *desktopServer) markKnownTx() {
	txs, err := src.ListMCPTransactions(0)
	if err != nil {
		return
	}
	for _, tx := range txs {
		if tx.Status == src.MCPTxPending {
			s.knownTx[tx.ID] = true
		}
	}
}

var defaultDesktopSettings = map[string]any{
	"sessionTimeout": "60",
	"inactivity":     "15",
	"lockOnSleep":    true,
	"copyOnClick":    true,
	"confirmDelete":  true,
	"showTypeIcons":  true,
	"openOnLaunch":   "all",
	"siteIcons":      "on",
}

func displayCipher(c string) string {
	if src.NormalizeCipherName(c) == src.CipherXChaCha20Poly1305 {
		return "XChaCha20-Poly1305"
	}
	return "AES-256-GCM"
}

func displayKDF(k string) string {
	if strings.EqualFold(k, "pbkdf2") {
		return "PBKDF2"
	}
	return "Argon2id"
}

func builtinProfileName(p src.CryptoProfile) string {
	for _, name := range []string{"standard", "hardened", "paranoid", "legacy"} {
		b := src.Profiles[name]
		if strings.EqualFold(b.KDF, p.KDF) && b.Time == p.Time && b.Memory == p.Memory && b.Parallelism == p.Parallelism && b.SaltLen == p.SaltLen {
			return name
		}
	}
	return "custom"
}

func profileView(p src.CryptoProfile) map[string]any {
	return map[string]any{
		"name":    builtinProfileName(p),
		"kdf":     displayKDF(p.KDF),
		"time":    p.Time,
		"memory":  p.Memory / 1024,
		"threads": p.Parallelism,
		"cipher":  displayCipher(p.Cipher),
	}
}

func customView(p src.CryptoProfile) map[string]any {
	return map[string]any{
		"name":     "Custom",
		"kdf":      displayKDF(p.KDF),
		"time":     p.Time,
		"memory":   p.Memory / 1024,
		"threads":  p.Parallelism,
		"saltLen":  p.SaltLen,
		"nonceLen": p.NonceLen,
		"cipher":   displayCipher(p.Cipher),
	}
}

type customProfileParams struct {
	Name     string `json:"name"`
	KDF      string `json:"kdf"`
	Time     uint32 `json:"time"`
	Memory   uint32 `json:"memory"`
	Threads  uint8  `json:"threads"`
	SaltLen  int    `json:"saltLen"`
	NonceLen int    `json:"nonceLen"`
	Cipher   string `json:"cipher"`
}

func buildCryptoProfile(name string, custom *customProfileParams, cipher string) (src.CryptoProfile, string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "standard"
	}
	var p src.CryptoProfile
	switch name {
	case "standard", "hardened", "paranoid":
		p = src.GetProfile(name)
	case "legacy":
		return p, "", rpcErr("invalid", "The legacy profile can only be set from the CLI.")
	case "custom":
		if custom == nil {
			return p, "", rpcErr("invalid", "Custom profile parameters are missing.")
		}
		if custom.Time < 1 || custom.Time > 20 {
			return p, "", rpcErr("invalid", "Time cost must be between 1 and 20.")
		}
		if custom.Memory < 8 || custom.Memory > 4096 {
			return p, "", rpcErr("invalid", "Memory must be between 8 and 4096 MiB.")
		}
		if custom.Threads < 1 || custom.Threads > 32 {
			return p, "", rpcErr("invalid", "Threads must be between 1 and 32.")
		}
		salt := custom.SaltLen
		if salt == 0 {
			salt = 16
		}
		if salt < 16 || salt > 64 {
			return p, "", rpcErr("invalid", "Salt length must be between 16 and 64 bytes.")
		}
		p = src.CryptoProfile{Name: "custom", KDF: "argon2id", Time: custom.Time, Memory: custom.Memory * 1024, Parallelism: custom.Threads, SaltLen: salt, NonceLen: custom.NonceLen}
		if cipher == "" {
			cipher = custom.Cipher
		}
	default:
		return p, "", rpcErr("invalid", "Unknown profile "+name+".")
	}
	if strings.TrimSpace(cipher) != "" {
		c := src.NormalizeCipherName(cipher)
		if c == "" {
			return p, "", rpcErr("invalid", "Unknown cipher "+cipher+".")
		}
		p.Cipher = c
	}
	if p.Cipher == src.CipherXChaCha20Poly1305 {
		p.NonceLen = 24
	} else if p.NonceLen <= 0 {
		p.NonceLen = 12
	} else if p.NonceLen != 12 && p.NonceLen != 24 {
		return p, "", rpcErr("invalid", "Nonce length must be 12 or 24 bytes.")
	}
	p = src.NormalizeCryptoProfile(p)
	return p, name, nil
}

func (s *desktopServer) vaultName() string {
	if s.vault != nil && s.vault.Desktop != nil && strings.TrimSpace(s.vault.Desktop.Name) != "" {
		return s.vault.Desktop.Name
	}
	return "Personal vault"
}

func (s *desktopServer) isFavorite(id string) bool {
	if s.vault.Desktop == nil {
		return false
	}
	for _, f := range s.vault.Desktop.Favorites {
		if f == id {
			return true
		}
	}
	return false
}

func (s *desktopServer) setFavorite(id string, on bool) {
	d := s.desktop()
	out := d.Favorites[:0:0]
	for _, f := range d.Favorites {
		if f != id {
			out = append(out, f)
		}
	}
	if on {
		out = append(out, id)
	}
	d.Favorites = out
}

func (s *desktopServer) renameID(oldID, newID string) {
	if oldID == newID || s.vault.Desktop == nil {
		return
	}
	d := s.vault.Desktop
	for i, f := range d.Favorites {
		if f == oldID {
			d.Favorites[i] = newID
		}
	}
	if d.Versions != nil {
		if list, ok := d.Versions[oldID]; ok {
			delete(d.Versions, oldID)
			d.Versions[newID] = list
		}
	}
}

func (s *desktopServer) remapByIndex(before []src.VaultItemRef, removedType string, removedIndex int) {
	after := s.vault.ItemRefs()
	byKey := map[string]string{}
	for _, a := range after {
		byKey[a.Spec.ID+"#"+strconv.Itoa(a.Index)] = a.ID
	}
	mapping := map[string]string{}
	for _, b := range before {
		idx := b.Index
		if b.Spec.ID == removedType {
			if idx == removedIndex {
				continue
			}
			if idx > removedIndex && removedIndex >= 0 {
				idx--
			}
		}
		if newID, ok := byKey[b.Spec.ID+"#"+strconv.Itoa(idx)]; ok && newID != b.ID {
			mapping[b.ID] = newID
		}
	}
	if len(mapping) == 0 || s.vault.Desktop == nil {
		return
	}
	d := s.vault.Desktop
	for i, f := range d.Favorites {
		if n, ok := mapping[f]; ok {
			d.Favorites[i] = n
		}
	}
	if d.Versions != nil {
		moved := map[string][]src.ItemVersion{}
		for oldID, list := range d.Versions {
			if n, ok := mapping[oldID]; ok {
				moved[n] = list
				delete(d.Versions, oldID)
			}
		}
		for k, v := range moved {
			d.Versions[k] = v
		}
	}
}

func parseJSTime(s *string) int64 {
	if s == nil || *s == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"} {
		if t, err := time.Parse(layout, *s); err == nil {
			return t.UnixMilli()
		}
	}
	return 0
}

func passkeyViews(list []src.Passkey) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		created := p.CreatedAt
		out = append(out, map[string]any{
			"id":              p.ID,
			"rpId":            p.RPID,
			"userName":        p.UserName,
			"userDisplayName": p.UserDisplayName,
			"credentialId":    p.CredentialID,
			"signCount":       p.SignCount,
			"createdAt":       parseJSTime(&created),
			"lastUsedAt":      parseJSTime(p.LastUsedAt),
			"label":           p.Label,
		})
	}
	return out
}

func (s *desktopServer) versionsFor(id string) []map[string]any {
	out := []map[string]any{}
	if s.vault.Desktop == nil || s.vault.Desktop.Versions == nil {
		return out
	}
	for _, ver := range s.vault.Desktop.Versions[id] {
		out = append(out, map[string]any{"f": ver.F, "ts": ms(ver.TS), "restored": ver.Restored})
	}
	return out
}

func telemetryFields(t src.SecretTelemetry) map[string]any {
	priv := t.Privilege
	if priv == "standard" {
		priv = ""
	}
	return map[string]any{
		"created":   ms(t.CreatedAt),
		"modified":  ms(t.UpdatedAt),
		"used":      ms(t.LastAccessed),
		"uses":      t.AccessCount,
		"rotated":   ms(t.LastRotation),
		"createdBy": t.CreatedBy,
		"source":    t.Source,
		"privilege": priv,
		"exposed":   t.Exposed,
	}
}

func (s *desktopServer) itemView(ref src.VaultItemRef) map[string]any {
	item := telemetryFields(s.vault.ItemTelemetry(ref))
	item["id"] = ref.ID
	item["type"] = ref.Spec.ID
	item["space"] = ref.Space
	item["fav"] = s.isFavorite(ref.ID)
	fields := s.vault.ItemRecordFields(ref)
	item["f"] = fields
	item["title"] = src.ItemTitle(ref.Spec.ID, fields)
	item["subtitle"] = src.ItemSubtitle(ref.Spec.ID, fields)
	item["iconHost"] = src.ItemIconHost(ref.Spec.ID, fields)
	item["passkeys"] = passkeyViews(s.vault.ItemPasskeys(ref))
	item["versions"] = s.versionsFor(ref.ID)
	return item
}

func (s *desktopServer) trashView(t src.TrashedItem) map[string]any {
	var tel src.SecretTelemetry
	if t.Telemetry != nil {
		tel = *t.Telemetry
	}
	item := telemetryFields(tel)
	item["id"] = t.ID
	item["type"] = t.Type
	item["space"] = t.Space
	item["fav"] = t.Favorite
	fields := t.Fields()
	item["f"] = fields
	item["title"] = src.ItemTitle(t.Type, fields)
	item["subtitle"] = src.ItemSubtitle(t.Type, fields)
	item["passkeys"] = passkeyViews(t.Passkeys())
	item["versions"] = s.versionsFor(t.ID)
	item["deletedAt"] = ms(t.DeletedAt)
	return item
}

func (s *desktopServer) itemByID(id string) (map[string]any, bool) {
	ref, ok := s.vault.FindItem(id)
	if !ok {
		return nil, false
	}
	return s.itemView(ref), true
}

func (s *desktopServer) spacesView() []map[string]any {
	out := []map[string]any{}
	d := s.vault.Desktop
	i := 0
	for _, name := range s.vault.Spaces {
		if strings.TrimSpace(name) == "" || strings.EqualFold(name, "default") {
			continue
		}
		color := i % 7
		var created time.Time
		if d != nil {
			if c, ok := d.SpaceColors[name]; ok {
				color = c
			}
			created = d.SpaceCreated[name]
		}
		out = append(out, map[string]any{"id": name, "name": name, "color": color, "created": ms(created)})
		i++
	}
	return out
}

func (s *desktopServer) spaceExists(name string) (string, bool) {
	for _, sp := range s.vault.Spaces {
		if strings.EqualFold(sp, name) {
			return sp, true
		}
	}
	return "", false
}

func normalizeSpaceParam(space string) string {
	space = strings.TrimSpace(space)
	if strings.EqualFold(space, "default") {
		return ""
	}
	return space
}

func (s *desktopServer) ensureSpace(space string) string {
	if space == "" {
		return ""
	}
	if existing, ok := s.spaceExists(space); ok {
		return existing
	}
	if len(s.vault.Spaces) == 0 {
		s.vault.Spaces = []string{"default"}
	}
	s.vault.Spaces = append(s.vault.Spaces, space)
	d := s.desktop()
	if d.SpaceCreated == nil {
		d.SpaceCreated = map[string]time.Time{}
	}
	d.SpaceCreated[space] = time.Now()
	return space
}

func auditView(logs []src.AuditEntry) []map[string]any {
	verified := src.VerifyAuditLogs(logs)
	out := []map[string]any{}
	for i := len(logs) - 1; i >= 0 && len(out) < 500; i-- {
		a := logs[i]
		id := a.Hash
		if len(id) > 12 {
			id = id[:12]
		}
		if id == "" {
			id = "a" + strconv.Itoa(i)
		}
		who := a.User
		if a.Hostname != "" {
			who = a.User + "@" + a.Hostname
		}
		ok := i < len(verified) && verified[i]
		out = append(out, map[string]any{"id": id, "ts": ms(a.Timestamp), "action": a.Action, "details": a.Details, "who": who, "verified": ok})
	}
	return out
}

func historyView(v *src.Vault) []map[string]any {
	verified := src.VerifyHistoryChain(v)
	out := []map[string]any{}
	for i := len(v.History) - 1; i >= 0 && len(out) < 500; i-- {
		h := v.History[i]
		category := strings.ToLower(h.Category)
		if spec, ok := src.ItemTypeByCategory(h.Category); ok {
			category = spec.ID
		}
		ok := i < len(verified) && verified[i]
		out = append(out, map[string]any{"ts": ms(h.Timestamp), "action": h.Action, "category": category, "identifier": h.Identifier, "verified": ok})
	}
	return out
}

func (s *desktopServer) commitsView() ([]map[string]any, string) {
	commits, err := src.GetLGitCommits(0)
	if err != nil {
		return []map[string]any{}, ""
	}
	verified := src.VerifyLGitCommits(commits)
	notes := src.LGitNotes()
	out := []map[string]any{}
	head := ""
	for i := len(commits) - 1; i >= 0; i-- {
		c := commits[i]
		if c.VaultPath != "" && filepath.Clean(c.VaultPath) != s.vaultPath {
			continue
		}
		if head == "" {
			head = c.ID
		}
		if len(out) >= 200 {
			continue
		}
		var size int64
		exists := false
		if c.SnapshotFile != "" {
			if st, err := os.Stat(c.SnapshotFile); err == nil {
				size = st.Size()
				exists = true
			}
		}
		out = append(out, map[string]any{
			"id":       c.ID,
			"ts":       ms(c.Timestamp),
			"action":   c.Action,
			"note":     notes[c.ID],
			"dataHash": c.DataHash,
			"prevHash": c.PrevHash,
			"hash":     c.Hash,
			"verified": i < len(verified) && verified[i],
			"bytes":    size,
			"snapshot": exists,
		})
	}
	return out, head
}

func (s *desktopServer) recoveryView() map[string]any {
	v := s.vault
	d := v.Desktop
	var keyCreated, codesCreated time.Time
	if d != nil {
		keyCreated = d.RecoveryKeyCreated
		codesCreated = d.RecoveryCodesCreated
	}
	var quorum any
	if v.RecoveryShareThreshold >= 2 && len(v.RecoveryShareHashes) > 0 {
		quorum = map[string]any{"threshold": v.RecoveryShareThreshold, "shares": v.RecoveryShareCount}
	}
	return map[string]any{
		"email":         src.MaskEmailHint(v.RecoveryEmail),
		"emailVerified": v.RecoveryEmail != "",
		"key":           len(v.RecoveryHash) > 0 && len(v.RecoverySlot) > 0,
		"keyCreated":    ms(keyCreated),
		"codes":         map[string]any{"total": len(v.RecoveryCodeHashes), "unused": src.CountRemainingRecoveryCodes(v)},
		"codesCreated":  ms(codesCreated),
		"passkey":       v.RecoveryPasskeyEnabled && len(v.RecoveryPasskeyCred) > 0,
		"quorum":        quorum,
	}
}

func mcpTokenID(token string) string {
	return sha256Hex([]byte(token))[:12]
}

func mcpTokenViews() []map[string]any {
	list, _ := src.ListMCPTokens()
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	out := []map[string]any{}
	for _, t := range list {
		prefix := t.Token
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		perms := t.Permissions
		if perms == nil {
			perms = []string{}
		}
		out = append(out, map[string]any{
			"id":       mcpTokenID(t.Token),
			"name":     t.Name,
			"prefix":   prefix,
			"perms":    perms,
			"created":  ms(t.CreatedAt),
			"expires":  ms(t.ExpiresAt),
			"lastUsed": ms(t.LastUsedAt),
			"uses":     t.UsageCount,
		})
	}
	return out
}

// mcpAssistantViews lists the assistants allowed to use the vault without a
// token, newest first.
func mcpAssistantViews() []map[string]any {
	list, _ := src.ListMCPAssistants()
	out := []map[string]any{}
	for _, a := range list {
		perms := a.Perms
		if perms == nil {
			perms = []string{}
		}
		out = append(out, map[string]any{
			"id":       a.ID,
			"name":     a.Name,
			"harness":  a.Harness,
			"perms":    perms,
			"created":  ms(a.CreatedAt),
			"lastUsed": ms(a.LastUsedAt),
			"uses":     a.Uses,
			// bypass is "ask" or "always"; bypassUntil is when a timed bypass
			// ends (ms), or 0 when none is running.
			"bypass":      mcpBypassView(a),
			"bypassUntil": mcpBypassUntilView(a),
		})
	}
	return out
}

func mcpBypassView(a src.MCPAssistant) string {
	if a.Bypass == src.MCPBypassAlways {
		return src.MCPBypassAlways
	}
	return src.MCPBypassAsk
}

func mcpBypassUntilView(a src.MCPAssistant) int64 {
	if a.BypassUntil.IsZero() || !time.Now().Before(a.BypassUntil) {
		return 0
	}
	return ms(a.BypassUntil)
}

// mcpPolicyView is the MCP settings in the snapshot's camelCase.
func mcpPolicyView(p src.MCPPolicy) map[string]any {
	perms := p.DefaultPerms
	if perms == nil {
		perms = []string{}
	}
	return map[string]any{
		"paused":           p.Paused,
		"approveWith":      p.ApproveWith,
		"expiryMinutes":    p.ExpiryMinutes,
		"newAssistants":    p.NewAssistants,
		"askBeforeSecrets": p.AskBeforeSecrets,
		"defaultPerms":     perms,
	}
}

// currentMCPPolicyView reads the settings for the snapshot; a damaged file
// shows the defaults (pm mcp serve refuses every call until it is fixed).
func currentMCPPolicyView() map[string]any {
	p, err := src.LoadMCPPolicy()
	if err != nil {
		p = src.DefaultMCPPolicy()
	}
	return mcpPolicyView(p)
}

var mcpTypeToItemType = map[string]string{
	"password": "password", "totp": "totp", "token": "token", "note": "note", "api_key": "apikey", "ssh_key": "ssh_key",
	"wifi": "wifi", "recovery_code": "recovery", "certificate": "certificate", "banking": "banking", "document": "document",
	"gov_id": "govid", "medical": "medical", "travel": "travel", "contact": "contact", "identity": "identity", "cloud": "cloud", "k8s_secret": "k8s",
	"docker": "docker", "ssh_config": "ssh_config", "cicd": "cicd", "license": "license", "contract": "legal",
	"audio": "audio", "video": "video", "photo": "photo", "file": "file",
}

func mcpTxView(tx src.MCPTransaction) map[string]any {
	// Settings shows applied requests as approved and aborted ones as rejected.
	status := tx.Status
	switch status {
	case src.MCPTxCommitted, src.MCPTxApplying:
		status = "approved"
	case src.MCPTxAborted:
		status = "rejected"
	}
	if status == "pending" && time.Now().After(tx.ExpiresAt) {
		status = "expired"
	}
	var args map[string]any
	_ = json.Unmarshal(tx.Args, &args)
	entry := map[string]any{}
	f := map[string]any{}
	if tx.Tool == src.MCPConnectTool {
		// A new assistant asking to use the vault: the prompt shows what it
		// gets, one row per access entry.
		args = nil
		var c src.MCPConnectArgs
		_ = json.Unmarshal(tx.Args, &c)
		entry["type"] = "assistant"
		entry["name"] = c.Client
		access := c.Access
		if access == nil {
			access = []string{}
		}
		f["access"] = access
		f["version"] = c.Version
	}
	for k, v := range args {
		switch k {
		case "tx_id", "approve":
			continue
		case "type":
			if t, ok := mcpTypeToItemType[toStr(v)]; ok {
				entry["type"] = t
			} else {
				entry["type"] = toStr(v)
			}
		case "name":
			entry["name"] = v
			f[k] = v
		case "space":
			entry["space"] = v
		default:
			if !src.IsMCPSecretArg(k) {
				f[k] = v
			} else if s := toStr(v); s != "" && s != "[]" {
				f[k] = "••••••"
			}
		}
	}
	entry["f"] = f
	approveWith := tx.ApproveWith
	if approveWith == "" {
		approveWith = src.MCPApproveAny
	}
	return map[string]any{
		"id":          tx.ID,
		"client":      tx.TokenName,
		"op":          tx.Tool,
		"summary":     tx.Preview,
		"entry":       entry,
		"created":     ms(tx.CreatedAt),
		"expires":     ms(tx.ExpiresAt),
		"status":      status,
		"receipt":     tx.Receipt,
		"error":       tx.Error,
		"decidedVia":  tx.DecidedVia,
		"approveWith": approveWith,
	}
}

func toStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func (s *desktopServer) mcpView() map[string]any {
	d := s.vault.Desktop
	enabled := false
	clients := map[string]bool{}
	if d != nil {
		enabled = d.MCPEnabled
		for k, v := range d.MCPClients {
			clients[k] = v
		}
	}
	txs, _ := src.ListMCPTransactions(100)
	txList := []map[string]any{}
	for _, tx := range txs {
		txList = append(txList, mcpTxView(tx))
	}
	return map[string]any{"enabled": enabled, "clients": clients, "tokens": mcpTokenViews(), "assistants": mcpAssistantViews(), "tx": txList, "policy": currentMCPPolicyView()}
}

func sessionsView() []map[string]any {
	list, _ := src.ListEphemeralSessions()
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	out := []map[string]any{}
	for _, e := range list {
		out = append(out, map[string]any{
			"id":       e.ID,
			"label":    e.Label,
			"agent":    e.BoundAgent,
			"scope":    e.Scope,
			"created":  ms(e.CreatedAt),
			"expires":  ms(e.ExpiresAt),
			"bindHost": e.BoundHostHash != "",
			"bindPid":  e.BoundPID > 0,
			"revoked":  e.Revoked,
		})
	}
	return out
}

func cliSessionView() map[string]any {
	sess, err := src.PeekSession()
	if err != nil || sess == nil {
		return map[string]any{"active": false, "expires": int64(0), "lastUsed": int64(0), "readonly": false, "inactivity": int64(0)}
	}
	return map[string]any{"active": true, "expires": ms(sess.Expiry), "lastUsed": ms(sess.LastUsed), "readonly": sess.ReadOnly, "inactivity": sess.InactivityTimeout.Milliseconds()}
}

func (s *desktopServer) totpOrderView(refs []src.VaultItemRef) []string {
	byKey := map[string]string{}
	for _, r := range refs {
		if !s.vault.HoldsTOTP(r) {
			continue
		}
		if _, taken := byKey[s.vault.TOTPOrderKey(r)]; !taken || r.Spec.ID == "totp" {
			byKey[s.vault.TOTPOrderKey(r)] = r.ID
		}
	}
	out := []string{}
	for _, k := range s.vault.TOTPOrder {
		if id, ok := byKey[strings.ToLower(strings.TrimSpace(k))]; ok {
			out = append(out, id)
		}
	}
	return out
}

func (s *desktopServer) createdTime() time.Time {
	if d := s.vault.Desktop; d != nil && !d.Created.IsZero() {
		return d.Created
	}
	if len(s.vault.History) > 0 {
		return s.vault.History[0].Timestamp
	}
	return time.Time{}
}

func (s *desktopServer) snapshot() map[string]any {
	v := s.vault
	var modified time.Time
	if st, err := os.Stat(s.storagePath()); err == nil {
		modified = st.ModTime()
	}
	params := src.GetProfile(v.Profile)
	if v.CurrentProfileParams != nil {
		params = *v.CurrentProfileParams
	}
	profile := builtinProfileName(params)
	var custom any
	if profile == "custom" {
		custom = customView(params)
	}
	level := v.SecurityLevel
	if level < 1 {
		level = 1
	}
	refs := v.ItemRefs()
	items := make([]map[string]any, 0, len(refs))
	for _, r := range refs {
		items = append(items, s.itemView(r))
	}
	trash := []map[string]any{}
	settings := map[string]any{}
	for k, val := range defaultDesktopSettings {
		settings[k] = val
	}
	if d := v.Desktop; d != nil {
		for _, t := range d.Trash {
			trash = append(trash, s.trashView(t))
		}
		for k, val := range d.Settings {
			settings[k] = val
		}
	}
	logs, _ := src.GetAuditLogs(0)
	commits, head := s.commitsView()
	snap := map[string]any{
		"v": 4,
		"meta": map[string]any{
			"name":          s.vaultName(),
			"path":          s.vaultPath,
			"created":       ms(s.createdTime()),
			"modified":      ms(modified),
			"profile":       profile,
			"custom":        custom,
			"cipher":        displayCipher(params.Cipher),
			"securityLevel": level,
			"alerts":        v.AlertsEnabled,
			"alertEmail":    v.AlertEmail,
			"noticeEmail":   src.NoticeAddressHint(v),
			"anomaly":       v.AnomalyDetectionEnabled,
			"breachCheck":   src.BreachEnabled(v),
			"lockoutAfter":  v.LockoutAfter,
			"activeSpace":   v.CurrentSpace,
			"version":       Version,
		},
		"auth":       map[string]any{"touchId": s.touchIDConfigured(), "touchIdAvailable": s.touchIDAvailable()},
		"items":      items,
		"spaces":     s.spacesView(),
		"trash":      trash,
		"audit":      auditView(logs),
		"history":    historyView(v),
		"commits":    commits,
		"head":       head,
		"settings":   settings,
		"bridge":     s.bridge.info(),
		"recovery":   s.recoveryView(),
		"mcp":        s.mcpView(),
		"sessions":   sessionsView(),
		"cliSession": cliSessionView(),
		"totpOrder":  s.totpOrderView(refs),
		"readonly":   s.isReadonly(),
	}
	s.formatView(snap)
	return snap
}

var auditActionPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,47}$`)

func maskSecret(v string) string {
	if v == "" {
		return ""
	}
	r := []rune(v)
	if len(r) <= 4 {
		return "••••"
	}
	return string(r[:2]) + "••••" + string(r[len(r)-2:])
}
