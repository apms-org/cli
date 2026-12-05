// Package syncfake is an in-process APM Sync API and Neon Auth for tests. It
// follows server/api/PROTOCOL.md, including its "Server details": Better
// Auth endpoints under /auth, the API under /v1. It is only imported by tests.
package syncfake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeUser struct {
	id, email, password string
	verified            bool
	name                string
	image               *string
}

type fakeDevice struct {
	id, name, platform, status string
	words                      []string
	created                    time.Time
}

// Record is a record as the fake server stores it.
type Record struct {
	ID      string
	Seq     int64
	Deleted bool
	Blob    []byte
	Updated time.Time
}

type fakeSub struct {
	device string
	ch     chan string
}

type fakeAccount struct {
	devices    map[string]*fakeDevice
	revoked    map[string]bool
	keys       []byte
	keysVer    int64
	records    map[string]*Record
	seq        int64
	links      map[string]time.Time
	emailCodes map[string]string
	subs       []*fakeSub
	media      map[string]*fakeMedia
}

// fakeMedia is one Vault media object: its declared chunk sizes and the
// chunks uploaded so far.
type fakeMedia struct {
	sizes     []int64
	chunks    map[int][]byte
	committed bool
}

// blobRef is what a presigned chunk URL token stands for.
type blobRef struct {
	user, id, method string
	index            int
}

const (
	// DefaultMediaQuota is the per-account media quota (api.DefaultMediaQuota).
	DefaultMediaQuota = 500 << 20
	maxMediaChunks    = 1024
	maxMediaChunkSize = 4<<20 + 64
)

// Server is the fake. Its URL serves both Neon Auth (URL+"/auth") and the
// API.
type Server struct {
	URL string
	// RequireVerification makes sign-up wait for the email code OTP.
	RequireVerification bool
	// OTP is the sign-up email code.
	OTP string
	// TokenFor, when set, hands out the JWTs another API server accepts
	// (testserver.NewUserToken) instead of the fake's own.
	TokenFor func(email string) string
	// NoRemaining leaves "remaining" out of pulls, like servers before it.
	NoRemaining bool
	// MediaQuota is the per-account media quota in bytes.
	MediaQuota int64

	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	users    map[string]*fakeUser // by email
	sessions map[string]string    // session token -> user id
	jwts     map[string]string    // jwt -> user id
	accounts map[string]*fakeAccount
	calls    int
	blobs    map[string]blobRef // presigned URL token -> chunk
	offline  bool
}

// SetOffline makes the fake drop every new connection, like a device with
// no network.
func (f *Server) SetOffline(off bool) {
	f.mu.Lock()
	f.offline = off
	f.mu.Unlock()
}

// New starts the fake and points APM_AUTH_URL and APM_SYNC_URL at it for
// the test.
func New(t *testing.T) *Server {
	f := &Server{t: t, users: map[string]*fakeUser{}, sessions: map[string]string{}, jwts: map[string]string{}, accounts: map[string]*fakeAccount{}, OTP: "123456", MediaQuota: DefaultMediaQuota, blobs: map[string]blobRef{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	t.Setenv("APM_AUTH_URL", f.srv.URL+"/auth")
	t.Setenv("APM_SYNC_URL", f.srv.URL)
	return f
}

// Calls is how many requests the fake has served.
func (f *Server) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func normalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

const (
	statusPending  = "pending"
	statusApproved = "approved"
	statusRevoked  = "revoked"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func authErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "message": msg})
}

func apiErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg}})
}

func (f *Server) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls++
	offline := f.offline
	f.mu.Unlock()
	_ = f.t
	if offline {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/auth/") {
		f.serveAuth(w, r, strings.TrimPrefix(r.URL.Path, "/auth"))
		return
	}
	if token, ok := strings.CutPrefix(r.URL.Path, "/v1/media-blob/"); ok {
		f.serveBlob(w, r, token)
		return
	}
	f.serveAPI(w, r)
}

func (f *Server) userUser(u *fakeUser) map[string]any {
	return map[string]any{"id": u.id, "email": u.email, "emailVerified": u.verified, "name": u.name, "image": u.image}
}

func (f *Server) bearerUser(r *http.Request) (*fakeUser, string) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.sessions[tok]
	if !ok {
		return nil, ""
	}
	for _, u := range f.users {
		if u.id == id {
			return u, tok
		}
	}
	return nil, ""
}

func (f *Server) newSession(w http.ResponseWriter, u *fakeUser) string {
	tok := "sess-" + randHex(8)
	f.sessions[tok] = u.id
	w.Header().Set("set-auth-token", tok)
	return tok
}

func (f *Server) serveAuth(w http.ResponseWriter, r *http.Request, path string) {
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	str := func(k string) string { s, _ := in[k].(string); return s }
	switch path {
	case "/sign-up/email":
		f.mu.Lock()
		defer f.mu.Unlock()
		email := normalizeEmail(str("email"))
		if _, ok := f.users[email]; ok {
			authErr(w, 422, "USER_ALREADY_EXISTS", "User already exists")
			return
		}
		u := &fakeUser{id: "user-" + randHex(4), email: email, password: str("password"), verified: !f.RequireVerification, name: str("name")}
		f.users[email] = u
		if f.RequireVerification {
			writeJSON(w, 200, map[string]any{"token": nil, "user": f.userUser(u)})
			return
		}
		tok := f.newSession(w, u)
		writeJSON(w, 200, map[string]any{"token": tok, "user": f.userUser(u)})
	case "/sign-in/email":
		f.mu.Lock()
		defer f.mu.Unlock()
		u, ok := f.users[normalizeEmail(str("email"))]
		if !ok || u.password != str("password") {
			authErr(w, 401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
			return
		}
		if !u.verified {
			authErr(w, 403, "EMAIL_NOT_VERIFIED", "Email not verified")
			return
		}
		tok := f.newSession(w, u)
		writeJSON(w, 200, map[string]any{"redirect": false, "token": tok, "user": f.userUser(u)})
	case "/email-otp/send-verification-otp":
		writeJSON(w, 200, map[string]any{"success": true})
	case "/email-otp/verify-email":
		f.mu.Lock()
		defer f.mu.Unlock()
		u, ok := f.users[normalizeEmail(str("email"))]
		if !ok || str("otp") != f.OTP {
			authErr(w, 400, "INVALID_OTP", "Invalid OTP")
			return
		}
		u.verified = true
		writeJSON(w, 200, map[string]any{"status": true, "token": nil, "user": f.userUser(u)})
	case "/token":
		u, _ := f.bearerUser(r)
		if u == nil {
			authErr(w, 401, "UNAUTHORIZED", "Unauthorized")
			return
		}
		if f.TokenFor != nil {
			writeJSON(w, 200, map[string]any{"token": f.TokenFor(u.email)})
			return
		}
		payload, _ := json.Marshal(map[string]any{"sub": u.id, "email": u.email, "exp": time.Now().Add(15 * time.Minute).Unix()})
		jwt := "eyJhbGciOiJFZERTQSJ9." + base64.RawURLEncoding.EncodeToString(payload) + "." + randHex(8)
		f.mu.Lock()
		f.jwts[jwt] = u.id
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"token": jwt})
	case "/get-session":
		u, tok := f.bearerUser(r)
		if u == nil {
			writeJSON(w, 200, nil)
			return
		}
		writeJSON(w, 200, map[string]any{"session": map[string]any{"token": tok}, "user": f.userUser(u)})
	case "/update-user":
		u, _ := f.bearerUser(r)
		if u == nil {
			authErr(w, 401, "UNAUTHORIZED", "Unauthorized")
			return
		}
		if r.Header.Get("Origin") == "" {
			authErr(w, 400, "MISSING_ORIGIN", "Missing origin")
			return
		}
		f.mu.Lock()
		if v, ok := in["name"].(string); ok {
			u.name = v
		}
		if v, ok := in["image"]; ok {
			if s, ok := v.(string); ok {
				u.image = &s
			} else {
				u.image = nil
			}
		}
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": true})
	case "/change-password":
		u, tok := f.bearerUser(r)
		if u == nil {
			authErr(w, 401, "UNAUTHORIZED", "Unauthorized")
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if u.password != str("currentPassword") {
			authErr(w, 400, "INVALID_PASSWORD", "Invalid password")
			return
		}
		u.password = str("newPassword")
		writeJSON(w, 200, map[string]any{"token": tok, "user": f.userUser(u)})
	case "/delete-user":
		u, _ := f.bearerUser(r)
		if u == nil {
			authErr(w, 401, "UNAUTHORIZED", "Unauthorized")
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if u.password != str("password") {
			authErr(w, 400, "INVALID_PASSWORD", "Invalid password")
			return
		}
		delete(f.users, u.email)
		writeJSON(w, 200, map[string]any{"success": true})
	case "/sign-out":
		_, tok := f.bearerUser(r)
		f.mu.Lock()
		delete(f.sessions, tok)
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true})
	default:
		authErr(w, 404, "NOT_FOUND", "Not found")
	}
}

var fakeWordList = []string{"apple", "banana", "cherry", "delta", "eagle", "falcon", "garden", "harbor"}

func (f *Server) words(deviceID string) []string {
	sum := sha256.Sum256([]byte(deviceID + "nonce"))
	out := make([]string, 4)
	for i := range out {
		out[i] = fakeWordList[int(sum[i])%len(fakeWordList)]
	}
	return out
}

func devJSON(d *fakeDevice) map[string]any {
	m := map[string]any{"id": d.id, "name": d.name, "platform": d.platform, "status": d.status, "createdAt": d.created.Format(time.RFC3339Nano), "lastSeen": d.created.Format(time.RFC3339Nano)}
	if d.status == statusPending {
		m["words"] = d.words
	}
	return m
}

func recJSON(r *Record) map[string]any {
	return map[string]any{"id": r.ID, "seq": r.Seq, "deleted": r.Deleted, "blob": r.Blob, "updatedAt": r.Updated.Format(time.RFC3339Nano)}
}

// broadcast sends an event to the account's devices; skip is left out.
func (a *fakeAccount) broadcast(event string, data any, only func(deviceID string) bool) {
	b, _ := json.Marshal(data)
	msg := "event: " + event + "\ndata: " + string(b) + "\n\n"
	for _, s := range a.subs {
		if only == nil || only(s.device) {
			select {
			case s.ch <- msg:
			default:
			}
		}
	}
}

func (f *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/health" {
		writeJSON(w, 200, map[string]any{"ok": true, "version": "fake"})
		return
	}
	jwt := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	userID, ok := f.jwts[jwt]
	f.mu.Unlock()
	if !ok {
		apiErr(w, 401, "unauthorized", "bad token")
		return
	}
	deviceID := r.Header.Get("X-APM-Device")
	if deviceID == "" {
		apiErr(w, 400, "no_device", "missing device")
		return
	}
	if r.URL.Path == "/v1/events" {
		f.serveEvents(w, r, userID, deviceID)
		return
	}
	var in map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	str := func(k string) string { s, _ := in[k].(string); return s }

	f.mu.Lock()
	defer f.mu.Unlock()
	acct := f.accounts[userID]
	if acct == nil {
		acct = &fakeAccount{devices: map[string]*fakeDevice{}, revoked: map[string]bool{}, records: map[string]*Record{}, links: map[string]time.Time{}, emailCodes: map[string]string{}}
		f.accounts[userID] = acct
	}
	if acct.revoked[deviceID] {
		apiErr(w, 403, "device_revoked", "This device was removed.")
		return
	}
	self := acct.devices[deviceID]
	path := r.URL.Path

	if r.Method == "POST" && path == "/v1/devices" {
		created := self == nil
		if self == nil {
			// Approved only when the account has no approved device and no
			// keys yet (Server details, "Who counts as the first device").
			status := statusApproved
			if acct.keys != nil {
				status = statusPending
			}
			for _, d := range acct.devices {
				if d.status == statusApproved {
					status = statusPending
				}
			}
			self = &fakeDevice{id: deviceID, name: str("name"), platform: str("platform"), status: status, words: f.words(deviceID), created: time.Now()}
			acct.devices[deviceID] = self
			if status == statusPending {
				acct.broadcast("device.pending", map[string]any{"device": devJSON(self)}, func(id string) bool { d := acct.devices[id]; return d != nil && d.status == statusApproved })
			}
		}
		code := 200
		if created {
			code = 201
		}
		writeJSON(w, code, map[string]any{"device": devJSON(self)})
		return
	}
	if self == nil {
		apiErr(w, 403, "device_not_registered", "Register the device first.")
		return
	}
	approved := self.status == statusApproved
	needApproved := func() bool {
		if !approved {
			apiErr(w, 403, "device_pending", "This device is waiting for approval.")
			return false
		}
		return true
	}
	approve := func(d *fakeDevice) {
		d.status = statusApproved
		acct.broadcast("device.approved", map[string]any{"device": devJSON(d)}, nil)
	}
	switch {
	case r.Method == "GET" && path == "/v1/devices":
		if !needApproved() {
			return
		}
		list := []map[string]any{}
		for _, d := range acct.devices {
			list = append(list, devJSON(d))
		}
		writeJSON(w, 200, map[string]any{"devices": list})
	case r.Method == "POST" && path == "/v1/link":
		if !needApproved() {
			return
		}
		code := strings.ToUpper(randHex(4))
		acct.links[code] = time.Now().Add(10 * time.Minute)
		writeJSON(w, 200, map[string]any{"code": code, "expiresAt": acct.links[code].Format(time.RFC3339)})
	case r.Method == "POST" && path == "/v1/devices/self/link" && approved:
		writeJSON(w, 200, map[string]any{"device": devJSON(self)})
	case r.Method == "POST" && path == "/v1/devices/self/link":
		exp, ok := acct.links[str("code")]
		if !ok || time.Now().After(exp) {
			apiErr(w, 400, "invalid_code", "That link code is not valid.")
			return
		}
		delete(acct.links, str("code"))
		approve(self)
		writeJSON(w, 200, map[string]any{"device": devJSON(self)})
	case r.Method == "POST" && path == "/v1/devices/self/email-code":
		acct.emailCodes[deviceID] = "654321"
		w.WriteHeader(204)
	case r.Method == "POST" && path == "/v1/devices/self/verify":
		if acct.emailCodes[deviceID] == "" || str("code") != acct.emailCodes[deviceID] {
			apiErr(w, 400, "invalid_code", "That code is not right.")
			return
		}
		approve(self)
		writeJSON(w, 200, map[string]any{"device": devJSON(self)})
	case r.Method == "POST" && strings.HasPrefix(path, "/v1/devices/") && strings.HasSuffix(path, "/approve"):
		if !needApproved() {
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/devices/"), "/approve")
		if acct.revoked[id] {
			apiErr(w, 409, "device_not_pending", "That device was removed.")
			return
		}
		d := acct.devices[id]
		if d == nil {
			apiErr(w, 404, "not_found", "No such device.")
			return
		}
		approve(d)
		writeJSON(w, 200, map[string]any{"device": devJSON(d)})
	case r.Method == "POST" && strings.HasPrefix(path, "/v1/devices/") && strings.HasSuffix(path, "/deny"):
		if !needApproved() {
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/devices/"), "/deny")
		d := acct.devices[id]
		if d == nil || d.status != statusPending {
			apiErr(w, 409, "device_not_pending", "That device is not waiting.")
			return
		}
		d.status = statusRevoked
		acct.broadcast("device.revoked", map[string]any{"device": devJSON(d)}, nil)
		delete(acct.devices, id)
		w.WriteHeader(204)
	case r.Method == "DELETE" && strings.HasPrefix(path, "/v1/devices/"):
		id := strings.TrimPrefix(path, "/v1/devices/")
		if id == "self" || id == deviceID {
			// Sign-out: the row goes, and the device can register again.
			delete(acct.devices, deviceID)
			w.WriteHeader(204)
			return
		}
		if !needApproved() {
			return
		}
		if d := acct.devices[id]; d != nil {
			d.status = statusRevoked
			acct.broadcast("device.revoked", map[string]any{"device": devJSON(d)}, nil)
			acct.revoked[id] = true
		}
		delete(acct.devices, id)
		w.WriteHeader(204)
	case r.Method == "GET" && path == "/v1/keys":
		if acct.keys == nil {
			apiErr(w, 404, "no_keys", "No keys yet.")
			return
		}
		writeJSON(w, 200, map[string]any{"kdf": "argon2id-v1", "wrappedAccountKey": acct.keys, "version": acct.keysVer})
	case r.Method == "PUT" && path == "/v1/keys":
		if !needApproved() {
			return
		}
		base, _ := in["baseVersion"].(float64)
		if int64(base) != acct.keysVer {
			apiErr(w, 409, "version_conflict", "The keys changed.")
			return
		}
		b, _ := base64.StdEncoding.DecodeString(str("wrappedAccountKey"))
		acct.keys = b
		acct.keysVer++
		acct.broadcast("keys.changed", map[string]any{"version": acct.keysVer}, func(id string) bool { return id != deviceID })
		writeJSON(w, 200, map[string]any{"version": acct.keysVer})
	case r.Method == "GET" && path == "/v1/sync/changes":
		if !needApproved() {
			return
		}
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 1000
		}
		var recs []*Record
		for _, rec := range acct.records {
			if rec.Seq > since {
				recs = append(recs, rec)
			}
		}
		sortRecs(recs)
		remaining := len(recs)
		more := false
		if len(recs) > limit {
			recs, more = recs[:limit], true
		}
		out := []map[string]any{}
		cursor := since
		for _, rec := range recs {
			out = append(out, recJSON(rec))
			cursor = rec.Seq
		}
		resp := map[string]any{"records": out, "cursor": cursor, "more": more}
		if !f.NoRemaining {
			resp["remaining"] = remaining
		}
		writeJSON(w, 200, resp)
	case r.Method == "POST" && path == "/v1/sync/push":
		if !needApproved() {
			return
		}
		changes, _ := in["changes"].([]any)
		results := []map[string]any{}
		accepted := false
		for _, c := range changes {
			m := c.(map[string]any)
			id, _ := m["id"].(string)
			base, _ := m["baseSeq"].(float64)
			deleted, _ := m["deleted"].(bool)
			blobStr, _ := m["blob"].(string)
			cur := acct.records[id]
			curSeq := int64(0)
			if cur != nil {
				curSeq = cur.Seq
			}
			if curSeq != int64(base) {
				res := map[string]any{"id": id, "status": "conflict", "seq": curSeq}
				if cur != nil {
					res["current"] = recJSON(cur)
				}
				results = append(results, res)
				continue
			}
			acct.seq++
			blob, _ := base64.StdEncoding.DecodeString(blobStr)
			if deleted {
				blob = nil
			}
			acct.records[id] = &Record{ID: id, Seq: acct.seq, Deleted: deleted, Blob: blob, Updated: time.Now()}
			results = append(results, map[string]any{"id": id, "status": "ok", "seq": acct.seq})
			accepted = true
		}
		if accepted {
			acct.broadcast("changes", map[string]any{"cursor": acct.seq}, func(id string) bool {
				d := acct.devices[id]
				return id != deviceID && d != nil && d.status == statusApproved
			})
		}
		writeJSON(w, 200, map[string]any{"results": results, "cursor": acct.seq})
	case strings.HasPrefix(path, "/v1/media"):
		if !needApproved() {
			return
		}
		f.serveMedia(w, r, acct, userID, path, in)
	case r.Method == "DELETE" && path == "/v1/account":
		if !needApproved() {
			return
		}
		wipe, _ := in["wipeDevices"].(bool)
		for _, d := range acct.devices {
			ev := map[string]any{"device": devJSON(d)}
			if wipe && d.id != deviceID {
				ev["wipe"] = true
			}
			acct.broadcast("device.revoked", ev, nil)
		}
		delete(f.accounts, userID)
		w.WriteHeader(204)
	default:
		apiErr(w, 404, "not_found", fmt.Sprintf("%s %s", r.Method, path))
	}
}

func sortRecs(recs []*Record) {
	for i := 1; i < len(recs); i++ {
		for j := i; j > 0 && recs[j].Seq < recs[j-1].Seq; j-- {
			recs[j], recs[j-1] = recs[j-1], recs[j]
		}
	}
}

func (f *Server) serveEvents(w http.ResponseWriter, r *http.Request, userID, deviceID string) {
	f.mu.Lock()
	acct := f.accounts[userID]
	if acct == nil || acct.devices[deviceID] == nil {
		f.mu.Unlock()
		code := "device_not_registered"
		if acct != nil && acct.revoked[deviceID] {
			code = "device_revoked"
		}
		apiErr(w, 403, code, "no device")
		return
	}
	sub := &fakeSub{device: deviceID, ch: make(chan string, 64)}
	acct.subs = append(acct.subs, sub)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		for i, s := range acct.subs {
			if s == sub {
				acct.subs = append(acct.subs[:i], acct.subs[i+1:]...)
				break
			}
		}
		f.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(200)
	fl := w.(http.Flusher)
	_, _ = w.Write([]byte(": ok\n\n"))
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-sub.ch:
			_, _ = w.Write([]byte(msg))
			fl.Flush()
		}
	}
}

// StoredRecord returns the server's copy of a record, or nil.
func (f *Server) StoredRecord(email, id string) *Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[normalizeEmail(email)]
	if u == nil || f.accounts[u.id] == nil {
		return nil
	}
	return f.accounts[u.id].records[id]
}

func (a *fakeAccount) mediaUsed() int64 {
	var n int64
	for _, m := range a.media {
		for _, s := range m.sizes {
			n += s
		}
	}
	return n
}

func (f *Server) blobURL(user, id string, index int, method string) string {
	token := randHex(16)
	f.blobs[token] = blobRef{user: user, id: id, index: index, method: method}
	return f.URL + "/v1/media-blob/" + token
}

// serveMedia is the media API (PROTOCOL.md, "Media"). f.mu is held.
func (f *Server) serveMedia(w http.ResponseWriter, r *http.Request, acct *fakeAccount, userID, path string, in map[string]any) {
	if acct.media == nil {
		acct.media = map[string]*fakeMedia{}
	}
	expires := time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339)
	rest := strings.TrimPrefix(path, "/v1/media")
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case r.Method == "GET" && rest == "/usage":
		writeJSON(w, 200, map[string]any{"used": acct.mediaUsed(), "quota": f.MediaQuota})
	case r.Method == "POST" && rest == "":
		raw, _ := in["chunkSizes"].([]any)
		if len(raw) == 0 || len(raw) > maxMediaChunks {
			apiErr(w, 400, "bad_request", "chunkSizes needs 1 to 1024 entries")
			return
		}
		sizes := make([]int64, len(raw))
		var total int64
		for i, v := range raw {
			n, _ := v.(float64)
			if n < 1 || n > maxMediaChunkSize {
				apiErr(w, 400, "bad_request", "bad chunk size")
				return
			}
			sizes[i] = int64(n)
			total += sizes[i]
		}
		if acct.mediaUsed()+total > f.MediaQuota {
			apiErr(w, 413, "quota_exceeded", "This would go over the account's media quota.")
			return
		}
		id := randHex(16)
		acct.media[id] = &fakeMedia{sizes: sizes, chunks: map[int][]byte{}}
		uploads := make([]map[string]any, len(sizes))
		for i, n := range sizes {
			uploads[i] = map[string]any{"index": i, "method": "PUT", "url": f.blobURL(userID, id, i, "PUT"), "size": n}
		}
		writeJSON(w, 201, map[string]any{"id": id, "uploads": uploads, "expiresAt": expires})
	case r.Method == "POST" && action == "commit":
		m := acct.media[id]
		if m == nil {
			apiErr(w, 404, "not_found", "no such media")
			return
		}
		for i, n := range m.sizes {
			if int64(len(m.chunks[i])) != n {
				apiErr(w, 409, "media_incomplete", "A chunk is missing.")
				return
			}
		}
		m.committed = true
		w.WriteHeader(204)
	case r.Method == "GET" && action == "chunks":
		m := acct.media[id]
		if m == nil {
			apiErr(w, 404, "not_found", "no such media")
			return
		}
		if !m.committed {
			apiErr(w, 409, "media_not_committed", "Not committed.")
			return
		}
		from, to := 0, len(m.sizes)-1
		if v := r.URL.Query().Get("from"); v != "" {
			from, _ = strconv.Atoi(v)
		}
		if v := r.URL.Query().Get("to"); v != "" {
			to, _ = strconv.Atoi(v)
		}
		if from < 0 || from > to || to >= len(m.sizes) {
			apiErr(w, 400, "bad_request", "bad range")
			return
		}
		chunks := []map[string]any{}
		for i := from; i <= to; i++ {
			chunks = append(chunks, map[string]any{"index": i, "method": "GET", "url": f.blobURL(userID, id, i, "GET"), "size": m.sizes[i]})
		}
		writeJSON(w, 200, map[string]any{"id": id, "chunks": chunks, "total": len(m.sizes), "expiresAt": expires})
	case r.Method == "DELETE" && id != "" && action == "":
		delete(acct.media, id)
		w.WriteHeader(204)
	default:
		apiErr(w, 404, "not_found", fmt.Sprintf("%s %s", r.Method, path))
	}
}

// serveBlob is a presigned chunk URL: no auth headers.
func (f *Server) serveBlob(w http.ResponseWriter, r *http.Request, token string) {
	var body []byte
	if r.Method == "PUT" {
		body, _ = io.ReadAll(r.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ref, ok := f.blobs[token]
	if !ok || ref.method != r.Method {
		apiErr(w, 403, "unauthorized", "bad media URL")
		return
	}
	var m *fakeMedia
	if acct := f.accounts[ref.user]; acct != nil {
		m = acct.media[ref.id]
	}
	if m == nil {
		apiErr(w, 404, "not_found", "no such media")
		return
	}
	if r.Method == "PUT" {
		if int64(len(body)) != m.sizes[ref.index] {
			apiErr(w, 400, "bad_request", "wrong chunk size")
			return
		}
		m.chunks[ref.index] = body
		w.WriteHeader(200)
		return
	}
	data, ok := m.chunks[ref.index]
	if !ok {
		apiErr(w, 404, "not_found", "no such chunk")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

// MediaObjects is how many media objects the account of email holds.
func (f *Server) MediaObjects(email string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[normalizeEmail(email)]
	if u == nil || f.accounts[u.id] == nil {
		return 0
	}
	return len(f.accounts[u.id].media)
}

// MediaChunk is the stored ciphertext of chunk index of a media object, or
// nil; tests change it to check tamper detection.
func (f *Server) MediaChunk(email, id string, index int) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[normalizeEmail(email)]
	if u == nil || f.accounts[u.id] == nil || f.accounts[u.id].media[id] == nil {
		return nil
	}
	return f.accounts[u.id].media[id].chunks[index]
}
