package apm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// APM Sync API client (PROTOCOL.md, "HTTP API"). Every request but health
// carries the Neon Auth JWT and this device's id.

// APIError is an error reply from the APM Sync API.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return fmt.Sprintf("APM Sync server error %d", e.Status)
}

// APIErrorCode returns the API error code of err, or "".
func APIErrorCode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// apiTime reads a timestamp sent as RFC3339 text or as Unix milliseconds.
type apiTime struct{ time.Time }

func (t *apiTime) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		t.Time = parseSyncTime(str)
		if t.Time.IsZero() {
			t.Time, _ = time.Parse(time.RFC3339, str)
		}
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	if n > 1e12 {
		t.Time = time.UnixMilli(int64(n))
	} else {
		t.Time = time.Unix(int64(n), 0)
	}
	return nil
}

func (t apiTime) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(t.UTC().Format(time.RFC3339Nano))
}

// SyncDevice is a device on the account.
type SyncDevice struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Platform  string   `json:"platform"`
	Status    string   `json:"status"`
	Words     []string `json:"words,omitempty"`
	CreatedAt apiTime  `json:"createdAt"`
	LastSeen  apiTime  `json:"lastSeen"`
}

// ServerRecord is a record as the server sends it.
type ServerRecord struct {
	ID        string  `json:"id"`
	Seq       int64   `json:"seq"`
	Deleted   bool    `json:"deleted"`
	Blob      []byte  `json:"blob"`
	UpdatedAt apiTime `json:"updatedAt"`
}

// SyncChange is one record in a push.
type SyncChange struct {
	ID      string `json:"id"`
	BaseSeq int64  `json:"baseSeq"`
	Deleted bool   `json:"deleted"`
	Blob    []byte `json:"blob"`
}

// PushResult is the server's answer for one pushed record.
type PushResult struct {
	ID      string        `json:"id"`
	Status  string        `json:"status"`
	Seq     int64         `json:"seq"`
	Current *ServerRecord `json:"current,omitempty"`
}

// SyncKeys is the account's wrapped key.
type SyncKeys struct {
	KDF               string `json:"kdf"`
	WrappedAccountKey []byte `json:"wrappedAccountKey"`
	Version           int64  `json:"version"`
}

// TokenFunc returns a JWT; force asks for a new one.
type TokenFunc func(ctx context.Context, force bool) (string, error)

// SyncAPI talks to the APM Sync API.
type SyncAPI struct {
	BaseURL  string
	DeviceID string
	Token    TokenFunc
	HTTP     *http.Client
	// Stream is used for the event stream, which has no overall timeout.
	Stream *http.Client
	// StreamIdle ends an event stream that has been silent this long. The
	// server pings every 25 s, so silence means the connection died without
	// a word (sleep, a network change, a proxy that dropped it). Zero means
	// DefaultStreamIdle.
	StreamIdle time.Duration
}

// DefaultStreamIdle is how long an event stream may stay silent: a little
// over two of the server's 25 s pings.
const DefaultStreamIdle = 65 * time.Second

// errStreamIdle ends a stream that went silent.
var errStreamIdle = errors.New("the event stream went silent")

// sharedSyncTransport reuses warm TLS/HTTP2 connections across SyncAPI,
// NeonAuth and R2 chunk transfers instead of Go's default 2 idle conns/host.
var sharedSyncTransport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 32
	tr.MaxIdleConnsPerHost = 16
	tr.MaxConnsPerHost = 16
	tr.IdleConnTimeout = 90 * time.Second
	tr.ForceAttemptHTTP2 = true
	return tr
}()

func NewSyncAPI(baseURL, deviceID string, token TokenFunc) *SyncAPI {
	return &SyncAPI{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		DeviceID: deviceID,
		Token:    token,
		HTTP:     &http.Client{Transport: sharedSyncTransport, Timeout: 2 * time.Minute},
		Stream:   &http.Client{},
	}
}

func (a *SyncAPI) newRequest(ctx context.Context, method, path string, body []byte, token string) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "apm-pm")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if a.DeviceID != "" {
		req.Header.Set("X-APM-Device", a.DeviceID)
	}
	return req, nil
}

func apiError(resp *http.Response, data []byte) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	ae := &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	if s := resp.Header.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			ae.RetryAfter = time.Duration(n) * time.Second
		}
	}
	return ae
}

// call sends a request and decodes the JSON reply into out. A 401 gets one
// retry with a fresh JWT.
func (a *SyncAPI) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		token := ""
		if a.Token != nil && path != "/v1/health" {
			t, err := a.Token(ctx, attempt > 0)
			if err != nil {
				return err
			}
			token = t
		}
		req, err := a.newRequest(ctx, method, path, body, token)
		if err != nil {
			return err
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && a.Token != nil {
			continue
		}
		if resp.StatusCode >= 300 {
			return apiError(resp, data)
		}
		if out != nil && len(bytes.TrimSpace(data)) > 0 {
			return json.Unmarshal(data, out)
		}
		return nil
	}
	return &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "APM Sync did not accept the session."}
}

func (a *SyncAPI) Health(ctx context.Context) (string, error) {
	var r struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	err := a.call(ctx, http.MethodGet, "/v1/health", nil, &r)
	return r.Version, err
}

func (a *SyncAPI) RegisterDevice(ctx context.Context, name, platform string) (SyncDevice, error) {
	var r struct {
		Device SyncDevice `json:"device"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/devices", map[string]any{"name": name, "platform": platform}, &r)
	return r.Device, err
}

func (a *SyncAPI) Devices(ctx context.Context) ([]SyncDevice, error) {
	var r struct {
		Devices []SyncDevice `json:"devices"`
	}
	err := a.call(ctx, http.MethodGet, "/v1/devices", nil, &r)
	return r.Devices, err
}

func (a *SyncAPI) DeleteDevice(ctx context.Context, id string) error {
	return a.call(ctx, http.MethodDelete, "/v1/devices/"+url.PathEscape(id), nil, nil)
}

func (a *SyncAPI) ApproveDevice(ctx context.Context, id string) (SyncDevice, error) {
	var r struct {
		Device SyncDevice `json:"device"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(id)+"/approve", map[string]any{}, &r)
	return r.Device, err
}

func (a *SyncAPI) DenyDevice(ctx context.Context, id string) error {
	return a.call(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(id)+"/deny", map[string]any{}, nil)
}

// CreateLink makes a link code (approved devices).
func (a *SyncAPI) CreateLink(ctx context.Context) (string, time.Time, error) {
	var r struct {
		Code      string  `json:"code"`
		ExpiresAt apiTime `json:"expiresAt"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/link", map[string]any{}, &r)
	return r.Code, r.ExpiresAt.Time, err
}

// RedeemLink approves this pending device with a link code.
func (a *SyncAPI) RedeemLink(ctx context.Context, code string) (SyncDevice, error) {
	var r struct {
		Device SyncDevice `json:"device"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/devices/self/link", map[string]any{"code": code}, &r)
	return r.Device, err
}

// SendEmailCode asks the server to email this pending device a code.
func (a *SyncAPI) SendEmailCode(ctx context.Context) error {
	return a.call(ctx, http.MethodPost, "/v1/devices/self/email-code", map[string]any{}, nil)
}

// VerifyEmailCode approves this pending device with the emailed code.
func (a *SyncAPI) VerifyEmailCode(ctx context.Context, code string) (SyncDevice, error) {
	var r struct {
		Device SyncDevice `json:"device"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/devices/self/verify", map[string]any{"code": code}, &r)
	return r.Device, err
}

// Keys returns the wrapped account key, or an APIError with code no_keys.
func (a *SyncAPI) Keys(ctx context.Context) (SyncKeys, error) {
	var r SyncKeys
	err := a.call(ctx, http.MethodGet, "/v1/keys", nil, &r)
	return r, err
}

// PutKeys stores the wrapped account key. It fails with version_conflict
// when baseVersion is not the current version.
func (a *SyncAPI) PutKeys(ctx context.Context, wrapped []byte, baseVersion int64) (int64, error) {
	var r struct {
		Version int64 `json:"version"`
	}
	err := a.call(ctx, http.MethodPut, "/v1/keys", map[string]any{"wrappedAccountKey": wrapped, "baseVersion": baseVersion}, &r)
	return r.Version, err
}

// ChangesPage is one page of GET /v1/sync/changes.
type ChangesPage struct {
	Records []ServerRecord `json:"records"`
	Cursor  int64          `json:"cursor"`
	More    bool           `json:"more"`
	// Remaining counts the records after since, this page included. It is
	// nil from servers older than the field.
	Remaining *int64 `json:"remaining"`
}

// Changes returns the records after since.
func (a *SyncAPI) Changes(ctx context.Context, since int64, limit int) (ChangesPage, error) {
	var r ChangesPage
	err := a.call(ctx, http.MethodGet, fmt.Sprintf("/v1/sync/changes?since=%d&limit=%d", since, limit), nil, &r)
	return r, err
}

// Push sends changes.
func (a *SyncAPI) Push(ctx context.Context, changes []SyncChange) ([]PushResult, int64, error) {
	var r struct {
		Results []PushResult `json:"results"`
		Cursor  int64        `json:"cursor"`
	}
	err := a.call(ctx, http.MethodPost, "/v1/sync/push", map[string]any{"changes": changes}, &r)
	return r.Results, r.Cursor, err
}

// DeleteAccount deletes the account's devices, keys and records. When
// wipeDevices is true, other devices are told to remove their local copy.
func (a *SyncAPI) DeleteAccount(ctx context.Context, wipeDevices bool) error {
	var body any
	if wipeDevices {
		body = map[string]any{"wipeDevices": true}
	}
	return a.call(ctx, http.MethodDelete, "/v1/account", body, nil)
}

// SyncEvent is one server-sent event.
type SyncEvent struct {
	Name string
	Data json.RawMessage
}

// Events reads the event stream until ctx ends or the stream breaks. It
// returns nil only when ctx ended.
func (a *SyncAPI) Events(ctx context.Context, onEvent func(SyncEvent)) error {
	return a.EventsOpen(ctx, nil, onEvent)
}

// EventsOpen is Events that also calls onOpen once the stream is
// connected, before any event (to catch up on what was missed meanwhile).
func (a *SyncAPI) EventsOpen(ctx context.Context, onOpen func(), onEvent func(SyncEvent)) error {
	for attempt := 0; attempt < 2; attempt++ {
		token, err := a.Token(ctx, attempt > 0)
		if err != nil {
			return err
		}
		sctx, cancel := context.WithCancelCause(ctx)
		req, err := a.newRequest(sctx, http.MethodGet, "/v1/events", nil, token)
		if err != nil {
			cancel(nil)
			return err
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := a.Stream.Do(req)
		if err != nil {
			cancel(nil)
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			cancel(nil)
			continue
		}
		if resp.StatusCode >= 300 {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			cancel(nil)
			return apiError(resp, data)
		}
		idle := a.StreamIdle
		if idle <= 0 {
			idle = DefaultStreamIdle
		}
		watchdog := time.AfterFunc(idle, func() { cancel(errStreamIdle) })
		if onOpen != nil {
			onOpen()
		}
		err = readSSE(&idleReader{r: resp.Body, t: watchdog, idle: idle}, onEvent)
		watchdog.Stop()
		resp.Body.Close()
		cause := context.Cause(sctx)
		cancel(nil)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(cause, errStreamIdle) {
			return errStreamIdle
		}
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	return &APIError{Status: http.StatusUnauthorized, Code: "unauthorized"}
}

// idleReader pushes the stream's watchdog back on every read that got data.
type idleReader struct {
	r    io.Reader
	t    *time.Timer
	idle time.Duration
}

func (r *idleReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.t.Reset(r.idle)
	}
	return n, err
}

// readSSE parses a text/event-stream body.
func readSSE(r io.Reader, onEvent func(SyncEvent)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	name := ""
	var data []string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if len(data) > 0 || name != "" {
				if name == "" {
					name = "message"
				}
				onEvent(SyncEvent{Name: name, Data: json.RawMessage(strings.Join(data, "\n"))})
			}
			name, data = "", nil
		case strings.HasPrefix(line, ":"):
			// comment / ping
		case strings.HasPrefix(line, "event:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	return sc.Err()
}
