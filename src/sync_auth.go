package apm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Neon Auth (managed Better Auth) client.
//
// APM Sync accounts live in Neon Auth. The engine signs up and signs in with
// the email and auth_secret (never the master password) and trades the
// session for a short-lived JWT (EdDSA, 15 minutes) that the APM Sync API
// checks. The endpoints are Better Auth's, under the Neon Auth URL
// (https://<endpoint>.neonauth.<region>.aws.neon.tech/<db>/auth):
//
//	POST /sign-up/email                   {email, password, name}
//	POST /sign-in/email                   {email, password}
//	POST /email-otp/send-verification-otp {email, type: "email-verification"}
//	POST /email-otp/verify-email          {email, otp}
//	GET  /token                           -> {token}  (JWT plugin)
//	GET  /get-session                     (JWT also in the set-auth-jwt header)
//	POST /change-password                 {currentPassword, newPassword, revokeOtherSessions}
//	POST /delete-user                     {password}
//	POST /sign-out
//
// The session comes back in the set-auth-token header (bearer plugin) or as
// the body's token, and goes out as "Authorization: Bearer <token>". When a
// server only hands it out as a cookie, the cookie is kept and sent back.

// DefaultAuthURL is the Neon Auth URL used when APM_AUTH_URL is not set: the
// managed Better Auth of the APM Sync Neon project. It is public (clients call
// it directly). A build can still override it with
// -ldflags "-X github.com/aaravmaloo/apm/src.DefaultAuthURL=...".
var DefaultAuthURL = "https://ep-misty-sunset-beh53c2f.neonauth.c-9.us-east-2.aws.neon.tech/neondb/auth"

// DefaultSyncURL is the APM Sync API used when APM_SYNC_URL is not set.
const DefaultSyncURL = "https://apm.aaravmaloo.dpdns.org"

// SyncAuthURL is the Neon Auth URL in use.
func SyncAuthURL() string {
	if u := strings.TrimSpace(os.Getenv("APM_AUTH_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return strings.TrimRight(DefaultAuthURL, "/")
}

// SyncServerURL is the APM Sync API URL in use.
func SyncServerURL() string {
	if u := strings.TrimSpace(os.Getenv("APM_SYNC_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultSyncURL
}

var (
	ErrAuthNotConfigured      = errors.New("APM Sync sign-in is not set up in this build. Set APM_AUTH_URL to your Neon Auth URL.")
	ErrAuthInvalidCredentials = errors.New("invalid email or password")
	ErrAuthEmailNotVerified   = errors.New("email not verified")
	ErrAuthUserExists         = errors.New("an account with this email already exists")
	ErrAuthSessionExpired     = errors.New("the APM Sync session ended")
)

// AuthError is an error reply from Neon Auth.
type AuthError struct {
	Status  int
	Code    string
	Message string
}

func (e *AuthError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("auth server error %d", e.Status)
}

func (e *AuthError) Unwrap() error {
	code := strings.ToUpper(e.Code)
	switch {
	case code == "INVALID_EMAIL_OR_PASSWORD" || code == "INVALID_PASSWORD" || code == "INVALID_EMAIL":
		return ErrAuthInvalidCredentials
	case code == "EMAIL_NOT_VERIFIED":
		return ErrAuthEmailNotVerified
	case strings.HasPrefix(code, "USER_ALREADY_EXISTS"):
		return ErrAuthUserExists
	case e.Status == http.StatusUnauthorized:
		return ErrAuthSessionExpired
	}
	return nil
}

// AuthSession is a Neon Auth session.
type AuthSession struct {
	Token         string
	Cookie        string // cookie name when the session is a cookie
	UserID        string
	Email         string
	EmailVerified bool
}

// NeonAuth talks to Neon Auth.
type NeonAuth struct {
	BaseURL string
	HTTP    *http.Client
}

func NewNeonAuth(baseURL string) *NeonAuth {
	return &NeonAuth{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Transport: sharedSyncTransport, Timeout: 30 * time.Second}}
}

type authUser struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
}

type authReply struct {
	Token *string   `json:"token"`
	User  *authUser `json:"user"`
}

func (a *NeonAuth) origin() string {
	u, err := url.Parse(a.BaseURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// do sends one request. Better Auth checks the Origin of some requests and
// rejects them without one (400 MISSING_ORIGIN on Neon Auth). pm is not a
// browser, so it always sends the auth server's own origin, which Better Auth
// trusts. A 403 that still names the origin is retried once.
func (a *NeonAuth) do(ctx context.Context, method, path string, body any, sess *AuthSession) (*http.Response, []byte, error) {
	if a == nil || a.BaseURL == "" {
		return nil, nil, ErrAuthNotConfigured
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, rd)
		if err != nil {
			return nil, nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "apm-pm")
		req.Header.Set("Origin", a.origin())
		if sess != nil && sess.Token != "" {
			if sess.Cookie != "" {
				req.Header.Set("Cookie", sess.Cookie+"="+sess.Token)
			} else {
				req.Header.Set("Authorization", "Bearer "+sess.Token)
			}
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			return nil, nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && attempt == 0 {
			var e struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(data, &e)
			if strings.Contains(strings.ToUpper(e.Code+" "+e.Message), "ORIGIN") {
				continue
			}
		}
		if resp.StatusCode >= 300 {
			return resp, data, authError(resp.StatusCode, data)
		}
		return resp, data, nil
	}
	return nil, nil, errors.New("unreachable")
}

func authError(status int, data []byte) error {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Error   any    `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	ae := &AuthError{Status: status, Code: e.Code, Message: e.Message}
	if m, ok := e.Error.(map[string]any); ok {
		if ae.Code == "" {
			ae.Code, _ = m["code"].(string)
		}
		if ae.Message == "" {
			ae.Message, _ = m["message"].(string)
		}
	}
	return ae
}

// sessionFrom reads the session a sign-in or sign-up handed out.
func sessionFrom(resp *http.Response, data []byte) *AuthSession {
	var r authReply
	_ = json.Unmarshal(data, &r)
	s := &AuthSession{}
	if r.User != nil {
		s.UserID, s.Email, s.EmailVerified = r.User.ID, r.User.Email, r.User.EmailVerified
	}
	// Neon Auth has no bearer plugin: only the signed session cookie
	// authenticates later requests (the unsigned token in the JSON body gets
	// 401 from /token). Prefer a bearer header, then the cookie, then the body.
	if t := strings.TrimSpace(resp.Header.Get("set-auth-token")); t != "" {
		s.Token = t
		return s
	}
	for _, c := range resp.Cookies() {
		if strings.HasSuffix(c.Name, "session_token") && c.Value != "" {
			s.Token, s.Cookie = c.Value, c.Name
			return s
		}
	}
	if r.Token != nil && *r.Token != "" {
		s.Token = *r.Token
	}
	return s
}

// SignUp creates the account. The session is empty when the email has to be
// verified first.
func (a *NeonAuth) SignUp(ctx context.Context, email, authSecret, name string) (*AuthSession, error) {
	resp, data, err := a.do(ctx, http.MethodPost, "/sign-up/email", map[string]any{"email": email, "password": authSecret, "name": name}, nil)
	if err != nil {
		return nil, err
	}
	return sessionFrom(resp, data), nil
}

// SignIn opens a session.
func (a *NeonAuth) SignIn(ctx context.Context, email, authSecret string) (*AuthSession, error) {
	resp, data, err := a.do(ctx, http.MethodPost, "/sign-in/email", map[string]any{"email": email, "password": authSecret}, nil)
	if err != nil {
		return nil, err
	}
	s := sessionFrom(resp, data)
	if s.Token == "" {
		return nil, errors.New("the auth server did not return a session")
	}
	return s, nil
}

// SendVerificationCode emails a new verification code.
func (a *NeonAuth) SendVerificationCode(ctx context.Context, email string) error {
	_, _, err := a.do(ctx, http.MethodPost, "/email-otp/send-verification-otp", map[string]any{"email": email, "type": "email-verification"}, nil)
	return err
}

// VerifyEmail checks the emailed verification code. Some servers sign the
// user in at the same time; the session is empty otherwise.
func (a *NeonAuth) VerifyEmail(ctx context.Context, email, code string) (*AuthSession, error) {
	resp, data, err := a.do(ctx, http.MethodPost, "/email-otp/verify-email", map[string]any{"email": email, "otp": strings.TrimSpace(code)}, nil)
	if err != nil {
		return nil, err
	}
	return sessionFrom(resp, data), nil
}

// Token trades the session for a JWT for the APM Sync API.
func (a *NeonAuth) Token(ctx context.Context, sess *AuthSession) (string, time.Time, error) {
	_, data, err := a.do(ctx, http.MethodGet, "/token", nil, sess)
	if err == nil {
		var r struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(data, &r) == nil && r.Token != "" {
			return r.Token, jwtExpiry(r.Token), nil
		}
	}
	var ae *AuthError
	if err != nil && (!errors.As(err, &ae) || ae.Status != http.StatusNotFound) {
		return "", time.Time{}, err
	}
	// No JWT endpoint: get-session hands the JWT out in a header.
	resp, data, err := a.do(ctx, http.MethodGet, "/get-session", nil, sess)
	if err != nil {
		return "", time.Time{}, err
	}
	if t := strings.TrimSpace(resp.Header.Get("set-auth-jwt")); t != "" {
		return t, jwtExpiry(t), nil
	}
	if strings.TrimSpace(string(data)) == "null" {
		return "", time.Time{}, ErrAuthSessionExpired
	}
	return "", time.Time{}, errors.New("the auth server did not return a token")
}

// ChangePassword changes the Neon Auth password. Other sessions stay signed
// in: the other devices learn about the change from keys.changed.
func (a *NeonAuth) ChangePassword(ctx context.Context, sess *AuthSession, current, next string) (*AuthSession, error) {
	resp, data, err := a.do(ctx, http.MethodPost, "/change-password", map[string]any{"currentPassword": current, "newPassword": next, "revokeOtherSessions": false}, sess)
	if err != nil {
		return nil, err
	}
	s := sessionFrom(resp, data)
	if s.Token == "" {
		s.Token, s.Cookie = sess.Token, sess.Cookie
	}
	return s, nil
}

// AuthProfile is the Neon Auth user's name and avatar.
type AuthProfile struct {
	Name  string `json:"name"`
	Image string `json:"image"` // a data URL, or "" for none
}

// Profile reads the signed-in user's name and image from get-session.
func (a *NeonAuth) Profile(ctx context.Context, sess *AuthSession) (AuthProfile, error) {
	_, data, err := a.do(ctx, http.MethodGet, "/get-session", nil, sess)
	if err != nil {
		return AuthProfile{}, err
	}
	var r struct {
		User *struct {
			Name  string  `json:"name"`
			Image *string `json:"image"`
		} `json:"user"`
	}
	if err := json.Unmarshal(data, &r); err != nil || r.User == nil {
		return AuthProfile{}, ErrAuthSessionExpired
	}
	p := AuthProfile{Name: r.User.Name}
	if r.User.Image != nil {
		p.Image = *r.User.Image
	}
	return p, nil
}

// UpdateProfile changes the user's name and/or image (POST /update-user).
// A nil name leaves it; a nil image leaves it unless clearImage is set,
// which removes it.
func (a *NeonAuth) UpdateProfile(ctx context.Context, sess *AuthSession, name, image *string, clearImage bool) error {
	body := map[string]any{}
	if name != nil {
		body["name"] = *name
	}
	switch {
	case image != nil:
		body["image"] = *image
	case clearImage:
		body["image"] = nil
	}
	_, _, err := a.do(ctx, http.MethodPost, "/update-user", body, sess)
	return err
}

// DeleteUser deletes the Neon Auth user.
func (a *NeonAuth) DeleteUser(ctx context.Context, sess *AuthSession, authSecret string) error {
	_, _, err := a.do(ctx, http.MethodPost, "/delete-user", map[string]any{"password": authSecret}, sess)
	return err
}

// SignOut ends the session.
func (a *NeonAuth) SignOut(ctx context.Context, sess *AuthSession) error {
	_, _, err := a.do(ctx, http.MethodPost, "/sign-out", map[string]any{}, sess)
	return err
}

// jwtExpiry reads exp from a JWT without checking it (the server checks it).
// An unreadable token is treated as good for five minutes.
func jwtExpiry(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var c struct {
				Exp int64 `json:"exp"`
			}
			if json.Unmarshal(b, &c) == nil && c.Exp > 0 {
				return time.Unix(c.Exp, 0)
			}
		}
	}
	return time.Now().Add(5 * time.Minute)
}
