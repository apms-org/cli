package main

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// Methods for the Android autofill service. Apps are matched by an
// androidapp://<package> URL on the login, pages by their registrable domain.

const androidAppScheme = "androidapp://"

type autofillTarget struct {
	WebDomain   string `json:"webDomain"`
	PackageName string `json:"packageName"`
}

func (t autofillTarget) host() string {
	return bridgeHost(t.WebDomain)
}

func (t autofillTarget) appURL() string {
	pkg := strings.TrimSpace(t.PackageName)
	if pkg == "" {
		return ""
	}
	return androidAppScheme + pkg
}

// autofillScore is 3 for the same host, 2 for the same app, 1 for the same
// registrable domain and 0 for no match. A web page is only matched by its
// domain, never by the browser's package.
func autofillScore(t autofillTarget, urls []string) int {
	best := 0
	host := t.host()
	if host != "" {
		site := registrableDomain(host)
		for _, u := range urls {
			if strings.HasPrefix(strings.ToLower(u), androidAppScheme) {
				continue
			}
			h := bridgeHost(u)
			if h == "" {
				continue
			}
			if h == host {
				return 3
			}
			if registrableDomain(h) == site && best < 1 {
				best = 1
			}
		}
		return best
	}
	app := strings.ToLower(t.appURL())
	if app == "" {
		return 0
	}
	for _, u := range urls {
		if strings.EqualFold(strings.TrimSpace(u), app) {
			return 2
		}
	}
	return 0
}

func autofillEntry(s *desktopServer, ix *bridgeIndex, ref src.VaultItemRef, score int) map[string]any {
	sum := s.bridgeSummary(ix, ref)
	kind := "login"
	if ref.Spec.ID == "totp" {
		kind = "code"
	}
	return map[string]any{
		"id":       ref.ID,
		"kind":     kind,
		"title":    sum["title"],
		"username": sum["username"],
		"space":    ref.Space,
		"urls":     sum["urls"],
		"totp":     sum["totpId"] != "" || ref.Spec.ID == "totp",
		"match":    score,
	}
}

// hAutofillMatch lists the logins for an app or page, best match first. With
// query it searches every login instead, and all lists every login.
func hAutofillMatch(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		autofillTarget
		Query string `json:"query"`
		All   bool   `json:"all"`
		Codes bool   `json:"codes"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	ix := newBridgeIndex(s.vault)
	q := strings.ToLower(strings.TrimSpace(in.Query))
	type hit struct {
		entry map[string]any
		score int
		used  int64
	}
	hits := []hit{}
	// For a one-time code field, codes already covered by a listed login are
	// not offered twice.
	covered := map[string]bool{}
	if in.Codes {
		for _, ref := range ix.refs {
			if t, ok := ix.linkedTOTP(ref); ok && t.ID != ref.ID {
				covered[t.ID] = true
			}
		}
	}
	for _, ref := range ix.refs {
		if ref.Spec.ID != "password" && !(in.Codes && ref.Spec.ID == "totp" && !covered[ref.ID]) {
			continue
		}
		if in.Codes && ref.Spec.ID == "password" {
			if _, ok := ix.linkedTOTP(ref); !ok {
				continue
			}
		}
		sum := s.bridgeSummary(ix, ref)
		urls, _ := sum["urls"].([]string)
		if ref.Spec.ID == "totp" {
			urls = appendUniqueURL(urls, toStr(ix.fields[ref.ID]["domain"]))
		}
		score := autofillScore(in.autofillTarget, urls)
		if q != "" {
			text := strings.ToLower(toStr(sum["title"]) + " " + toStr(sum["username"]) + " " + strings.Join(urls, " "))
			if !strings.Contains(text, q) {
				continue
			}
		} else if score == 0 && !in.All {
			continue
		}
		used, _ := sum["used"].(int64)
		hits = append(hits, hit{autofillEntry(s, ix, ref, score), score, used})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].used > hits[j].used
	})
	out := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.entry)
	}
	return map[string]any{"items": out}, nil
}

func currentCode(v *src.Vault, t src.VaultItemRef) any {
	now := time.Now()
	otp := bridgeTOTPCode(bridgeTOTPSecret(v, t), now.Unix()/30)
	if otp == "" {
		return nil
	}
	return map[string]any{"code": otp, "remaining": 30 - int(now.Unix()%30)}
}

// fillLogin returns a login's username, password and current linked code, or
// an Authenticator item's current code, and records the access.
func (s *desktopServer) fillLogin(id string) (map[string]any, error) {
	ix := newBridgeIndex(s.vault)
	ref, ok := ix.find(id)
	if !ok {
		return nil, rpcErr("not_found", "That item no longer exists.")
	}
	if ref.Spec.ID == "totp" {
		code := currentCode(s.vault, ref)
		if code == nil {
			return nil, rpcErr("invalid", "This code's secret is not valid.")
		}
		if err := s.bridgeRecordAccess(ref); err != nil {
			return nil, err
		}
		return map[string]any{"id": ref.ID, "title": bridgeTitle(ref), "username": "", "password": "", "totp": code}, nil
	}
	if ref.Spec.ID != "password" {
		return nil, rpcErr("not_login", "Only logins and codes can be filled.")
	}
	f := ix.fields[ref.ID]
	var code any
	if t, ok := ix.linkedTOTP(ref); ok {
		code = currentCode(s.vault, t)
	}
	if err := s.bridgeRecordAccess(ref); err != nil {
		return nil, err
	}
	return map[string]any{"id": ref.ID, "title": bridgeTitle(ref), "username": toStr(f["username"]), "password": toStr(f["password"]), "totp": code}, nil
}

// hAutofillFill returns what to fill. With link set, the app or page is
// added to the login's URLs first, so it matches next time.
func hAutofillFill(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		autofillTarget
		ID   string `json:"id"`
		Link bool   `json:"link"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	if in.Link {
		if err := s.autofillLink(in.ID, in.autofillTarget); err != nil {
			return nil, err
		}
	}
	return s.fillLogin(in.ID)
}

func (s *desktopServer) autofillLink(id string, t autofillTarget) error {
	if err := s.requireWritable(); err != nil {
		return err
	}
	ref, ok := s.vault.FindItem(id)
	if !ok {
		return rpcErr("not_found", "That item no longer exists.")
	}
	if ref.Spec.ID != "password" {
		return nil
	}
	f := s.vault.ItemRecordFields(ref)
	urls := bridgeList(f["urls"])
	add := t.appURL()
	if h := t.host(); h != "" {
		add = "https://" + h
	}
	if add == "" || autofillScore(t, append(urls, toStr(f["website"]))) >= 2 {
		return nil
	}
	urls = appendUniqueURL(urls, add)
	list := make([]any, 0, len(urls))
	for _, u := range urls {
		list = append(list, u)
	}
	if _, err := s.updateItem(id, map[string]any{"urls": list}, nil, false); err != nil {
		return err
	}
	if err := s.save("Linked " + ref.Title + " to " + add); err != nil {
		return err
	}
	s.emit("vault.changed", map[string]any{"snapshot": s.snapshot()})
	return nil
}

// hAutofillSave saves a login the user typed into another app. It updates the
// password of a matching login with the same username, or adds a new one.
func hAutofillSave(s *desktopServer, p json.RawMessage) (any, error) {
	var in struct {
		autofillTarget
		Title    string `json:"title"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeParams(p, &in); err != nil {
		return nil, err
	}
	if err := s.requireWritable(); err != nil {
		return nil, err
	}
	if in.Password == "" {
		return nil, rpcErr("invalid", "There is no password to save.")
	}
	ix := newBridgeIndex(s.vault)
	for _, ref := range ix.refs {
		if ref.Spec.ID != "password" {
			continue
		}
		f := ix.fields[ref.ID]
		urls := appendUniqueURL([]string{}, toStr(f["website"]))
		urls = appendUniqueURL(urls, bridgeList(f["urls"])...)
		if autofillScore(in.autofillTarget, urls) < 1 || !strings.EqualFold(toStr(f["username"]), in.Username) {
			continue
		}
		if toStr(f["password"]) == in.Password {
			return map[string]any{"id": ref.ID, "updated": false}, nil
		}
		newRef, err := s.updateItem(ref.ID, map[string]any{"password": in.Password}, nil, true)
		if err != nil {
			return nil, err
		}
		if err := s.save("Updated the password of " + newRef.Title + " from autofill"); err != nil {
			return nil, err
		}
		s.emit("vault.changed", map[string]any{"snapshot": s.snapshot()})
		return map[string]any{"id": newRef.ID, "updated": true}, nil
	}
	title := strings.TrimSpace(in.Title)
	website := ""
	urls := []any{}
	if h := in.host(); h != "" {
		website = "https://" + h
		if title == "" {
			title = registrableDomain(h)
		}
	} else if app := in.appURL(); app != "" {
		urls = append(urls, app)
		if title == "" {
			title = in.PackageName
		}
	}
	if title == "" {
		title = "Saved login"
	}
	base := title
	var res any
	for i := 1; ; i++ {
		if i > 1 {
			title = base + " " + strconv.Itoa(i)
		}
		params, _ := json.Marshal(map[string]any{
			"type": "password",
			"f":    map[string]any{"account": title, "username": in.Username, "password": in.Password, "website": website, "urls": urls},
		})
		var err error
		res, err = hItemAdd(s, params)
		if err == nil {
			break
		}
		var re *rpcError
		if i >= 50 || !errors.As(err, &re) || re.Code != "exists" {
			return nil, err
		}
	}
	s.emitChanged(res)
	return map[string]any{"title": title, "updated": false, "added": true}, nil
}
