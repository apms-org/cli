package apm

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type goldenTypes struct {
	Categories []ItemGroup `json:"categories"`
	Types      []struct {
		ItemPresentation
		Cat       string  `json:"cat"`
		Primary   *string `json:"primary"`
		Subtitles []struct {
			Fields   map[string]any `json:"fields"`
			Subtitle string         `json:"subtitle"`
		} `json:"subtitles"`
	} `json:"types"`
}

// The desktop app's types.js and this registry must describe the same
// types until the app reads types.list. Regenerate the golden file with
// node scripts/item-types-golden.mjs.
func TestItemPresentationsMatchDesktopRegistry(t *testing.T) {
	raw, err := os.ReadFile("../testdata/item_types.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g goldenTypes
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g.Categories, ItemGroups) {
		t.Errorf("groups differ:\n got %+v\nwant %+v", ItemGroups, g.Categories)
	}
	if len(g.Types) != len(ItemPresentations) {
		t.Fatalf("%d types, golden has %d", len(ItemPresentations), len(g.Types))
	}
	for i, want := range g.Types {
		got := ItemPresentations[i]
		w := want.ItemPresentation
		w.Group = want.Cat
		w.Primary = ""
		if want.Primary != nil {
			w.Primary = *want.Primary
		}
		// Sections are for the phone editors; desktop's registry has none.
		got.Fields = append([]ItemField(nil), got.Fields...)
		for j := range got.Fields {
			got.Fields[j].Section = ""
		}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("type %d differs:\n got %+v\nwant %+v", i, got, w)
		}
		for _, c := range want.Subtitles {
			if s := ItemSubtitle(w.ID, c.Fields); s != c.Subtitle {
				t.Errorf("%s subtitle for %v = %q, want %q", w.ID, c.Fields, s, c.Subtitle)
			}
		}
	}
}

func TestEveryEngineTypeHasAPresentation(t *testing.T) {
	for _, spec := range ItemTypes {
		p, ok := presentationByID[spec.ID]
		if !ok {
			t.Errorf("engine type %s has no presentation", spec.ID)
			continue
		}
		if p.TitleKey != spec.TitleKey {
			t.Errorf("%s title key %q, engine uses %q", spec.ID, p.TitleKey, spec.TitleKey)
		}
	}
}

func TestItemTitleFallsBackToLabel(t *testing.T) {
	if got := ItemTitle("password", map[string]any{"account": "GitHub"}); got != "GitHub" {
		t.Errorf("got %q", got)
	}
	if got := ItemTitle("password", map[string]any{}); got != "Login" {
		t.Errorf("got %q", got)
	}
	if got := ItemTitle("nope", map[string]any{}); got != "Secure note" {
		t.Errorf("got %q", got)
	}
}

// Cases worked through the desktop app's hostOf/iconKey (GUI lib/icons.js).
func TestIconHostMatchesDesktop(t *testing.T) {
	cases := map[string]string{
		"github.com":                   "github.com",
		"https://www.GitHub.com/login": "github.com",
		"  example.org.  ":             "example.org",
		"mail.google.com/path?x=1":     "mail.google.com",
		"http://10.0.0.1":              "",
		"localhost:3000":               "",
		"foo":                          "",
		"router.local":                 "",
		"api.internal":                 "",
		"ftp://files.example.com":      "",
		"androidapp://com.example":     "",
		"[::1]":                        "",
		"":                             "",
	}
	for in, want := range cases {
		if got := IconHost(in); got != want {
			t.Errorf("IconHost(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ItemIconHost("password", map[string]any{"website": " ", "urls": []any{"", "https://www.stripe.com/x"}}); got != "stripe.com" {
		t.Errorf("urls fallback: %q", got)
	}
	if got := ItemIconHost("totp", map[string]any{"domain": "proton.me"}); got != "proton.me" {
		t.Errorf("totp domain: %q", got)
	}
	if got := ItemIconHost("password", map[string]any{"domain": "proton.me"}); got != "" {
		t.Errorf("only authenticator items use domain: %q", got)
	}
}
