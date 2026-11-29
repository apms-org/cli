package apm

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/aaravmaloo/apm/internal/syncfake"
)

func pngDataURL(size int) string {
	raw := make([]byte, size)
	copy(raw, "\x89PNG\r\n\x1a\n")
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw)
}

func TestProfileValidation(t *testing.T) {
	if n, err := ValidateProfileName("  Aarav  "); err != nil || n != "Aarav" {
		t.Fatalf("trim: %q %v", n, err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("é", 61)} {
		if _, err := ValidateProfileName(bad); !errors.Is(err, ErrProfileInvalid) {
			t.Fatalf("name %q should be refused", bad)
		}
	}
	if _, err := ValidateProfileName(strings.Repeat("é", 60)); err != nil {
		t.Fatal("60 characters are allowed")
	}
	if err := ValidateProfileImage(pngDataURL(140 * 1024)); err != nil {
		t.Fatalf("a 140 KB picture is fine: %v", err)
	}
	for _, bad := range []string{
		pngDataURL(160 * 1024), // over 200 KB once base64
		"data:image/gif;base64,R0lGOD",
		"https://example.com/me.png",
		"data:image/png;base64,***",
	} {
		if err := ValidateProfileImage(bad); !errors.Is(err, ErrProfileInvalid) {
			t.Fatalf("image %.40q should be refused", bad)
		}
	}
}

func TestProfileUpdateAndCache(t *testing.T) {
	t.Setenv("APM_STATE_DIR", t.TempDir())
	fake := syncfake.New(t)
	ctx := context.Background()
	h, s := newTestDevice(t, "profile master password", "Mac", nil)
	if err := s.SignUp(ctx, "face@example.com"); err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if st.Profile == nil || st.Profile.Name != "face" || st.Profile.Image != nil {
		t.Fatalf("profile after sign-up: %+v", st.Profile)
	}
	name, img := "  Aarav M  ", pngDataURL(1000)
	if err := s.UpdateProfile(ctx, &name, &img, false); err != nil {
		t.Fatal(err)
	}
	st = s.Status()
	if st.Profile.Name != "Aarav M" || st.Profile.Image == nil || *st.Profile.Image != img {
		t.Fatalf("profile after update: %+v", st.Profile)
	}
	// The status comes from the cache: no call to Neon Auth.
	calls := fake.Calls()
	_ = s.Status()
	if fake.Calls() != calls {
		t.Fatal("account status made a network call")
	}
	// Another device reads it from Neon Auth.
	_, s2 := newTestDevice(t, "profile master password", "Phone", nil)
	if err := s2.SignIn(ctx, "face@example.com"); err != nil {
		t.Fatal(err)
	}
	if p := s2.Status().Profile; p.Name != "Aarav M" || p.Image == nil {
		t.Fatalf("profile on the second device: %+v", p)
	}
	// Removing the picture.
	if err := s.UpdateProfile(ctx, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	if p := s.Status().Profile; p.Image != nil || p.Name != "Aarav M" {
		t.Fatalf("after removing the picture: %+v", p)
	}
	bad := "x"
	if err := s.UpdateProfile(ctx, nil, &bad, false); !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("a bad picture should be refused before any call: %v", err)
	}
	h.read(func(v *Vault) {
		if v.Sync.ProfileName != "Aarav M" || v.Sync.ProfileImage != "" {
			t.Fatal("profile not cached in the sync block")
		}
	})
}
