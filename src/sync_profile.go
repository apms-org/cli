package apm

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// The account profile: the Neon Auth user's name and avatar. It is cached
// in the sync block so account.status needs no network.

const (
	maxProfileName  = 60
	maxProfileImage = 200 * 1024 // bytes of data URL
)

var profileImageURL = regexp.MustCompile(`^data:image/(png|jpeg|webp);base64,`)

// ErrProfileInvalid wraps a profile value that isn't allowed.
var ErrProfileInvalid = errors.New("invalid profile")

type profileError struct{ msg string }

func (e *profileError) Error() string { return e.msg }
func (e *profileError) Unwrap() error { return ErrProfileInvalid }

// ValidateProfileName trims a name and checks it is 1–60 characters.
func ValidateProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > maxProfileName {
		return "", &profileError{"The name must be 1 to 60 characters."}
	}
	return name, nil
}

// ValidateProfileImage checks an avatar: a PNG, JPEG or WebP data URL of
// 200 KB or less.
func ValidateProfileImage(image string) error {
	m := profileImageURL.FindStringIndex(image)
	if m == nil {
		return &profileError{"The picture must be a PNG, JPEG or WebP data URL."}
	}
	if len(image) > maxProfileImage {
		return &profileError{"The picture must be 200 KB or smaller."}
	}
	if _, err := base64.StdEncoding.DecodeString(image[m[1]:]); err != nil {
		return &profileError{"The picture is not valid base64."}
	}
	return nil
}

// RefreshProfile reads the profile from Neon Auth and caches it.
func (s *Syncer) RefreshProfile(ctx context.Context) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if cfg.st.SessionToken == "" {
		return nil
	}
	p, err := cfg.auth().Profile(ctx, cfg.session())
	if err != nil {
		return err
	}
	changed := false
	err = s.update(cfg.st.DeviceID, func(_ *Vault, st *SyncState) error {
		if st.ProfileName != p.Name || st.ProfileImage != p.Image {
			st.ProfileName, st.ProfileImage = p.Name, p.Image
			changed = true
		}
		return nil
	})
	if changed {
		s.emit("account.changed", nil)
	}
	return err
}

// UpdateProfile changes the account's name and/or avatar. A nil name or
// image is left as it is; clearImage removes the avatar.
func (s *Syncer) UpdateProfile(ctx context.Context, name, image *string, clearImage bool) error {
	if name != nil {
		n, err := ValidateProfileName(*name)
		if err != nil {
			return err
		}
		name = &n
	}
	if image != nil {
		if err := ValidateProfileImage(*image); err != nil {
			return err
		}
	}
	if name == nil && image == nil && !clearImage {
		return nil
	}
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if cfg.st.SessionToken == "" {
		return ErrSyncPending
	}
	if err := cfg.auth().UpdateProfile(ctx, cfg.session(), name, image, clearImage); err != nil {
		return err
	}
	err = s.update(cfg.st.DeviceID, func(_ *Vault, st *SyncState) error {
		if name != nil {
			st.ProfileName = *name
		}
		switch {
		case image != nil:
			st.ProfileImage = *image
		case clearImage:
			st.ProfileImage = ""
		}
		return nil
	})
	if err == nil {
		s.emit("account.changed", nil)
	}
	return err
}
