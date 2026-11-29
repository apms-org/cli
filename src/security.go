package apm

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

func ChangeProfile(vault *Vault, newProfileName string, masterPassword string, vaultPath string) error {
	profile, ok := Profiles[newProfileName]
	if !ok {
		return fmt.Errorf("unknown profile: %s", newProfileName)
	}
	profile = NormalizeCryptoProfile(profile)

	vault.Profile = newProfileName
	vault.CurrentProfileParams = &profile

	data, err := EncryptVault(vault, masterPassword)
	if err != nil {
		return fmt.Errorf("re-encryption failed: %v", err)
	}

	if err := os.WriteFile(vaultPath, data, 0600); err != nil {
		return fmt.Errorf("failed to save vault: %v", err)
	}

	return nil
}

func GetAvailableProfiles() []string {
	var names []string
	for k := range Profiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func ConfigureAlerts(vault *Vault, enabled bool, email string, masterPassword string, vaultPath string) error {
	vault.AlertsEnabled = enabled
	if enabled && email != "" {
		vault.AlertEmail = email
	}

	data, err := EncryptVault(vault, masterPassword)
	if err != nil {
		return err
	}
	return os.WriteFile(vaultPath, data, 0600)
}

const (
	LevelCritical = 1
	LevelSettings = 2
	LevelAll      = 3
)

// SendAlert sends one of the level-gated alerts (see notice.go) for an
// eventType such as "ENTRY ADDED". details stay on this device: emails carry
// only the alert kind. Event types without an email are ignored.
func SendAlert(vault *Vault, requiredLevel int, eventType, details string) {
	kind, ok := alertEventKinds[eventType]
	if !ok {
		return
	}
	SendAlertNotice(vault, requiredLevel, Notice{Kind: kind})
}

// alertEventKinds maps SendAlert event types to email kinds.
var alertEventKinds = map[string]string{
	"ENTRY ADDED":      NoticeEntryAdded,
	"ENTRY MODIFIED":   NoticeEntryChanged,
	"ENTRY DELETED":    NoticeEntryDeleted,
	"FAILED UNLOCK":    NoticeFailedUnlock,
	"UNUSUAL ACTIVITY": NoticeUnusualActivity,
}

// SendAlertNotice emails n to the alert email when alerts are on and the
// vault's alert level is at least requiredLevel.
func SendAlertNotice(vault *Vault, requiredLevel int, n Notice) {
	if vault == nil || !vault.AlertsEnabled || strings.TrimSpace(vault.AlertEmail) == "" {
		return
	}
	if max(vault.SecurityLevel, 1) < requiredLevel {
		return
	}
	NotifySecurityTo(vault.AlertEmail, n)
}

func maskEmail(email string) string {
	if len(email) <= 4 {
		return "****"
	}
	at := 0
	for i, c := range email {
		if c == '@' {
			at = i
			break
		}
	}
	if at == 0 {
		return "****"
	}
	return string(email[0]) + "****" + email[at:]
}
