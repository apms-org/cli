package apm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// CloudPointer is the small local file kept next to where vault.dat would
// live when a device uses cloud-only mode (no local vault.dat on disk).
// It holds no secrets, no master password, no account key and no vault items.
type CloudPointer struct {
	Email      string `json:"email"`
	DeviceID   string `json:"deviceId"`
	DeviceName string `json:"deviceName,omitempty"`
	Platform   string `json:"platform,omitempty"`
	AuthURL    string `json:"authUrl,omitempty"`
	Server     string `json:"server,omitempty"`
	VaultName  string `json:"vaultName,omitempty"`
}

// CloudPointerPath returns the path to cloud.json next to vaultPath.
func CloudPointerPath(vaultPath string) string {
	return filepath.Join(filepath.Dir(vaultPath), "cloud.json")
}

// LoadCloudPointer reads cloud.json next to vaultPath. It returns (nil, false)
// when the file is missing or invalid.
func LoadCloudPointer(vaultPath string) (*CloudPointer, bool) {
	b, err := os.ReadFile(CloudPointerPath(vaultPath))
	if err != nil {
		return nil, false
	}
	var p CloudPointer
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, false
	}
	if strings.TrimSpace(p.Email) == "" {
		return nil, false
	}
	return &p, true
}

// HasCloudPointer reports whether a cloud-only pointer exists next to vaultPath.
func HasCloudPointer(vaultPath string) bool {
	_, ok := LoadCloudPointer(vaultPath)
	return ok
}

// SaveCloudPointer writes cloud.json next to vaultPath atomically.
func SaveCloudPointer(vaultPath string, ptr *CloudPointer) error {
	if ptr == nil || strings.TrimSpace(ptr.Email) == "" {
		return nil
	}
	path := CloudPointerPath(vaultPath)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ptr, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RemoveCloudPointer removes cloud.json next to vaultPath if present.
func RemoveCloudPointer(vaultPath string) error {
	err := os.Remove(CloudPointerPath(vaultPath))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// CloudPointerFromSync builds a CloudPointer from a SyncState and vault name.
func CloudPointerFromSync(st *SyncState, vaultName string) *CloudPointer {
	if st == nil || strings.TrimSpace(st.Email) == "" {
		return nil
	}
	return &CloudPointer{
		Email:      strings.TrimSpace(st.Email),
		DeviceID:   st.DeviceID,
		DeviceName: st.DeviceName,
		Platform:   st.Platform,
		AuthURL:    st.AuthURL,
		Server:     st.Server,
		VaultName:  strings.TrimSpace(vaultName),
	}
}
