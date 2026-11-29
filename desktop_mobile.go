package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// The phone apps run pm desktop with no Keychain, no browser command and no
// extension, so the app does those jobs itself: pm asks it with a host.request
// event and it answers with touchid.reply. Android runs pm as a child process,
// iOS runs it inside the app (desktop_ios.go).

func onAndroid() bool {
	return runtime.GOOS == "android" || os.Getenv("APM_DESKTOP_PLATFORM") == "android"
}

func onIOS() bool {
	return runtime.GOOS == "ios" || os.Getenv("APM_DESKTOP_PLATFORM") == "ios"
}

func onMobile() bool {
	return onAndroid() || onIOS()
}

const hostRequestTimeout = 10 * time.Minute

// hostRequest emits host.request and waits for the app's touchid.reply.
// Callers must not hold s.mu.
func (s *desktopServer) hostRequest(op string, data map[string]any) touchReply {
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
	frame := map[string]any{"id": id, "op": op}
	for k, v := range data {
		frame[k] = v
	}
	s.emit("host.request", frame)
	select {
	case r := <-ch:
		return r
	case <-time.After(hostRequestTimeout):
		return touchReply{Code: "cancelled"}
	}
}

func (s *desktopServer) setupAndroid() {
	src.OpenURLHook = func(url string) error {
		s.emit("host.openUrl", map[string]any{"url": url})
		return nil
	}
	androidHost = s
}

var androidHost *desktopServer

func biometricMarker() string {
	dir := strings.TrimSpace(os.Getenv("APM_STATE_DIR"))
	if dir == "" {
		dir = filepath.Dir(vaultPath)
	}
	return filepath.Join(dir, "biometric.on")
}

func androidBiometricAvailable() bool {
	return os.Getenv("APM_BIOMETRIC_AVAILABLE") == "1"
}

func androidBiometricConfigured() bool {
	_, err := os.Stat(biometricMarker())
	return err == nil
}

// androidStoreBiometric hands the master password to the app, which encrypts
// it with a fingerprint-bound Android Keystore key.
func androidStoreBiometric(password string) error {
	if androidHost == nil {
		return rpcErr("touchid_unavailable", "Biometric unlock is not available.")
	}
	r := androidHost.hostRequest("biometric.store", map[string]any{"secret": password})
	if !r.OK {
		return biometricReplyErr(r)
	}
	_ = os.MkdirAll(filepath.Dir(biometricMarker()), 0700)
	return os.WriteFile(biometricMarker(), []byte("1"), 0600)
}

func androidDeleteBiometric() error {
	if androidHost != nil {
		androidHost.hostRequest("biometric.delete", nil)
	}
	err := os.Remove(biometricMarker())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func biometricReplyErr(r touchReply) error {
	switch r.Code {
	case "cancelled":
		return rpcErr("touchid_cancelled", "Biometric unlock was cancelled.")
	case "lockout":
		return rpcErr("touchid_locked", "Biometric unlock is locked after too many tries. Unlock with your master password.")
	case "unavailable":
		return rpcErr("touchid_unavailable", "Biometric unlock is not available on this device.")
	case "invalidated":
		_ = os.Remove(biometricMarker())
		if onIOS() {
			return rpcErr("touchid_unavailable", "Face ID changed on this iPhone, so Face ID unlock was turned off. Unlock with your master password, then turn it on again.")
		}
		return rpcErr("touchid_unavailable", "Your fingerprints changed, so biometric unlock was turned off. Unlock with your master password, then turn it on again.")
	}
	if strings.TrimSpace(r.Message) != "" {
		return rpcErr("touchid_failed", r.Message)
	}
	return rpcErr("touchid_failed", "Biometric unlock did not recognise you.")
}

// mobileMessage swaps the macOS wording in engine messages for the phone's.
func mobileMessage(msg string) string {
	if onIOS() {
		return strings.NewReplacer("Touch ID", "Face ID", "this Mac", "this iPhone", "the Keychain", "the iPhone Keychain").Replace(msg)
	}
	return strings.NewReplacer("Touch ID", "Biometric unlock", "this Mac", "this device", "the Keychain", "the Android Keystore").Replace(msg)
}
