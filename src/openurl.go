package apm

import (
	"os/exec"
	"runtime"
)

// OpenURLHook, when set, opens links instead of the platform's own command.
// The Android app sets it, since a child process there cannot launch a browser.
var OpenURLHook func(url string) error

// OpenURL opens url in the user's browser.
func OpenURL(url string) error {
	if OpenURLHook != nil {
		return OpenURLHook(url)
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
	return exec.Command("xdg-open", url).Start()
}
