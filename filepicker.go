package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// File picking for 'pm vault add': the system's own dialog when there is a
// display, otherwise (over SSH, no display, the dialog missing or failing,
// or --no-gui) a file browser in the terminal.

// errPickerUnavailable means no native dialog could be shown.
var errPickerUnavailable = errors.New("no file dialog available")

// pickFiles returns the chosen paths; none when the user cancelled.
func pickFiles(noGUI bool) ([]string, error) {
	if !noGUI && hasDisplay() {
		paths, err := nativePickFiles()
		if err == nil {
			return paths, nil
		}
	}
	return tuiPickFiles()
}

// hasDisplay reports whether a native dialog can be shown here.
func hasDisplay() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// nativePickFiles shows the system's file dialog. A cancelled dialog returns
// no paths and no error.
func nativePickFiles() ([]string, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("osascript",
			"-e", `set picked to choose file with prompt "Add to the APM Vault" with multiple selections allowed`,
			"-e", `set out to ""`,
			"-e", `repeat with f in picked`,
			"-e", `set out to out & POSIX path of f & linefeed`,
			"-e", `end repeat`,
			"-e", `return out`)
	case "windows":
		cmd = exec.Command("powershell", "-NoProfile", "-STA", "-Command",
			`Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Multiselect = $true; $d.Title = 'Add to the APM Vault'; if ($d.ShowDialog() -eq 'OK') { $d.FileNames -join "`+"`"+`n" }`)
	default:
		if p, err := exec.LookPath("zenity"); err == nil {
			cmd = exec.Command(p, "--file-selection", "--multiple", "--separator=\n", "--title=Add to the APM Vault")
		} else if p, err := exec.LookPath("kdialog"); err == nil {
			cmd = exec.Command(p, "--getopenfilename", ".", "--multiple", "--separate-output", "--title", "Add to the APM Vault")
		} else {
			return nil, errPickerUnavailable
		}
	}
	out, err := cmd.Output()
	if err != nil {
		// The dialogs exit with 1 when cancelled (osascript says -128);
		// anything else is a failure and the terminal picker takes over.
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			if msg := string(ee.Stderr); strings.TrimSpace(msg) == "" || strings.Contains(msg, "(-128)") {
				return nil, nil
			}
		}
		return nil, err
	}
	var paths []string
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			paths = append(paths, line)
		}
	}
	return paths, nil
}
