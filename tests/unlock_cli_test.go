//go:build darwin || linux

package apm_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	src "github.com/aaravmaloo/apm/src"
)

// runSplit runs pm with stdin and returns stdout, stderr and the exit code.
func (e *ptyEnv) runSplit(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(e.pm, append([]string{"--vault", e.vault}, args...)...)
	cmd.Env = e.env()
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("pm %v: %v", args, err)
	}
	return stdout.String(), stderr.String(), code
}

// editVault opens the test vault with the engine, changes it and saves it.
func (e *ptyEnv) editVault(t *testing.T, pw string, fn func(v *src.Vault)) {
	t.Helper()
	data, err := os.ReadFile(e.vault)
	if err != nil {
		t.Fatal(err)
	}
	v, err := src.DecryptVault(data, pw, 1)
	if err != nil {
		t.Fatal(err)
	}
	fn(v)
	out, err := src.EncryptVault(v, pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.vault, out, 0600); err != nil {
		t.Fatal(err)
	}
}

// Every command prints why the password can't be tried exactly once.
func TestUnlockGuardMessagePrintedOnce(t *testing.T) {
	e := newPTYEnv(t)
	e.setup(t, "github")

	out, errOut, _ := e.runSplit(t, "bad\nbad\nbad\n", "get", "github")
	if n := strings.Count(out+errOut, "Wrong password."); n != 3 {
		t.Fatalf("three wrong passwords, three lines (got %d):\n%s%s", n, out, errOut)
	}
	out, errOut, _ = e.runSplit(t, "bad\n", "get", "github")
	if n := strings.Count(out+errOut, "Wrong password. Try again in 30 seconds."); n != 1 {
		t.Fatalf("the fourth prints its wait once (got %d):\n%s%s", n, out, errOut)
	}
	for _, args := range [][]string{{"get", "github"}, {"unlock"}, {"watchtower"}, {"watchtower", "ignore", "weak:x"}, {"auth", "lockout"}, {"profile", "current"}} {
		out, errOut, _ := e.runSplit(t, ptyMasterPassword+"\n", args...)
		if n := strings.Count(out+errOut, "Too many wrong passwords. Try again in "); n != 1 {
			t.Fatalf("pm %v printed the wait %d times:\n%s%s", args, n, out, errOut)
		}
		if strings.Contains(out+errOut, "Master Password") {
			t.Fatalf("pm %v asked for the password during the wait", args)
		}
	}
}

// With --json, stdout is only JSON: the prompt and the unlock lines go to
// the terminal, or to stderr when there is none.
func TestWatchtowerJSONKeepsPromptOffStdout(t *testing.T) {
	e := newPTYEnv(t)
	e.setup(t, "github")

	check := func(stdout string) {
		t.Helper()
		var rep map[string]any
		if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%q", err, stdout)
		}
		if _, ok := rep["trend"]; !ok || rep["score"] == nil {
			t.Fatalf("report is missing score or trend: %v", rep)
		}
	}

	out, errOut, code := e.runSplit(t, ptyMasterPassword+"\n", "watchtower", "--json")
	if code != 0 || !strings.Contains(errOut, "Master Password") || !strings.Contains(errOut, "Vault unlocked") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
	check(out)

	// A person at a terminal, with stdout piped into another program.
	master, slave, err := openPTY()
	if err != nil {
		t.Skipf("no pseudo-terminal available: %v", err)
	}
	defer master.Close()
	cmd := exec.Command(e.pm, "--vault", e.vault, "watchtower", "--json")
	cmd.Env = e.env()
	var stdout bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, &stdout, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	var seen []byte
	buf := make([]byte, 4096)
	deadline := time.Now().Add(15 * time.Second)
	for !bytes.Contains(seen, []byte("Master Password")) && time.Now().Before(deadline) {
		n, rerr := master.Read(buf)
		seen = append(seen, buf[:n]...)
		if rerr != nil {
			break
		}
	}
	if !bytes.Contains(seen, []byte("Master Password")) {
		_ = cmd.Process.Kill()
		t.Fatalf("the prompt never reached the terminal: %q", seen)
	}
	if _, err := master.Write([]byte(ptyMasterPassword + "\r")); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if _, err := master.Read(buf); err != nil {
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pm watchtower --json: %v", err)
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("pm did not finish")
	}
	check(stdout.String())
}

// pm auth lockout needs a recovery key or trustee shares, and a vault that
// trips it opens again with them.
func TestLockoutCLIRecoversWithShares(t *testing.T) {
	e := newPTYEnv(t)
	e.setup(t, "github")

	e.editVault(t, ptyMasterPassword, func(v *src.Vault) {
		if _, err := src.GenerateOneTimeRecoveryCodes(v, 3); err != nil {
			t.Fatal(err)
		}
	})
	out, errOut, code := e.runSplit(t, ptyMasterPassword+"\n", "auth", "lockout", "5")
	if code != 1 || !strings.Contains(out+errOut, "Set up a recovery key first") {
		t.Fatalf("recovery codes alone are refused (exit %d):\n%s%s", code, out, errOut)
	}

	var shares map[int]string
	e.editVault(t, ptyMasterPassword, func(v *src.Vault) {
		v.SetRecoveryEmail("alice@example.com")
		key := src.GenerateRecoveryKey()
		if err := v.SetRecoveryKey(key, make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
		var err error
		if shares, err = src.SetupRecoveryQuorumWithKey(v, key, 2, 3); err != nil {
			t.Fatal(err)
		}
	})
	if out, errOut, code := e.runSplit(t, ptyMasterPassword+"\n", "auth", "lockout", "5"); code != 0 || !strings.Contains(out, "needs recovery after 5 wrong passwords") {
		t.Fatalf("lockout with shares (exit %d):\n%s%s", code, out, errOut)
	}

	// Five wrong passwords, without waiting out the backoff in between.
	guard := filepath.Join(filepath.Dir(e.vault), ".apm_lock")
	if err := os.WriteFile(guard, []byte(`{"failures":4,"total":4}`), 0600); err != nil {
		t.Fatal(err)
	}
	out, errOut, _ = e.runSplit(t, "bad\n", "get", "github")
	if n := strings.Count(out+errOut, "needs recovery to open"); n != 1 || !strings.Contains(out+errOut, "pm auth quorum-recover") {
		t.Fatalf("the fifth wrong password asks for recovery once (got %d):\n%s%s", n, out, errOut)
	}
	out, errOut, _ = e.runSplit(t, ptyMasterPassword+"\n", "get", "github")
	if !strings.Contains(out+errOut, "needs recovery to open") || strings.Contains(out+errOut, "Master Password") {
		t.Fatalf("the right password is not asked for:\n%s%s", out, errOut)
	}

	const newPw = "NewValidPass456!"
	in := "alice@example.com\n" + shares[1] + "\n" + shares[3] + "\n" + newPw + "\n" + newPw + "\n"
	if out, errOut, code := e.runSplit(t, in, "auth", "quorum-recover"); code != 0 || !strings.Contains(out, "Vault recovered successfully with trustee quorum.") {
		t.Fatalf("quorum-recover (exit %d):\n%s%s", code, out, errOut)
	}
	if out, errOut, _ := e.runSplit(t, newPw+"\n", "auth", "lockout"); !strings.Contains(out, "needs recovery after 5 wrong passwords") || !strings.Contains(errOut, "Vault unlocked") {
		t.Fatalf("the new password opens the vault and the lockout stays:\n%s%s", out, errOut)
	}

	if out, errOut, _ := e.runSplit(t, newPw+"\n", "auth", "reset"); !strings.Contains(out, "Lockout off") {
		t.Fatalf("auth reset turns the lockout off:\n%s%s", out, errOut)
	}
	data, _ := os.ReadFile(e.vault)
	if src.ReadVaultLockoutAfter(data) != 0 {
		t.Fatal("the header still asks for recovery")
	}
}
