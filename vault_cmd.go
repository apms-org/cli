package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	src "github.com/aaravmaloo/apm/src"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// pm vault: the Vault (photos, videos, audio) from the terminal. Without an
// account files stay inside the vault; with one they are encrypted and kept
// in APM Sync.

// vaultSession is an unlocked vault with the Vault gate open.
type vaultSession struct {
	h  *cliSyncHost
	sy *src.Syncer
	m  *src.MediaSession
}

// openVaultSession unlocks the vault and, when the Vault lock is on, asks
// for the master password or the Vault password.
func openVaultSession(write bool) *vaultSession {
	h, sy := cliSyncer(write)
	vs := &vaultSession{h: h, sy: sy, m: &src.MediaSession{}}
	lock := h.v.MediaLock
	switch lock.LockMode() {
	case src.MediaLockMaster:
		pw, err := promptPassword("The Vault is locked. Master password: ")
		if err != nil || subtle.ConstantTimeCompare([]byte(pw), []byte(h.pass)) != 1 {
			cliFail("That master password is not correct.")
		}
	case src.MediaLockPassword:
		pw, err := promptPassword("The Vault is locked. Vault password: ")
		if err != nil || !lock.CheckPassword(pw) {
			cliFail("That Vault password is not correct.")
		}
	}
	vs.m.SetGate(true)
	return vs
}

func vaultCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Hour)
}

// vaultFail prints a Vault error in plain words and exits.
func vaultFail(err error) {
	switch {
	case errors.Is(err, src.ErrFilePassword):
		cliFail("That file password is not correct.")
	case errors.Is(err, src.ErrItemExists):
		cliFail("A file with that name is already in the Vault.")
	case src.APIErrorCode(err) == "quota_exceeded":
		cliFail("Your APM account's Vault storage is full. Delete some files and try again.")
	case isOfflineError(err):
		cliFail("Can't reach APM Sync. Check your connection and try again.")
	}
	syncFail(err)
}

// find returns the file matching query: its id (or the start of it) or its
// name, ignoring case.
func (vs *vaultSession) find(query string) src.MediaItem {
	q := strings.ToLower(strings.TrimSpace(query))
	var hits []src.MediaItem
	for _, it := range vs.items() {
		if strings.ToLower(it.Name) == q || it.ID == q {
			return it
		}
		if strings.HasPrefix(it.ID, q) || strings.Contains(strings.ToLower(it.Name), q) {
			hits = append(hits, it)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0]
	case 0:
		cliFail("No file in the Vault matches %q. See 'pm vault ls'.", query)
	}
	names := make([]string, 0, len(hits))
	for _, it := range hits {
		names = append(names, it.Name)
	}
	cliFail("%q matches more than one file: %s.", query, strings.Join(names, ", "))
	return src.MediaItem{}
}

func (vs *vaultSession) items() []src.MediaItem {
	vs.h.mu.Lock()
	defer vs.h.mu.Unlock()
	return vs.h.v.MediaItems()
}

func (vs *vaultSession) remote() bool {
	vs.h.mu.Lock()
	defer vs.h.mu.Unlock()
	return vs.h.v.MediaRemote()
}

// unlockFile asks for a file's own password when it has one.
func (vs *vaultSession) unlockFile(it src.MediaItem) {
	if !it.Locked {
		return
	}
	pw, err := promptPassword(fmt.Sprintf("Password for %s: ", it.Name))
	if err != nil {
		cliFail("%v", err)
	}
	if err := vs.sy.UnlockMediaFile(vs.m, it.ID, pw); err != nil {
		vaultFail(err)
	}
}

// pushed syncs a change right away when the vault has an account.
func (vs *vaultSession) pushed() {
	if !vs.h.v.Sync.Active() {
		return
	}
	ctx, cancel := syncContext()
	defer cancel()
	if err := vs.sy.SyncNow(ctx); err != nil {
		color.Yellow("APM Sync will send this change later: %v", err)
	}
}

func printVaultList(vs *vaultSession) {
	items := vs.items()
	if len(items) == 0 {
		fmt.Println("The Vault is empty. Add a file with 'pm vault add'.")
		return
	}
	width := 4
	for _, it := range items {
		width = max(width, len([]rune(it.Name)))
	}
	width = min(width, 40)
	faint := color.New(color.Faint)
	for _, it := range items {
		name := it.Name
		if r := []rune(name); len(r) > width {
			name = string(r[:width-1]) + "…"
		}
		var tags []string
		if it.Locked {
			tags = append(tags, color.YellowString("password"))
		}
		if it.Remote {
			tags = append(tags, "cloud")
		}
		added := ""
		if t, err := time.Parse(time.RFC3339Nano, it.AddedAt); err == nil {
			added = t.Local().Format("Jan 2 2006")
		}
		fmt.Printf("%s  %-5s  %8s  %s  %s\n",
			color.CyanString("%-*s", width, name), it.Type, humanSize(int(it.Size)), faint.Sprintf("%-11s", added), strings.Join(tags, ", "))
	}
}

func newVaultCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vault",
		Short: "Your private photos, videos and audio",
		Long: "The Vault keeps photos, videos and audio encrypted. Without an APM account they stay inside your vault file; " +
			"with one they are encrypted on this device and stored in APM Sync (500 MB).\n\n" +
			"The Vault lock ('pm vault lock') asks for a password before showing the Vault. It only hides the Vault: " +
			"files stay readable with your master password. A file password ('pm vault passwd') encrypts one file with its own password.",
		Example: "  pm vault\n  pm vault add ~/Pictures/passport.jpg\n  pm vault open passport\n  pm vault get passport -o ~/Desktop/passport.jpg\n  pm vault lock password",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printVaultList(openVaultSession(false))
		},
	}

	ls := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the files in the Vault",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printVaultList(openVaultSession(false))
		},
	}

	var addName string
	var addPassword, noGUI bool
	add := &cobra.Command{
		Use:   "add [path...]",
		Short: "Add photos, videos or audio files",
		Long:  "Add files to the Vault. Without a path, pm opens a file picker: the system's own, or one in the terminal when there is no display (over SSH) or with --no-gui.",
		Run: func(cmd *cobra.Command, args []string) {
			paths := args
			if len(paths) == 0 {
				picked, err := pickFiles(noGUI)
				if err != nil {
					cliFail("%v", err)
				}
				if len(picked) == 0 {
					fmt.Println("No file chosen.")
					return
				}
				paths = picked
			}
			if addName != "" && len(paths) > 1 {
				cliFail("--name works with one file at a time.")
			}
			vs := openVaultSession(true)
			filePassword := ""
			if addPassword {
				filePassword = promptNewPassword("File password: ")
			}
			ctx, cancel := vaultCtx()
			defer cancel()
			for _, p := range paths {
				label := filepath.Base(p)
				_, err := vs.sy.AddMedia(ctx, vs.m, p, src.NewMedia{Name: addName, Password: filePassword}, func(phase string, done, total int) {
					if total > 1 {
						fmt.Printf("\r%s: %s %d%%", label, phase, done*100/total)
					}
				})
				if err != nil {
					fmt.Println()
					vaultFail(err)
				}
				fmt.Print("\r\033[K")
				color.Green("Added %s.", label)
			}
			vs.pushed()
		},
	}
	add.Flags().StringVar(&addName, "name", "", "Name to show in the Vault (one file only)")
	add.Flags().BoolVar(&addPassword, "password", false, "Encrypt the file with its own password (asked for)")
	add.Flags().BoolVar(&noGUI, "no-gui", false, "Use the file picker in the terminal")

	open := &cobra.Command{
		Use:   "open <name>",
		Short: "Open a file with its app, then remove the decrypted copy",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(false)
			it := vs.find(args[0])
			vs.unlockFile(it)
			dir, err := os.MkdirTemp("", "apm-vault-")
			if err != nil {
				cliFail("%v", err)
			}
			defer os.RemoveAll(dir)
			_ = os.Chmod(dir, 0700)
			path := filepath.Join(dir, filepath.Base(it.FileName))
			ctx, cancel := vaultCtx()
			defer cancel()
			if err := vs.sy.ExportMedia(ctx, vs.m, it.ID, path); err != nil {
				vaultFail(err)
			}
			if err := src.OpenURL(path); err != nil {
				cliFail("Could not open the file: %v", err)
			}
			fmt.Printf("Opened %s. Press Enter when you are done to remove the decrypted copy.", it.Name)
			promptLine("")
		},
	}

	var outPath string
	get := &cobra.Command{
		Use:   "get <name>",
		Short: "Save a decrypted copy of a file",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(false)
			it := vs.find(args[0])
			vs.unlockFile(it)
			path := outPath
			if path == "" {
				path = filepath.Base(it.FileName)
			}
			if st, err := os.Stat(path); err == nil && st.IsDir() {
				path = filepath.Join(path, filepath.Base(it.FileName))
			}
			if _, err := os.Stat(path); err == nil && !promptConfirm(fmt.Sprintf("%s exists. Replace it? [y/N] ", path), false) {
				cliFail("Cancelled.")
			}
			ctx, cancel := vaultCtx()
			defer cancel()
			if err := vs.sy.ExportMedia(ctx, vs.m, it.ID, path); err != nil {
				vaultFail(err)
			}
			color.Green("Saved %s to %s.", it.Name, path)
		},
	}
	get.Flags().StringVarP(&outPath, "output", "o", "", "Where to save it (default: the file's name in this folder)")

	rm := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete"},
		Short:   "Delete a file from the Vault",
		Args:    cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(true)
			it := vs.find(args[0])
			if !promptConfirm(fmt.Sprintf("Delete %s from the Vault? [y/N] ", it.Name), false) {
				cliFail("Cancelled.")
			}
			ctx, cancel := vaultCtx()
			defer cancel()
			if err := vs.sy.DeleteMedia(ctx, vs.m, it.ID); err != nil {
				vaultFail(err)
			}
			color.Green("Deleted %s.", it.Name)
			vs.pushed()
		},
	}

	rename := &cobra.Command{
		Use:   "rename <name> <new name>",
		Short: "Rename a file",
		Args:  cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(true)
			it := vs.find(args[0])
			if err := vs.sy.RenameMedia(vs.m, it.ID, args[1]); err != nil {
				vaultFail(err)
			}
			color.Green("Renamed %s to %s.", it.Name, strings.TrimSpace(args[1]))
			vs.pushed()
		},
	}

	var removePassword bool
	passwd := &cobra.Command{
		Use:   "passwd <name>",
		Short: "Set, change or remove a file's own password",
		Long:  "Give a file its own password: it is encrypted with it, and nobody can open the file without it, not even with the master password. --remove takes the password off.",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(true)
			it := vs.find(args[0])
			current := ""
			if it.Locked {
				pw, err := promptPassword("Current file password: ")
				if err != nil {
					cliFail("%v", err)
				}
				current = pw
			} else if removePassword {
				fmt.Printf("%s has no password.\n", it.Name)
				return
			}
			var next *string
			if !removePassword {
				pw := promptNewPassword("New file password: ")
				next = &pw
			}
			ctx, cancel := vaultCtx()
			defer cancel()
			if err := vs.sy.SetMediaPassword(ctx, vs.m, it.ID, next, current); err != nil {
				vaultFail(err)
			}
			if removePassword {
				color.Green("%s no longer has its own password.", it.Name)
			} else {
				color.Green("%s now has its own password. Without it the file can't be opened.", it.Name)
			}
			vs.pushed()
		},
	}
	passwd.Flags().BoolVar(&removePassword, "remove", false, "Remove the file's password")

	lock := &cobra.Command{
		Use:   "lock none|master|password",
		Short: "Choose what unlocks the Vault",
		Long: "Choose what the Vault asks for before it shows your files:\n" +
			"  none      nothing more than the unlocked vault\n" +
			"  master    your master password (or Touch ID in the app)\n" +
			"  password  a separate Vault password\n\n" +
			"The lock only hides the Vault: the files stay readable with your master password.",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{src.MediaLockNone, src.MediaLockMaster, src.MediaLockPassword},
		Run: func(cmd *cobra.Command, args []string) {
			mode := strings.ToLower(strings.TrimSpace(args[0]))
			h, sy := cliSyncer(true)
			cur, err := promptPassword("Master password: ")
			if err != nil || subtle.ConstantTimeCompare([]byte(cur), []byte(h.pass)) != 1 {
				cliFail("That master password is not correct.")
			}
			pw := ""
			if mode == src.MediaLockPassword {
				pw = promptNewPassword("New Vault password: ")
			}
			l, err := src.NewMediaLock(mode, pw, h.v.MediaArgonParams())
			if err != nil {
				cliFail("%s", sentence(err.Error()))
			}
			if l.Mode == src.MediaLockNone && h.v.MediaLock == nil {
				color.Green("The Vault has no lock.")
				return
			}
			h.v.MediaLock = l
			if err := saveCLIVault(h.v, h.pass); err != nil {
				cliSaveError(err)
				os.Exit(1)
			}
			src.LogAction("MEDIA_LOCK_CHANGED", "Vault lock set to "+mode)
			color.Green("The Vault lock is now %s.", mode)
			if h.v.Sync.Active() {
				ctx, cancel := syncContext()
				defer cancel()
				_ = sy.SyncNow(ctx)
			}
		},
	}

	usage := &cobra.Command{
		Use:   "usage",
		Short: "Show how much space the Vault uses",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			vs := openVaultSession(false)
			var total int64
			items := vs.items()
			for _, it := range items {
				total += it.Size
			}
			fmt.Printf("%d file(s), %s.\n", len(items), humanSize(int(total)))
			if !vs.remote() {
				fmt.Println("Stored inside your vault file on this device.")
				return
			}
			ctx, cancel := syncContext()
			defer cancel()
			u, err := vs.sy.MediaUsage(ctx)
			if err != nil {
				vaultFail(err)
			}
			pct := 0.0
			if u.Quota > 0 {
				pct = float64(u.Used) * 100 / float64(u.Quota)
			}
			fmt.Printf("APM Sync storage: %s of %s used (%.0f%%).\n", humanSize(int(u.Used)), humanSize(int(u.Quota)), pct)
		},
	}

	cmd.AddCommand(ls, add, open, get, rm, rename, passwd, lock, usage)
	return cmd
}

// promptNewPassword asks for a new password twice.
func promptNewPassword(prompt string) string {
	pw, err := promptPassword(prompt)
	if err != nil {
		cliFail("%v", err)
	}
	if pw == "" {
		cliFail("The password can't be empty.")
	}
	again, err := promptPassword("Again: ")
	if err != nil {
		cliFail("%v", err)
	}
	if again != pw {
		cliFail("The passwords don't match.")
	}
	return pw
}
