package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	src "github.com/aaravmaloo/apm/src"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// pm account and pm sync: APM Sync from the terminal. Sync is optional; a
// vault without an account never talks to the network.

const syncOptionalNote = "APM Sync is optional and off by default. Without an account, pm keeps the vault on this device only and makes no network calls. " +
	"With an account, the vault is end-to-end encrypted on your devices before it is uploaded: the server never sees your items or your master password."

// cliSyncHost is a SyncHost over a vault the CLI unlocked.
type cliSyncHost struct {
	mu       sync.Mutex
	v        *src.Vault
	pass     string
	readonly bool
	// resync is set when the cloud hook changed items after a sync, so the
	// command syncs once more to push them.
	resync bool
}

func (h *cliSyncHost) UseVault(fn func(v *src.Vault, password string) (bool, error)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.v == nil {
		return src.ErrSyncLocked
	}
	save, err := fn(h.v, h.pass)
	if save {
		if h.readonly || h.v.IsNewerFormat() {
			return errors.New("the vault is read-only, so APM Sync can't save to it")
		}
		data, serr := src.EncryptVault(h.v, h.pass)
		if serr != nil {
			return serr
		}
		// Saved without the after-save hook: this save is the sync's own.
		if werr := os.WriteFile(vaultPath, data, 0600); werr != nil {
			return werr
		}
		_ = src.RecordLGitCommit(vaultPath, data, "SYNC")
	}
	return err
}

// cliSyncer unlocks the vault (prompting when needed) and returns a syncer.
func cliSyncer(write bool) (*cliSyncHost, *src.Syncer) {
	pass, v, readonly, err := src_unlockVault()
	if err != nil {
		cliFail("%v", err)
	}
	if write && (readonly || v.IsNewerFormat()) {
		cliFail("Vault is in READ-ONLY mode. Cannot change APM Sync.")
	}
	h := &cliSyncHost{v: v, pass: pass, readonly: readonly}
	return h, newCLISyncer(h)
}

// cliConvertedNotice is shown once after a device moved to cloud-only.
const cliConvertedNotice = "Your vault now lives in APM Sync. This device keeps an encrypted offline copy instead of vault.dat, and Vault files are stored in the cloud."

// newCLISyncer is a syncer over h that, like the app, keeps a signed-in
// device cloud-only: after a sync it moves Vault files to object storage and
// replaces vault.dat with cloud.json and the offline copy.
func newCLISyncer(h *cliSyncHost) *src.Syncer {
	sy := src.NewSyncer(h)
	if v := h.v; v.Sync.SignedIn() && !v.Sync.CloudOnly && !h.readonly && !v.IsNewerFormat() {
		v.Sync.CloudOnly = true
		v.Sync.Notice = cliConvertedNotice
	}
	sy.OnCloudSynced = func(st *src.SyncState) { cliCloudSynced(h, sy, st) }
	sy.OnCloudRevoked = func() {
		h.mu.Lock()
		h.v = nil
		h.mu.Unlock()
		src.RemoveCloudFiles(homeVault())
		color.Yellow("This device was removed from your APM account, so its offline copy was erased.")
	}
	return sy
}

func cliCloudSynced(h *cliSyncHost, sy *src.Syncer, st *src.SyncState) {
	if h.readonly {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	moved, err := sy.UploadInlineMedia(ctx, nil)
	cancel()
	if err != nil {
		color.Yellow("Vault files will move to APM Sync later: %v", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.v == nil {
		return
	}
	h.resync = h.resync || moved > 0
	name := ""
	if h.v.Desktop != nil {
		name = h.v.Desktop.Name
	}
	if err := src.SaveCloudPointer(homeVault(), src.CloudPointerFromSync(st, name)); err != nil {
		return
	}
	if !src.VaultExists(homeVault()) && src.HasCloudCache(homeVault()) {
		return
	}
	data, err := src.EncryptVault(h.v, h.pass)
	if err != nil || src.WriteCloudCache(homeVault(), data) != nil {
		return
	}
	_ = os.Remove(homeVault())
	vaultPath = src.CloudCachePath(homeVault())
	fmt.Println(cliConvertedNotice)
}

// syncAgain runs one more sync when the cloud hook changed items.
func syncAgain(ctx context.Context, h *cliSyncHost, sy *src.Syncer) {
	h.mu.Lock()
	again := h.resync
	h.resync = false
	h.mu.Unlock()
	if again {
		_ = sy.SyncNow(ctx)
	}
}

func syncContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// syncFail prints an engine error in plain words and exits.
func syncFail(err error) {
	var ae *src.APIError
	switch {
	case errors.Is(err, src.ErrSyncNotSignedIn):
		cliFail("This vault is not signed in to APM Sync. Run 'pm account signup' or 'pm account login'.")
	case errors.As(err, &ae):
		cliFail("%s", sentence(ae.Error()))
	}
	cliFail("%s", sentence(err.Error()))
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func printSyncStatus(st src.SyncStatus) {
	if !st.SignedIn {
		fmt.Println("APM Sync: " + color.New(color.Faint).Sprint("not signed in"))
		fmt.Println("  Sync is optional. Run 'pm account signup' to create an account or 'pm account login' to use one.")
		return
	}
	fmt.Printf("APM Sync: %s\n", color.CyanString(st.Email))
	fmt.Printf("  Server:  %s\n", st.Server)
	if st.Device != nil {
		status := st.Device.Status
		switch status {
		case src.DeviceStatusApproved:
			status = color.GreenString("approved")
		case src.DeviceStatusPending:
			status = color.YellowString("waiting for approval")
		}
		fmt.Printf("  Device:  %s (%s)\n", st.Device.Name, status)
		if len(st.Device.Words) > 0 {
			fmt.Printf("  Words:   %s\n", color.New(color.Bold).Sprint(strings.Join(st.Device.Words, " ")))
		}
	}
	state := st.Sync.State
	if !st.Sync.Enabled {
		state = "off"
	}
	line := fmt.Sprintf("  Sync:    %s", state)
	if st.Sync.LastSync > 0 {
		line += ", last synced " + time.UnixMilli(st.Sync.LastSync).Format("Jan 2 15:04")
	}
	fmt.Println(line)
	if st.Sync.Error != "" {
		fmt.Println("  " + color.YellowString(st.Sync.Error))
	}
	switch {
	case st.NeedsEmailVerification:
		fmt.Println(color.YellowString("  Check your email for a code, then run 'pm account verify <code>'."))
	case st.KeysChanged:
		fmt.Println(color.YellowString("  The master password was changed on another device. Run 'pm account update-password'."))
	case st.Device != nil && st.Device.Status == src.DeviceStatusPending:
		fmt.Println("  Approve this device on one of your other devices (check the words match),")
		fmt.Println("  or run 'pm account link <code>' with a code from 'pm account link' on an approved device,")
		fmt.Println("  or run 'pm account verify' to get a code by email.")
	}
}

func newAccountCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "account",
		Short: "Optional APM Sync account: sign up, sign in, devices",
		Long: "Manage the optional APM Sync account that keeps this vault in sync across your devices.\n\n" + syncOptionalNote + "\n\n" +
			"The account uses this vault's master password. Every device on the account uses the same master password.",
		Example: "  pm account signup me@example.com\n  pm account login me@example.com\n  pm account status\n  pm account devices\n  pm account link\n  pm account logout",
	}
	var asJSON bool

	var cloudOnly bool // kept for old scripts: every account is cloud-only
	signup := &cobra.Command{
		Use:   "signup [email]",
		Short: "Create an APM Sync account with this vault's master password",
		Long:  "Create an APM Sync account. The account uses this vault's master password; pm never sends the password itself.\n\n" + syncOptionalNote,
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			email := argOrPrompt(args, "Email: ")
			h, sy := cliSyncer(true)
			ctx, cancel := syncContext()
			defer cancel()
			fmt.Println("Creating the account...")
			if err := sy.SignUp(ctx, email); err != nil {
				syncFail(err)
			}
			st := sy.Status()
			if st.NeedsEmailVerification {
				fmt.Printf("We sent a code to %s.\n", email)
				code := promptLine("Code (Enter to do this later): ")
				if strings.TrimSpace(code) == "" {
					color.Yellow("Run 'pm account verify <code>' when you have it.")
					return
				}
				if err := sy.VerifyEmail(ctx, code); err != nil {
					syncFail(err)
				}
			}
			color.Green("Signed in to APM Sync as %s.", email)
			syncOnceAfter(h, sy)
		},
	}
	signup.Flags().BoolVar(&cloudOnly, "cloud-only", false, "No effect: every account is cloud-only")
	_ = signup.Flags().MarkHidden("cloud-only")

	login := &cobra.Command{
		Use:     "login [email]",
		Aliases: []string{"signin"},
		Short:   "Sign this vault in to an existing APM Sync account",
		Long:    "Sign this vault in to an existing APM Sync account. The vault's master password is used; it must be the account's.\n\n" + syncOptionalNote,
		Args:    cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			email := argOrPrompt(args, "Email: ")
			h, sy := cliSyncer(true)
			ctx, cancel := syncContext()
			defer cancel()
			if err := sy.SignIn(ctx, email); err != nil {
				syncFail(err)
			}
			st := sy.Status()
			color.Green("Signed in to APM Sync as %s.", st.Email)
			if st.Device != nil && st.Device.Status == src.DeviceStatusApproved && !st.NeedsEmailVerification {
				syncOnceAfter(h, sy)
				return
			}
			printSyncStatus(st)
		},
	}

	logout := &cobra.Command{
		Use:     "logout",
		Aliases: []string{"signout"},
		Short:   "Sign out of APM Sync on this device (the vault stays)",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(true)
			cloud := vaultPath != homeVault()
			if cloud && !promptConfirm("This device only keeps an offline copy of the vault, and signing out erases it. Your vault stays in APM Sync. Sign out? [y/N] ", false) {
				cliFail("Cancelled.")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := sy.SignOut(ctx); err != nil {
				syncFail(err)
			}
			if cloud {
				src.RemoveCloudFiles(homeVault())
				color.Green("Signed out of APM Sync. This device's offline copy was erased.")
				return
			}
			color.Green("Signed out of APM Sync. The vault stays on this device.")
		},
	}

	status := &cobra.Command{
		Use:   "status",
		Short: "Show the APM Sync account and this device",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(false)
			st := sy.Status()
			if asJSON {
				printJSON(st)
				return
			}
			printSyncStatus(st)
		},
	}
	status.Flags().BoolVar(&asJSON, "json", false, "Print the status as JSON")

	var wipeOtherDevices bool // kept for old scripts: other devices are always wiped
	del := &cobra.Command{
		Use:   "delete",
		Short: "Delete the APM account and keep the vault on this device only",
		Long: "Delete the APM account: its devices, synced items and Vault files on the server.\n\n" +
			"This device downloads every Vault file first and keeps the whole vault as a normal vault.dat. " +
			"Every other device on the account removes its copy.",
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			h, sy := cliSyncer(true)
			st := sy.Status()
			if !st.SignedIn {
				syncFail(src.ErrSyncNotSignedIn)
			}
			color.Yellow("This deletes the APM account %s: its devices, synced items and Vault files on the server.", st.Email)
			color.Yellow("Every other device on the account will erase its copy of the vault.")
			fmt.Printf("This device downloads your Vault files and keeps the vault in %s.\n", homeVault())
			if !strings.EqualFold(strings.TrimSpace(promptLine("Type the account's email to confirm: ")), st.Email) {
				cliFail("Cancelled.")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			defer cancel()
			err := sy.DeleteAccount(ctx, func(phase string, done, total int) {
				if total > 0 {
					fmt.Printf("\rDownloading Vault files: %d/%d", done, total)
					if done == total {
						fmt.Println()
					}
				}
			})
			if err != nil {
				syncFail(err)
			}
			h.mu.Lock()
			data, err := src.EncryptVault(h.v, h.pass)
			if err == nil {
				err = src.SaveVault(homeVault(), data)
			}
			h.mu.Unlock()
			if err != nil {
				cliSaveError(err)
				os.Exit(1)
			}
			src.RemoveCloudFiles(homeVault())
			vaultPath = homeVault()
			color.Green("The APM account was deleted. Your vault is saved on this device at %s.", homeVault())
		},
	}
	del.Flags().BoolVar(&wipeOtherDevices, "wipe-other-devices", true, "No effect: other devices are always wiped")
	_ = del.Flags().MarkHidden("wipe-other-devices")

	devices := &cobra.Command{
		Use:   "devices",
		Short: "List the devices on the account",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(false)
			ctx, cancel := syncContext()
			defer cancel()
			list, err := sy.Devices(ctx)
			if err != nil {
				syncFail(err)
			}
			if asJSON {
				out := []map[string]any{}
				for _, d := range list {
					out = append(out, src.DeviceView(d))
				}
				printJSON(map[string]any{"devices": out})
				return
			}
			self := sy.Status().Device
			for _, d := range list {
				status := d.Status
				switch status {
				case src.DeviceStatusApproved:
					status = color.GreenString(status)
				case src.DeviceStatusPending:
					status = color.YellowString(status) + "  words: " + strings.Join(d.Words, " ")
				}
				me := ""
				if self != nil && d.ID == self.ID {
					me = color.CyanString(" (this device)")
				}
				fmt.Printf("%s  %s (%s)%s  %s\n", shortID(d.ID), d.Name, d.Platform, me, status)
			}
		},
	}
	devices.Flags().BoolVar(&asJSON, "json", false, "Print the devices as JSON")

	decide := func(use, short string, run func(ctx context.Context, sy *src.Syncer, d src.SyncDevice) error, done string) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <device>",
			Short: short,
			Long:  short + ". The device is its id (or the start of it) or its name, from 'pm account devices'.",
			Args:  cobra.ExactArgs(1),
			Run: func(cmd *cobra.Command, args []string) {
				_, sy := cliSyncer(false)
				ctx, cancel := syncContext()
				defer cancel()
				d := findSyncDevice(ctx, sy, args[0])
				if err := run(ctx, sy, d); err != nil {
					syncFail(err)
				}
				color.Green(done, d.Name)
			},
		}
	}
	approve := decide("approve", "Approve a device that is waiting", func(ctx context.Context, sy *src.Syncer, d src.SyncDevice) error {
		if len(d.Words) > 0 {
			fmt.Printf("%s shows: %s\n", d.Name, color.New(color.Bold).Sprint(strings.Join(d.Words, " ")))
			if !promptConfirm("Do the words match? [y/N] ", false) {
				return errors.New("not approved: the words must match")
			}
		}
		_, err := sy.ApproveDevice(ctx, d.ID)
		return err
	}, "%s can sync now.")
	deny := decide("deny", "Turn away a device that is waiting", func(ctx context.Context, sy *src.Syncer, d src.SyncDevice) error {
		return sy.DenyDevice(ctx, d.ID)
	}, "%s was turned away.")
	revoke := decide("revoke", "Remove a device from the account", func(ctx context.Context, sy *src.Syncer, d src.SyncDevice) error {
		return sy.RevokeDevice(ctx, d.ID)
	}, "%s was removed from the account.")

	link := &cobra.Command{
		Use:   "link [code]",
		Short: "Make a link code for a new device, or use one on this device",
		Long: "Without a code, on an approved device: make a link code (valid for 10 minutes, once) that approves a new device.\n" +
			"With a code, on a device waiting for approval: approve this device with it. The code can be the apm-link: text or just the code.",
		Args: cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(false)
			ctx, cancel := syncContext()
			defer cancel()
			if len(args) == 1 {
				if err := sy.RedeemLink(ctx, strings.ReplaceAll(args[0], " ", "")); err != nil {
					syncFail(err)
				}
				color.Green("This device is approved and can sync.")
				return
			}
			payload, code, exp, err := sy.CreateLink(ctx)
			if err != nil {
				syncFail(err)
			}
			if asJSON {
				printJSON(map[string]any{"payload": payload, "code": code, "expiresAt": exp.UTC().Format(time.RFC3339)})
				return
			}
			fmt.Printf("Link code: %s\n", color.New(color.Bold).Sprint(code))
			fmt.Printf("On the new device, sign in, then run: pm account link %s\n", payload)
			fmt.Printf("Valid until %s, once.\n", exp.Local().Format("15:04"))
		},
	}
	link.Flags().BoolVar(&asJSON, "json", false, "Print the code as JSON")

	verify := &cobra.Command{
		Use:   "verify [code]",
		Short: "Enter an emailed code: for the sign-up email, or to approve this device",
		Long: "After sign-up, enter the code sent to your email to finish creating the account.\n" +
			"On a device waiting for approval, run it without a code to get a 6-digit code by email, then enter it.",
		Args: cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			h, sy := cliSyncer(true)
			ctx, cancel := syncContext()
			defer cancel()
			st := sy.Status()
			if !st.SignedIn {
				syncFail(src.ErrSyncNotSignedIn)
			}
			code := ""
			if len(args) == 1 {
				code = args[0]
			}
			if st.NeedsEmailVerification {
				if code == "" {
					if err := sy.ResendVerification(ctx); err != nil {
						syncFail(err)
					}
					code = promptLine(fmt.Sprintf("We sent a code to %s. Code: ", st.Email))
				}
				if err := sy.VerifyEmail(ctx, code); err != nil {
					syncFail(err)
				}
				color.Green("Email verified.")
				if s := sy.Status(); s.Device != nil && s.Device.Status == src.DeviceStatusApproved {
					syncOnceAfter(h, sy)
				} else {
					printSyncStatus(s)
				}
				return
			}
			if st.Device != nil && st.Device.Status == src.DeviceStatusApproved {
				color.Green("This device is already approved.")
				return
			}
			if code == "" {
				if err := sy.SendDeviceCode(ctx); err != nil {
					syncFail(err)
				}
				code = promptLine(fmt.Sprintf("We sent a 6-digit code to %s. Code: ", st.Email))
			}
			if err := sy.VerifyDeviceCode(ctx, code); err != nil {
				syncFail(err)
			}
			color.Green("This device is approved.")
			syncOnceAfter(h, sy)
		},
	}

	update := &cobra.Command{
		Use:   "update-password",
		Short: "Use the master password that was changed on another device",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			h, sy := cliSyncer(true)
			next, err := promptPassword("The account's new master password: ")
			if err != nil {
				cliFail("%v", err)
			}
			ctx, cancel := syncContext()
			defer cancel()
			upd, err := sy.CheckNewPassword(ctx, next)
			if err != nil {
				syncFail(err)
			}
			h.mu.Lock()
			src.AdoptSyncState(h.v, upd)
			data, err := src.UpdateMasterPassword(h.v, h.pass, next)
			if err == nil {
				err = src.SaveVault(vaultPath, data)
			}
			h.mu.Unlock()
			if err != nil {
				cliSaveError(err)
				os.Exit(1)
			}
			_ = src.KillSession()
			src.LogAction("MASTER_PASSWORD_CHANGED", "Changed on another APM Sync device")
			color.Green("This vault now uses the new master password.")
			syncTouchIDCredential(next)
		},
	}

	var profileName, profileImage string
	var removeImage bool
	profile := &cobra.Command{
		Use:   "profile",
		Short: "Show or change the account's name and picture",
		Long: "Show the account's name and picture, or change them.\n\n" +
			"--image takes a PNG, JPEG or WebP file of 200 KB or less; --remove-image removes the picture.",
		Example: "  pm account profile\n  pm account profile --name \"Aarav\"\n  pm account profile --image ~/me.png\n  pm account profile --remove-image",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(cmd.Flags().Changed("name") || profileImage != "" || removeImage)
			if !sy.Status().SignedIn {
				syncFail(src.ErrSyncNotSignedIn)
			}
			ctx, cancel := syncContext()
			defer cancel()
			var name, image *string
			if cmd.Flags().Changed("name") {
				name = &profileName
			}
			if profileImage != "" {
				url, err := imageDataURL(profileImage)
				if err != nil {
					cliFail("%v", err)
				}
				image = &url
			}
			if name != nil || image != nil || removeImage {
				if err := sy.UpdateProfile(ctx, name, image, removeImage); err != nil {
					syncFail(err)
				}
				color.Green("Profile updated.")
			} else {
				_ = sy.RefreshProfile(ctx)
			}
			p := sy.Status().Profile
			if asJSON {
				printJSON(p)
				return
			}
			fmt.Printf("Name:    %s\n", p.Name)
			if p.Image != nil {
				fmt.Printf("Picture: set (%d KB)\n", (len(*p.Image)+1023)/1024)
			} else {
				fmt.Println("Picture: none")
			}
		},
	}
	profile.Flags().StringVar(&profileName, "name", "", "Set the account's name (1 to 60 characters)")
	profile.Flags().StringVar(&profileImage, "image", "", "Set the picture from a PNG, JPEG or WebP file")
	profile.Flags().BoolVar(&removeImage, "remove-image", false, "Remove the picture")
	profile.Flags().BoolVar(&asJSON, "json", false, "Print the profile as JSON")
	profile.MarkFlagsMutuallyExclusive("image", "remove-image")

	cmd.AddCommand(signup, login, logout, status, del, devices, approve, deny, revoke, link, verify, update, profile)
	return cmd
}

func newSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Optional APM Sync: sync now, turn it on or off, see its status",
		Long: "Sync this vault with your other devices through APM Sync.\n\n" + syncOptionalNote + "\n\n" +
			"Sign in first with 'pm account signup' or 'pm account login'. While sync is on, pm syncs in the background after it changes the vault.",
	}
	var asJSON, background bool
	now := &cobra.Command{
		Use:   "now",
		Short: "Sync now",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			if background {
				runBackgroundSync()
				return
			}
			h, sy := cliSyncer(false)
			ctx, cancel := syncContext()
			defer cancel()
			err := sy.SyncNow(ctx)
			if err == nil {
				syncAgain(ctx, h, sy)
			}
			st := sy.Status()
			if asJSON {
				printJSON(st)
				if err != nil {
					os.Exit(1)
				}
				return
			}
			switch {
			case errors.Is(err, src.ErrSyncOff):
				cliFail("Sync is off. Turn it on with 'pm sync on'.")
			case errors.Is(err, src.ErrSyncPending):
				printSyncStatus(st)
				os.Exit(1)
			case err != nil:
				syncFail(err)
			}
			color.Green("Synced.")
			if st.KeysChanged {
				color.Yellow("The master password was changed on another device. Run 'pm account update-password'.")
			}
		},
	}
	now.Flags().BoolVar(&asJSON, "json", false, "Print the status as JSON")
	now.Flags().BoolVar(&background, "background", false, "Sync quietly with the current session, for pm's own use")
	_ = now.Flags().MarkHidden("background")

	set := func(on bool) *cobra.Command {
		use, short := "off", "Turn sync off on this device (the account stays signed in)"
		if on {
			use, short = "on", "Turn sync back on on this device"
		}
		return &cobra.Command{
			Use:   use,
			Short: short,
			Args:  cobra.NoArgs,
			Run: func(cmd *cobra.Command, args []string) {
				h, sy := cliSyncer(true)
				if err := sy.SetEnabled(on); err != nil {
					syncFail(err)
				}
				if on {
					color.Green("Sync is on.")
					syncOnceAfter(h, sy)
				} else {
					color.Green("Sync is off on this device.")
				}
			},
		}
	}
	status := &cobra.Command{
		Use:   "status",
		Short: "Show whether sync is on and when it last ran",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_, sy := cliSyncer(false)
			st := sy.Status()
			if asJSON {
				printJSON(st)
				return
			}
			printSyncStatus(st)
		},
	}
	status.Flags().BoolVar(&asJSON, "json", false, "Print the status as JSON")
	cmd.AddCommand(now, set(true), set(false), status)
	return cmd
}

// imageDataURL reads a picture file as a data URL.
func imageDataURL(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	mime := http.DetectContentType(data)
	switch mime {
	case "image/png", "image/jpeg", "image/webp":
	default:
		return "", fmt.Errorf("the picture must be a PNG, JPEG or WebP file, not %s", mime)
	}
	url := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
	if err := src.ValidateProfileImage(url); err != nil {
		return "", err
	}
	return url, nil
}

func argOrPrompt(args []string, prompt string) string {
	if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	v := strings.TrimSpace(promptLine(prompt))
	if v == "" {
		cliFail("An email is required.")
	}
	return v
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// findSyncDevice finds a device by id, id prefix or name.
func findSyncDevice(ctx context.Context, sy *src.Syncer, query string) src.SyncDevice {
	list, err := sy.Devices(ctx)
	if err != nil {
		syncFail(err)
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var hits []src.SyncDevice
	for _, d := range list {
		if strings.ToLower(d.ID) == q {
			return d
		}
		if strings.HasPrefix(strings.ToLower(d.ID), q) || strings.EqualFold(d.Name, q) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0]
	case 0:
		cliFail("No device matches %q. See 'pm account devices'.", query)
	default:
		cliFail("%q matches more than one device. Use more of its id.", query)
	}
	return src.SyncDevice{}
}

// syncOnceAfter runs a first sync after the account changed, and says how
// it went without failing the command.
func syncOnceAfter(h *cliSyncHost, sy *src.Syncer) {
	ctx, cancel := syncContext()
	defer cancel()
	err := sy.SyncNow(ctx)
	if err == nil {
		syncAgain(ctx, h, sy)
	}
	switch {
	case err == nil:
		color.Green("Synced.")
	case errors.Is(err, src.ErrSyncPending), errors.Is(err, src.ErrSyncOff):
		printSyncStatus(sy.Status())
	default:
		color.Yellow("Sync will try again later: %v", err)
	}
}

// ---- background sync after CLI saves ----

var spawnSyncOnce sync.Once

// installSyncHook starts a background 'pm sync now' after a command saves
// the vault, only while sync is on (the marker file). Without an account it
// never starts anything.
func installSyncHook(cmd *cobra.Command) {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "desktop", "sync", "account":
			return
		}
	}
	src.AfterVaultSave = func(path string) {
		if !src.SyncMarkerOn() {
			return
		}
		spawnSyncOnce.Do(func() {
			exe, err := os.Executable()
			if err != nil {
				return
			}
			c := exec.Command(exe, "sync", "now", "--background", "--vault", homeVault())
			c.Env = os.Environ()
			if err := c.Start(); err == nil {
				_ = c.Process.Release()
			}
		})
	}
}

// runBackgroundSync is 'pm sync now --background': it waits a moment for the
// command that started it to finish, opens the vault with the current pm
// session (never prompting) and syncs once. Only one runs at a time.
func runBackgroundSync() {
	time.Sleep(2 * time.Second)
	lock := filepath.Join(filepath.Dir(src.SyncMarkerPath()), ".sync.lock")
	for i := 0; ; i++ {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
			break
		}
		if st, serr := os.Stat(lock); serr == nil && time.Since(st.ModTime()) > 3*time.Minute {
			_ = os.Remove(lock)
			continue
		}
		if i > 60 {
			return
		}
		time.Sleep(time.Second)
	}
	defer os.Remove(lock)
	sess, err := src.GetSession()
	if err != nil || sess == nil || sess.ReadOnly {
		return
	}
	data, err := src.LoadVault(vaultPath)
	if err != nil {
		return
	}
	v, err := src.DecryptVault(data, sess.MasterPassword, 1)
	if err != nil || !v.Sync.Active() {
		return
	}
	h := &cliSyncHost{v: v, pass: sess.MasterPassword}
	sy := newCLISyncer(h)
	ctx, cancel := syncContext()
	defer cancel()
	if sy.SyncNow(ctx) == nil {
		syncAgain(ctx, h, sy)
	}
}

// changeCLISyncPassword moves a signed-in account to the new master password
// before 'pm auth change' re-encrypts the vault. Without an account it does
// nothing.
func changeCLISyncPassword(v *src.Vault, pass, next string) error {
	st := src.SyncConfigCopy(v)
	if st == nil {
		return nil
	}
	fmt.Println("Updating the APM Sync account...")
	h := &cliSyncHost{v: v, pass: pass}
	ctx, cancel := syncContext()
	defer cancel()
	upd, err := src.NewSyncer(h).ChangeSyncPassword(ctx, *st, next)
	if err != nil {
		return fmt.Errorf("APM Sync could not change the account's password, so the master password was not changed: %w", err)
	}
	src.AdoptSyncState(v, upd)
	return nil
}
