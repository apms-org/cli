package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	injectcmd "github.com/aaravmaloo/apm/cmd"
	"github.com/aaravmaloo/apm/internal/tty"
	src "github.com/aaravmaloo/apm/src"

	"github.com/aaravmaloo/apm/src/touchid"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"gopkg.in/gomail.v2"

	"unicode"
)

var vaultPath string

func init() {
	exe, err := os.Executable()
	if err != nil {
		color.Red("Error getting executable path: %v\n", err)
		os.Exit(1)
	}
	vaultFile := os.Getenv("APM_VAULT_PATH")
	if vaultFile == "" {
		vaultFile = "vault.dat"
		// A vault next to pm wins only when one is there. The pm command the
		// desktop app installs is a symlink in /usr/local/bin with nothing
		// beside it, so it falls through to ~/.apm/vault.dat, the app's vault.
		if _, statErr := os.Stat(filepath.Join(filepath.Dir(exe), vaultFile)); statErr != nil {
			if home, homeErr := os.UserHomeDir(); homeErr == nil {
				vaultFile = filepath.Join(home, ".apm", "vault.dat")
			}
		}
	}
	if filepath.IsAbs(vaultFile) {
		vaultPath = filepath.Clean(vaultFile)
	} else {
		vaultPath = filepath.Clean(filepath.Join(filepath.Dir(exe), vaultFile))
	}
}

func main() {
	if origin, ok := nativeHostOrigin(os.Args[1:]); ok {
		os.Exit(runNativeHost(origin))
	}

	var rootCmd = &cobra.Command{
		Use:     "pm",
		Short:   "A simple password manager CLI",
		Version: Version,
		// --vault is parsed by now, so the unlock guard follows the vault in use.
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			src.SetStateVaultPath(vaultPath)
			installSyncHook(cmd)
		},
	}
	// `pm --version` prints the bare version so scripts can parse it.
	rootCmd.SetVersionTemplate("{{.Version}}\n")

	var addCmd = &cobra.Command{
		Use:   "add [type]",
		Short: "Add a new entry to the vault interactively",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot add entries.")
				return
			}

			var choice string
			resolveAddChoice := func(raw string) string {
				normalized := strings.ToLower(strings.TrimSpace(raw))
				normalized = strings.ReplaceAll(normalized, " ", "")
				normalized = strings.ReplaceAll(normalized, "-", "")
				normalized = strings.ReplaceAll(normalized, "_", "")
				if normalized == "" {
					return ""
				}
				switch normalized {
				case "1", "password", "pass", "login":
					return "1"
				case "2", "totp", "otp", "2fa":
					return "2"
				case "3", "token":
					return "3"
				case "4", "note", "securenote", "notes":
					return "4"
				case "5", "apikey", "api":
					return "5"
				case "6", "ssh", "sshkey":
					return "6"
				case "7", "wifi", "wireless":
					return "7"
				case "8", "recovery", "recoverycode", "recoverycodes":
					return "8"
				case "9", "certificate", "cert":
					return "9"
				case "10", "bank", "banking":
					return "10"
				case "11", "document", "doc", "file":
					return "11"
				case "12", "governmentid", "govid":
					return "12"
				case "13", "medical", "medicalrecord":
					return "13"
				case "14", "travel", "traveldoc":
					return "14"
				case "15", "contact":
					return "15"
				case "16", "cloud", "cloudcredentials":
					return "16"
				case "17", "k8s", "kubernetes", "kubernetessecret":
					return "17"
				case "18", "docker", "dockerregistry":
					return "18"
				case "19", "sshconfig":
					return "19"
				case "20", "cicd", "cicdsecret", "ci", "cd":
					return "20"
				case "21", "softwarelicense", "license":
					return "21"
				case "22", "legal", "legalcontract":
					return "22"
				case "23", "audio":
					return "23"
				case "24", "video":
					return "24"
				case "25", "photo", "image", "picture":
					return "25"
				default:
					return ""
				}
			}

			if len(args) > 0 {
				choice = resolveAddChoice(args[0])
				if choice == "" {
					color.Red("Unknown add type '%s'.", args[0])
					color.Yellow("Try: password, totp, token, note, apikey, sshkey, wifi, recoverycodes, certificate, banking, document, govid, medicalrecord, traveldoc, contact, cloudcredentials, kubernetes, dockerregistry, sshconfig, cicdsecret, softwarelicense, legalcontract, audio, video, photo")
					return
				}
			} else {
				fmt.Println("Select type to add:")
				color.HiCyan("\n--- CATEGORIES ---")
				color.Cyan("1. Identity & Personal")
				color.Cyan("2. Developer & Infrastructure")
				color.Cyan("3. Media & Files")
				color.Cyan("4. Finance & Legal")
				catChoice := promptLine("\nSelect Category: ")

				switch catChoice {
				case "1":
					color.HiCyan("\n--- IDENTITY & PERSONAL ---")
					fmt.Println("1. Password")
					fmt.Println("2. TOTP")
					fmt.Println("3. Government ID")
					fmt.Println("4. Contact")
					fmt.Println("5. Medical Record")
					sub := promptLine("\nSelect item: ")
					switch sub {
					case "1":
						choice = "1"
					case "2":
						choice = "2"
					case "3":
						choice = "12"
					case "4":
						choice = "15"
					case "5":
						choice = "13"
					}
				case "2":
					color.HiCyan("\n--- DEVELOPER & INFRASTRUCTURE ---")
					fmt.Println("1. API Key")
					fmt.Println("2. Token")
					fmt.Println("3. SSH Key")
					fmt.Println("4. SSH Config")
					fmt.Println("5. Cloud Credentials")
					fmt.Println("6. Kubernetes Secret")
					fmt.Println("7. Docker Registry")
					fmt.Println("8. CI/CD Secret")
					sub := promptLine("\nSelect item: ")
					switch sub {
					case "1":
						choice = "5"
					case "2":
						choice = "3"
					case "3":
						choice = "6"
					case "4":
						choice = "19"
					case "5":
						choice = "16"
					case "6":
						choice = "17"
					case "7":
						choice = "18"
					case "8":
						choice = "20"
					}
				case "3":
					color.HiCyan("\n--- MEDIA & FILES ---")
					fmt.Println("1. Document")
					fmt.Println("2. Audio")
					fmt.Println("3. Video")
					fmt.Println("4. Photo")
					fmt.Println("5. Secure Note")
					sub := promptLine("\nSelect item: ")
					switch sub {
					case "1":
						choice = "11"
					case "2":
						choice = "23"
					case "3":
						choice = "24"
					case "4":
						choice = "25"
					case "5":
						choice = "4"
					}
				case "4":
					color.HiCyan("\n--- FINANCE & LEGAL ---")
					fmt.Println("1. Banking")
					fmt.Println("2. WiFi")
					fmt.Println("3. Recovery Codes")
					fmt.Println("4. Certificate")
					fmt.Println("5. Software License")
					fmt.Println("6. Legal Contract")
					fmt.Println("7. Travel Doc")
					sub := promptLine("\nSelect item: ")
					switch sub {
					case "1":
						choice = "10"
					case "2":
						choice = "7"
					case "3":
						choice = "8"
					case "4":
						choice = "9"
					case "5":
						choice = "21"
					case "6":
						choice = "22"
					case "7":
						choice = "14"
					}
				default:
					color.Red("Invalid category.")
					return
				}
			}

			if choice == "" {
				color.Red("Invalid choice.")
				return
			}

			switch choice {
			case "1":
				acc := promptLine("Account Name: ")
				user := promptLine("Username: ")
				pass, _ := promptPassword("Password (leave blank to generate): ")
				if pass == "" {
					pass, _ = src.GeneratePassword(16)
					fmt.Println("Generated password created and saved.")
				}
				if err := vault.AddEntry(acc, user, pass); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "2":
				acc := promptLine("Account Name: ")
				sec := promptLine("Secret: ")
				sec = strings.ReplaceAll(sec, " ", "")
				sec = strings.ToUpper(sec)
				if err := vault.AddTOTPEntry(acc, sec); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
				domainLink := normalizeDomainInput(promptLine("Link domain for autofill (optional, e.g. github.com): "))
				if domainLink != "" {
					if vault.TOTPDomainLinks == nil {
						vault.TOTPDomainLinks = make(map[string]string)
					}
					vault.TOTPDomainLinks[domainLink] = acc
				}
			case "3":
				name := promptLine("Token Name: ")
				tok := promptLine("Token: ")
				tType := promptLine("Type (e.g. GitHub): ")
				if err := vault.AddToken(name, tok, tType); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "4":
				name := promptLine("Note Name: ")
				content, err := captureNoteContent(vault, name, "")
				if err != nil {
					color.Red("Note creation canceled: %v\n", err)
					return
				}
				if err := vault.AddSecureNote(name, content); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "5":
				name := promptLine("Label: ")
				svc := promptLine("Service: ")
				key := promptLine("API Key: ")
				if err := vault.AddAPIKey(name, svc, key); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "6":
				name := promptLine("Key Label: ")
				fmt.Println("Enter Private Key (end with empty line):")
				var keyLines []string
				for {
					line := readInput()
					if line == "" {
						break
					}
					keyLines = append(keyLines, line)
				}
				if err := vault.AddSSHKey(name, strings.Join(keyLines, "\n")); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "7":
				ssid := promptLine("SSID: ")
				pass := promptLine("Password: ")
				sec := promptLine("Security (WPA2/WPA3): ")
				rip := promptLine("Router IP: ")
				if err := vault.AddWiFi(ssid, pass, sec); err == nil {
					for i, w := range vault.WiFiCredentials {
						if w.SSID == ssid {
							vault.WiFiCredentials[i].RouterIP = rip
						}
					}
				} else {
					color.Red("Error: %v\n", err)
					return
				}
			case "8":
				svc := promptLine("Service: ")
				fmt.Println("Enter Codes (one per line, end with empty line):")
				var codes []string
				for {
					line := readInput()
					if line == "" {
						break
					}
					codes = append(codes, line)
				}
				if err := vault.AddRecoveryCode(svc, codes); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "9":
				label := promptLine("Label: ")
				issuer := promptLine("Issuer: ")
				expiryStr := promptLine("Expiry Date (YYYY-MM-DD): ")
				expiry, err := time.Parse("2006-01-02", expiryStr)
				if err != nil {
					color.Red("Invalid date format. Use YYYY-MM-DD.\n")
					return
				}
				fmt.Println("Enter Certificate Data (end with empty line):")
				var certLines []string
				for {
					line := readInput()
					if line == "" {
						break
					}
					certLines = append(certLines, line)
				}
				fmt.Println("Enter Private Key (end with empty line, blank if none):")
				var keyLines []string
				for {
					line := readInput()
					if line == "" {
						break
					}
					keyLines = append(keyLines, line)
				}
				if err := vault.AddCertificate(label, strings.Join(certLines, "\n"), strings.Join(keyLines, "\n"), issuer, expiry); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "10":
				label := promptLine("Label: ")
				bType := promptLine("Type (Card/IBAN/SWIFT): ")
				details := promptLine("Details (Number/IBAN): ")
				cvv := promptLine("CVV (blank if none): ")
				exp := promptLine("Expiry (MM/YY, blank if none): ")
				if err := vault.AddBankingItem(label, bType, details, cvv, exp); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "11":
				name := promptLine("Document Name: ")
				path := promptLine("Path to File: ")
				content, err := os.ReadFile(path)
				if err != nil {
					color.Red("Error reading file: %v\n", err)
					return
				}
				docPass, _ := promptPassword("Create a password for this document: ")
				tagsRaw := promptLine("Tags (comma separated): ")
				var tags []string
				if tagsRaw != "" {
					tags = strings.Split(tagsRaw, ",")
					for i := range tags {
						tags[i] = strings.TrimSpace(tags[i])
					}
				}
				exp := promptLine("Expiry Date (e.g. YYYY-MM-DD, blank if none): ")
				if err := vault.AddDocument(name, filepath.Base(path), content, docPass, tags, exp); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
				color.HiYellow("Document stored successfully and safely. Please delete the original file: %s\n", path)
			case "12":
				tType := promptLine("Type (Passport/Driver's License/Voter ID): ")
				num := promptLine("ID Number: ")
				name := promptLine("Full Name: ")
				exp := promptLine("Expiry Date: ")
				if err := vault.AddGovID(src.GovIDEntry{Type: tType, IDNumber: num, Name: name, Expiry: exp}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "13":
				label := promptLine("Label: ")
				iid := promptLine("Insurance ID: ")
				pres := promptLine("Prescriptions: ")
				all := promptLine("Allergies: ")
				if err := vault.AddMedicalRecord(src.MedicalRecordEntry{Label: label, InsuranceID: iid, Prescriptions: pres, Allergies: all}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "14":
				label := promptLine("Label: ")
				tick := promptLine("Ticket Number: ")
				code := promptLine("Booking Code: ")
				loy := promptLine("Loyalty Program: ")
				if err := vault.AddTravelDoc(src.TravelEntry{Label: label, TicketNumber: tick, BookingCode: code, LoyaltyProgram: loy}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "15":
				name := promptLine("Name: ")
				phone := promptLine("Phone: ")
				email := promptLine("Email: ")
				addr := promptLine("Address: ")
				em := promptConfirm("Is Emergency Contact? (y/n): ", false)
				if err := vault.AddContact(src.ContactEntry{Name: name, Phone: phone, Email: email, Address: addr, Emergency: em}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "16":
				label := promptLine("Label: ")
				ak := promptLine("Access Key: ")
				sk := promptLine("Secret Key: ")
				reg := promptLine("Region: ")
				aid := promptLine("Account ID: ")
				role := promptLine("Role: ")
				exp := promptLine("Expiration: ")
				if err := vault.AddCloudCredential(src.CloudCredentialEntry{Label: label, AccessKey: ak, SecretKey: sk, Region: reg, AccountID: aid, Role: role, Expiration: exp}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "17":
				name := promptLine("Name: ")
				url := promptLine("Cluster URL: ")
				ns := promptLine("Namespace: ")
				exp := promptLine("Expiration: ")
				if err := vault.AddK8sSecret(src.K8sSecretEntry{Name: name, ClusterURL: url, K8sNamespace: ns, Expiration: exp}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "18":
				name := promptLine("Name: ")
				url := promptLine("Registry URL: ")
				user := promptLine("Username: ")
				tok := promptLine("Token: ")
				if err := vault.AddDockerRegistry(src.DockerRegistryEntry{Name: name, RegistryURL: url, Username: user, Token: tok}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "19":
				alias := promptLine("Alias: ")
				host := promptLine("Host: ")
				user := promptLine("User: ")
				port := promptLine("Port: ")
				kp := promptLine("Key Path: ")
				fp := promptLine("Fingerprint: ")
				fmt.Println("Enter Private Key (end with empty line):")
				var pkLines []string
				for {
					line := readInput()
					if line == "" {
						break
					}
					pkLines = append(pkLines, line)
				}
				if err := vault.AddSSHConfig(src.SSHConfigEntry{Alias: alias, Host: host, User: user, Port: port, KeyPath: kp, PrivateKey: strings.Join(pkLines, "\n"), Fingerprint: fp}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "20":
				name := promptLine("Name: ")
				wh := promptLine("Webhook URL: ")
				ev := promptLine("Environment Variables (comma separated): ")
				if err := vault.AddCICDSecret(src.CICDSecretEntry{Name: name, Webhook: wh, EnvVars: ev}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "21":
				prod := promptLine("Product Name: ")
				key := promptLine("Serial Key: ")
				act := promptLine("Activation Info: ")
				exp := promptLine("Expiration: ")
				if err := vault.AddSoftwareLicense(src.SoftwareLicenseEntry{ProductName: prod, SerialKey: key, ActivationInfo: act, Expiration: exp}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "22":
				name := promptLine("Name: ")
				sum := promptLine("Summary: ")
				part := promptLine("Parties Involved: ")
				date := promptLine("Signed Date: ")
				if err := vault.AddLegalContract(src.LegalContractEntry{Name: name, Summary: sum, PartiesInvolved: part, SignedDate: date}); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
			case "23":
				name := promptLine("Audio Name: ")
				path := promptLine("Path to File: ")
				content, err := os.ReadFile(path)
				if err != nil {
					color.Red("Error reading file: %v\n", err)
					return
				}
				if err := vault.AddAudio(name, filepath.Base(path), content); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
				color.HiYellow("Audio stored successfully.\n")
			case "24":
				name := promptLine("Video Name: ")
				path := promptLine("Path to File: ")
				content, err := os.ReadFile(path)
				if err != nil {
					color.Red("Error reading file: %v\n", err)
					return
				}
				if err := vault.AddVideo(name, filepath.Base(path), content); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
				color.HiYellow("Video stored successfully.\n")
			case "25":
				name := promptLine("Photo Name: ")
				path := promptLine("Path to File: ")
				content, err := os.ReadFile(path)
				if err != nil {
					color.Red("Error reading file: %v\n", err)
					return
				}
				if err := vault.AddPhoto(name, filepath.Base(path), content); err != nil {
					color.Red("Error: %v\n", err)
					return
				}
				color.HiYellow("Photo stored successfully.\n")
			default:
				color.Red("Invalid selection.\n")
				return
			}

			data, err := src.EncryptVault(vault, masterPassword)
			if err != nil {
				color.Red("Error encrypting vault: %v\n", err)
				return
			}
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
			} else {
				src.SendAlert(vault, src.LevelAll, "ENTRY ADDED", "New entry added to vault.")
				color.Green("Entry saved.\n")
			}
		},
	}

	var getCmd = &cobra.Command{
		Use:   "get [query]",
		Short: "Search and manage vault entries interactively",
		Run: func(cmd *cobra.Command, args []string) {
			initialQuery := ""
			showPass, _ := cmd.Flags().GetBool("show-pass")
			if len(args) > 0 {
				initialQuery = args[0]
			}

			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			handleInteractiveEntries(vault, masterPassword, initialQuery, readonly, showPass)
		},
	}
	getCmd.Flags().Bool("show-pass", false, "Show password in output")

	var unlockCmd = &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault for the current shell session",
		Run: func(cmd *cobra.Command, args []string) {
			timeout, _ := cmd.Flags().GetDuration("timeout")
			inactivity, _ := cmd.Flags().GetDuration("inactivity")

			// The session keeps its own read-only flag: a newer vault is read-only
			// only until pm is updated, so it must not persist into the session.
			quietUnlockLine = true
			masterPassword, vault, readonly, err := unlockVaultCredentials()
			if err != nil {
				fmt.Println(err)
				return
			}
			if vault.IsNewerFormat() {
				warnVaultNewer()
			}
			policy := lockPolicyOf(vault)
			if cmd.Flags().Changed("timeout") {
				policy.Max = timeout
			}
			if cmd.Flags().Changed("inactivity") {
				policy.Idle = inactivity
			}

			err = policy.startSession(masterPassword, readonly)
			if err != nil {
				color.Red("Error creating session: %v\n", err)
				src.KillSession()
				src.LogAction("VAULT_LOCKED", "Session terminated due to failed unlock")
				color.Green("Vault locked. Session cleared.")
				return
			}
			src.LogAction("VAULT_UNLOCKED", "Session updated")
			color.Green("%s", policy.unlockedLine())
		},
	}
	unlockCmd.Flags().Duration("timeout", 0, "Session duration, 0 for no limit (default: the vault's auto-lock, see pm autolock)")
	unlockCmd.Flags().Duration("inactivity", 0, "Inactivity timeout, 0 for none (default: the vault's auto-lock, see pm autolock)")

	var readonlyCmd = &cobra.Command{
		Use:   "readonly <mins>",
		Short: "Unlock the vault in READ-ONLY mode",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			mins := 0
			_, err := fmt.Sscanf(args[0], "%d", &mins)
			if err != nil || mins <= 0 {
				fmt.Println("Please provide a valid number of minutes.")
				return
			}

			fmt.Println("Confirming access for READ-ONLY mode...")
			masterPassword, _, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			duration := time.Duration(mins) * time.Minute

			if err := src.CreateSession(masterPassword, duration, true, 0); err != nil {
				fmt.Printf("Error creating session: %v\n", err)
				return
			}
			src.LogAction("VAULT_UNLOCKED", "Read-only session created")
			fmt.Printf("Vault session updated to READ-ONLY mode for %d minutes.\n", mins)
		},
	}

	var lockCmd = &cobra.Command{
		Use:   "lock",
		Short: "Immediately lock the vault (kill active session)",
		Run: func(cmd *cobra.Command, args []string) {
			if err := src.KillSession(); err != nil {
				color.Yellow("No active session to kill or error: %v\n", err)
			} else {
				src.LogAction("VAULT_LOCKED", "Session terminated")
				color.Green("Vault locked.\n")
			}
		},
	}

	var sessionCmd = &cobra.Command{
		Use:   "session",
		Short: "Manage ephemeral, context-bound secret sessions",
	}

	var sessionIssueCmd = &cobra.Command{
		Use:   "issue",
		Short: "Issue an ephemeral session token bound to host/process/agent",
		Run: func(cmd *cobra.Command, args []string) {
			ttl, _ := cmd.Flags().GetDuration("ttl")
			scope, _ := cmd.Flags().GetString("scope")
			label, _ := cmd.Flags().GetString("label")
			agent, _ := cmd.Flags().GetString("agent")
			bindPID, _ := cmd.Flags().GetBool("bind-pid")
			bindHost, _ := cmd.Flags().GetBool("bind-host")

			masterPassword, _, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			pid := 0
			if bindPID {
				pid = os.Getpid()
			}
			eph, err := src.IssueEphemeralSession(masterPassword, label, scope, agent, ttl, bindHost, pid)
			if err != nil {
				color.Red("Failed to issue ephemeral session: %v", err)
				return
			}

			fmt.Println("Ephemeral session issued.")
			fmt.Printf("ID:         %s\n", eph.ID)
			fmt.Printf("Scope:      %s\n", eph.Scope)
			fmt.Printf("Expires:    %s\n", eph.ExpiresAt.Format(time.RFC3339))
			if eph.BoundHostHash != "" {
				fmt.Println("Host bind:  enabled")
			}
			if eph.BoundPID > 0 {
				fmt.Printf("PID bind:   %d\n", eph.BoundPID)
			}
			if eph.BoundAgent != "" {
				fmt.Printf("Agent bind: %s\n", eph.BoundAgent)
			}
			fmt.Printf("\nExport this for consumers:\n")
			fmt.Printf("  set APM_EPHEMERAL_ID=%s\n", eph.ID)
			if eph.BoundAgent != "" {
				fmt.Printf("  set APM_EPHEMERAL_AGENT=%s\n", eph.BoundAgent)
			}
		},
	}
	sessionIssueCmd.Flags().Duration("ttl", 15*time.Minute, "Lifetime for the ephemeral session (e.g. 10m, 1h)")
	sessionIssueCmd.Flags().String("scope", "read", "Session scope: read or write")
	sessionIssueCmd.Flags().String("label", "", "Optional label for this ephemeral session")
	sessionIssueCmd.Flags().String("agent", "", "Optional agent binding label (e.g. mcp, ci)")
	sessionIssueCmd.Flags().Bool("bind-host", true, "Bind ephemeral session to current host")
	sessionIssueCmd.Flags().Bool("bind-pid", false, "Bind ephemeral session to current process id")

	var sessionListCmd = &cobra.Command{
		Use:   "list",
		Short: "List active ephemeral sessions",
		Run: func(cmd *cobra.Command, args []string) {
			list, err := src.ListEphemeralSessions()
			if err != nil {
				color.Red("Failed to load sessions: %v", err)
				return
			}
			if len(list) == 0 {
				fmt.Println("No active ephemeral sessions.")
				return
			}
			fmt.Printf("%-30s %-6s %-25s %-10s %-8s\n", "ID", "SCOPE", "EXPIRES", "REVOKED", "AGENT")
			fmt.Println(strings.Repeat("-", 85))
			for _, s := range list {
				fmt.Printf("%-30s %-6s %-25s %-10v %-8s\n", s.ID, s.Scope, s.ExpiresAt.Format("2006-01-02 15:04:05"), s.Revoked, s.BoundAgent)
			}
		},
	}

	var sessionRevokeCmd = &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke an ephemeral session immediately",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			ok, err := src.RevokeEphemeralSession(args[0])
			if err != nil {
				color.Red("Failed to revoke session: %v", err)
				return
			}
			if !ok {
				color.Yellow("Session not found: %s", args[0])
				return
			}
			color.Green("Ephemeral session revoked: %s", args[0])
		},
	}

	sessionCmd.AddCommand(sessionIssueCmd, sessionListCmd, sessionRevokeCmd)

	var cinfoCmd = &cobra.Command{
		Use:   "cinfo",
		Short: "Show cryptographic parameters",
		Run: func(cmd *cobra.Command, args []string) {
			if !src.VaultExists(vaultPath) {
				color.Red("No vault found.")
				return
			}

			data, err := src.LoadVault(vaultPath)
			src.LogAction("VAULT_LOAD", fmt.Sprintf("Vault loaded from: %s", vaultPath))
			if err != nil {
				color.Red("Error loading vault: %v", err)
				return
			}

			p, ver, err := src.GetVaultParams(data)
			if err != nil {
				color.Red("Error reading header: %v", err)
				return
			}

			fmt.Println("APM Crypto Configuration")
			fmt.Println("========================")
			fmt.Printf("Format:    APMVAULT v%d\n", ver)
			fmt.Printf("Profile:   %s\n", p.Name)
			fmt.Println("KDF:       Argon2id")
			fmt.Printf("  Time:    %d\n", p.Time)
			fmt.Printf("  Memory:  %d KB\n", p.Memory/1024)
			fmt.Printf("  Threads: %d\n", p.Parallelism)
			fmt.Printf("Cipher:    %s\n", displayCipherName(p.Cipher))
			fmt.Printf("  Nonce:   %d bytes\n", p.NonceLen)
			fmt.Printf("  Salt:    %d bytes\n", p.SaltLen)
			fmt.Println("Integrity: HMAC-SHA256 (Encrypt-then-MAC)")
		},
	}

	var logsCmd = &cobra.Command{
		Use:   "logs",
		Short: "View signed and verified vault logs",
		Run: func(cmd *cobra.Command, args []string) {
			_, vault, _, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			limit, _ := cmd.Flags().GetInt("limit")

			historyVerified := src.VerifyHistoryChain(vault)
			auditLogs, _ := src.GetAuditLogs(0)
			auditVerified := src.VerifyAuditLogs(auditLogs)
			lgitCommits, _ := src.GetLGitCommits(0)
			lgitVerified := src.VerifyLGitCommits(lgitCommits)

			fmt.Println("Vault History")
			fmt.Println("-------------")
			printed := 0
			for i := len(vault.History) - 1; i >= 0; i-- {
				if limit > 0 && printed >= limit {
					break
				}
				h := vault.History[i]
				fmt.Printf("%s %-7s %-12s %-28s %s\n", h.Timestamp.Format("2006-01-02 15:04:05"), h.Action, h.Category, h.Identifier, verificationBadge(historyVerified[i]))
				printed++
			}
			if len(vault.History) == 0 {
				fmt.Println("No vault history.")
			}

			fmt.Println()
			fmt.Println("Audit Events")
			fmt.Println("------------")
			printed = 0
			for i := len(auditLogs) - 1; i >= 0; i-- {
				if limit > 0 && printed >= limit {
					break
				}
				a := auditLogs[i]
				fmt.Printf("%s %-24s %-44s user=%s@%s %s\n", a.Timestamp.Format("2006-01-02 15:04:05"), truncateText(a.Action, 24), truncateText(a.Details, 44), truncateText(a.User, 12), truncateText(a.Hostname, 18), verificationBadge(auditVerified[i]))
				printed++
			}
			if len(auditLogs) == 0 {
				fmt.Println("No audit events.")
			}

			fmt.Println()
			fmt.Println("LGit Commits")
			fmt.Println("------------")
			printed = 0
			for i := len(lgitCommits) - 1; i >= 0; i-- {
				if limit > 0 && printed >= limit {
					break
				}
				c := lgitCommits[i]
				fmt.Printf("%s %-14s %-8s %s %s\n", c.Timestamp.Format("2006-01-02 15:04:05"), truncateText(c.ID, 14), truncateText(c.Action, 8), truncateText(c.DataHash, 16), verificationBadge(lgitVerified[i]))
				printed++
			}
			if len(lgitCommits) == 0 {
				fmt.Println("No lgit commits.")
			}

			src.LogAction("LOGS_VIEWED", "Displayed signed logs")
		},
	}
	logsCmd.Flags().Int("limit", 200, "Maximum records to print per section (0 for all)")

	var lgitCmd = &cobra.Command{
		Use:   "lgit",
		Short: "Vault log history controls",
	}

	var lgitTreeCmd = &cobra.Command{
		Use:   "tree",
		Short: "Display signed lgit commit history",
		Run: func(cmd *cobra.Command, args []string) {
			limit, _ := cmd.Flags().GetInt("limit")
			commits, err := src.GetLGitCommits(limit)
			if err != nil {
				color.Red("Failed to read lgit history: %v", err)
				return
			}
			if len(commits) == 0 {
				fmt.Println("No lgit history found.")
				return
			}
			verified := src.VerifyLGitCommits(commits)
			fmt.Println("Timestamp            ID             Action   Data Hash         Status")
			fmt.Println("-----------------------------------------------------------------------")
			for i := len(commits) - 1; i >= 0; i-- {
				c := commits[i]
				fmt.Printf("%s %-14s %-8s %-16s %s\n", c.Timestamp.Format("2006-01-02 15:04:05"), truncateText(c.ID, 14), truncateText(c.Action, 8), truncateText(c.DataHash, 16), verificationBadge(verified[i]))
			}
		},
	}
	lgitTreeCmd.Flags().Int("limit", 200, "Maximum commits to display (0 for all)")

	var lgitLogCmd = &cobra.Command{
		Use:   "log",
		Short: "Alias for lgit tree",
		Run:   lgitTreeCmd.Run,
	}
	lgitLogCmd.Flags().Int("limit", 200, "Maximum commits to display (0 for all)")

	var lgitStatusCmd = &cobra.Command{
		Use:   "status",
		Short: "Show whether current vault matches lgit HEAD snapshot",
		Run: func(cmd *cobra.Command, args []string) {
			hasHistory, headID, headHash, inSync, err := src.LGitStatus(vaultPath)
			if err != nil {
				color.Red("Failed to read lgit status: %v", err)
				return
			}
			if !hasHistory {
				fmt.Println("LGit history: empty")
				return
			}
			fmt.Printf("HEAD:        %s\n", headID)
			fmt.Printf("HEAD hash:   %s\n", truncateText(headHash, 24))
			if inSync {
				fmt.Printf("Vault state: %s\n", color.HiGreenString("clean (matches HEAD)"))
			} else {
				fmt.Printf("Vault state: %s\n", color.HiYellowString("modified (differs from HEAD)"))
			}
		},
	}

	var lgitShowCmd = &cobra.Command{
		Use:   "show [commit-id|head]",
		Short: "Show details for one lgit commit",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			target := "head"
			if len(args) > 0 {
				target = args[0]
			}
			commit, idx, err := src.FindLGitCommitByPrefix(target)
			if err != nil {
				color.Red("Failed to find commit: %v", err)
				return
			}
			if commit == nil {
				fmt.Printf("No matching commit found for '%s'.\n", target)
				return
			}
			commits, _ := src.GetLGitCommits(0)
			verified := src.VerifyLGitCommits(commits)
			status := "[UNVERIFIED]"
			if idx >= 0 && idx < len(verified) && verified[idx] {
				status = "[VERIFIED]"
			}
			fmt.Printf("ID:           %s\n", commit.ID)
			fmt.Printf("Timestamp:    %s\n", commit.Timestamp.Format(time.RFC3339))
			fmt.Printf("Action:       %s\n", commit.Action)
			fmt.Printf("Vault Path:   %s\n", commit.VaultPath)
			fmt.Printf("Data Hash:    %s\n", commit.DataHash)
			fmt.Printf("Prev Hash:    %s\n", truncateText(commit.PrevHash, 24))
			fmt.Printf("Chain Hash:   %s\n", commit.Hash)
			fmt.Printf("Snapshot:     %s\n", commit.SnapshotFile)
			fmt.Printf("Verification: %s\n", status)
		},
	}

	var lgitVerifyCmd = &cobra.Command{
		Use:   "verify",
		Short: "Verify cryptographic integrity of lgit history",
		Run: func(cmd *cobra.Command, args []string) {
			ok, total, err := src.VerifyLGitHistory()
			if err != nil {
				color.Red("Verification failed: %v", err)
				return
			}
			fmt.Printf("Verified commits: %d/%d\n", ok, total)
			if ok == total {
				fmt.Println(color.HiGreenString("LGit chain integrity is valid."))
			} else {
				fmt.Println(color.HiRedString("LGit chain integrity check failed for one or more commits."))
			}
		},
	}

	var lgitSquashCmd = &cobra.Command{
		Use:   "squash",
		Short: "Squash lgit history into a compact chain",
		Run: func(cmd *cobra.Command, args []string) {
			_, _, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot squash lgit history.")
				return
			}
			keep, _ := cmd.Flags().GetInt("keep")
			if err := src.SquashLGitHistory(vaultPath, keep); err != nil {
				color.Red("Failed to squash lgit history: %v", err)
				return
			}
			color.Green("LGit history squashed.")
			src.LogAction("LGIT_SQUASH", fmt.Sprintf("Squashed lgit history, kept=%d", keep))
		},
	}
	lgitSquashCmd.Flags().Int("keep", 1, "Number of latest commits to keep before squash")

	var lgitCheckoutCmd = &cobra.Command{
		Use:   "checkout [commit-id|head]",
		Short: "Restore vault to a specific lgit snapshot",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			_, _, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot checkout.")
				return
			}
			target := "head"
			if len(args) > 0 {
				target = args[0]
			}
			if err := src.CheckoutLGit(vaultPath, target); err != nil {
				color.Red("Checkout failed: %v", err)
				return
			}
			color.Green("Restored vault from lgit commit '%s'.", target)
			src.LogAction("LGIT_CHECKOUT", fmt.Sprintf("Checked out lgit commit=%s", target))
		},
	}

	var lgitUndoCmd = &cobra.Command{
		Use:   "undo",
		Short: "Undo vault changes by restoring previous lgit snapshot",
		Run: func(cmd *cobra.Command, args []string) {
			_, _, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot undo.")
				return
			}
			steps, _ := cmd.Flags().GetInt("steps")
			if steps < 1 {
				steps = 1
			}
			for i := 0; i < steps; i++ {
				if err := src.UndoLGit(vaultPath); err != nil {
					color.Red("Undo stopped at step %d: %v", i+1, err)
					return
				}
			}
			color.Green("Undo completed (%d step(s)).", steps)
			src.LogAction("LGIT_UNDO", fmt.Sprintf("Undid %d lgit change(s)", steps))
		},
	}
	lgitUndoCmd.Flags().Int("steps", 1, "How many changes to undo")

	var lgitPruneCmd = &cobra.Command{
		Use:   "prune",
		Short: "Remove orphaned lgit snapshot files not referenced by history",
		Run: func(cmd *cobra.Command, args []string) {
			_, _, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot prune.")
				return
			}
			removed, kept, err := src.PruneLGitSnapshots()
			if err != nil {
				color.Red("Prune failed: %v", err)
				return
			}
			color.Green("LGit prune complete. Removed=%d, Kept=%d", removed, kept)
			src.LogAction("LGIT_PRUNE", fmt.Sprintf("Pruned lgit snapshots removed=%d kept=%d", removed, kept))
		},
	}

	lgitCmd.AddCommand(lgitTreeCmd, lgitLogCmd, lgitStatusCmd, lgitShowCmd, lgitVerifyCmd, lgitCheckoutCmd, lgitSquashCmd, lgitUndoCmd, lgitPruneCmd)

	var genCmd = &cobra.Command{
		Use:   "gen",
		Short: "Generate a random secure password",
		Run: func(cmd *cobra.Command, args []string) {
			length, _ := cmd.Flags().GetInt("length")
			password, _ := src.GeneratePassword(length)
			fmt.Println(password)
			src.LogAction("PASSWORD_GENERATED", fmt.Sprintf("Length: %d", length))
		},
	}
	genCmd.Flags().IntP("length", "l", 16, "Password length")

	var compromiseCmd = &cobra.Command{
		Use:   "compromise",
		Short: "EMERGENCY: Permanently delete the vault",
		Run: func(cmd *cobra.Command, args []string) {
			if promptLine("WARNING: PERMANENTLY DELETE VAULT? Type 'DESTROY': ") != "DESTROY" {
				return
			}
			if src.VaultExists(vaultPath) {
				f, _ := os.OpenFile(vaultPath, os.O_WRONLY, 0)
				info, _ := f.Stat()
				data := make([]byte, info.Size())
				_, _ = rand.Read(data)
				f.Write(data)
				f.Close()
				os.Remove(vaultPath)
				color.Green("Vault nuked.")
				src.LogAction("VAULT_DESTROYED", "Vault permanently deleted")
			}
			src.KillSession()
		},
	}

	var infoCmd = &cobra.Command{
		Use:   "info",
		Short: "Show information about your current version of APM",
		Run: func(cmd *cobra.Command, args []string) {
			homeDir, err := os.UserHomeDir()
			if err != nil {
				fmt.Printf("Error getting home directory: %v\n", err)
				return
			}
			homeName := filepath.Base(homeDir)
			processedHomeName := strings.ToLower(strings.ReplaceAll(homeName, " ", ""))

			exe, _ := os.Executable()
			installDir := filepath.Dir(exe)
			infoVersion := "v" + Version + " Stable Release"
			infoBuild := " (07/30/2026 (MM/DD/YYYY))"

			vaultAccessible := true
			if _, statErr := os.Stat(vaultPath); statErr != nil {
				vaultAccessible = false
			}
			configValid := installDir != "" && vaultPath != ""
			allSystemsOK := vaultAccessible && configValid

			statusLine := func(ok bool, label string) {
				if ok {
					fmt.Printf("  %s %s\n", color.HiGreenString("✔"), label)
				} else {
					fmt.Printf("  %s %s\n", color.HiRedString("✘"), label)
				}
			}

			fmt.Printf("APM Stable v%s Release\n", Version)
			fmt.Println("────────────────────────────")
			fmt.Println()
			fmt.Printf("User:       %s@apm\n", processedHomeName)
			fmt.Printf("Installed:  %s\n", installDir)
			fmt.Printf("Vault:      %s\n", vaultPath)
			fmt.Println()
			fmt.Printf("Version:    %s\n", infoVersion)
			fmt.Printf("Build:      %s\n", infoBuild)
			fmt.Println()
			fmt.Println("Repo:       github.com/apms-org/apm")
			fmt.Println("Support:    aaravmaloo06@gmail.com")
			fmt.Println()
			fmt.Println("Status:")
			statusLine(vaultAccessible, "Vault accessible")
			statusLine(configValid, "Config valid")
			statusLine(allSystemsOK, "All systems ok.")
		},
	}

	var totpCmd = &cobra.Command{
		Use:   "totp [entry_name]",
		Short: "Show or copy TOTP codes",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPassword, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			entries := orderedTOTPEntries(vault)
			if len(entries) == 0 {
				fmt.Println("No TOTP entries found.")
				return
			}

			if len(args) == 1 {
				target, ok := findTOTPEntry(entries, args[0])
				if !ok {
					fmt.Printf("TOTP entry '%s' not found.\n", args[0])
					return
				}
				code, err := src.GenerateTOTP(target.Secret)
				if err != nil {
					color.Red("Failed to generate TOTP for %s: %v", target.Account, err)
					return
				}
				copyToClipboard(code)
				color.Green("Copied TOTP for %s%s to clipboard.", target.Account, totpSiteSuffix(vault, target.Account))
				src.LogAction("TOTP_COPIED", fmt.Sprintf("Account: %s", target.Account))
				return
			}

			runInteractiveTOTP(vault, masterPassword)
		},
	}

	importCmd := newImportCmd()
	exportCmd := newExportCmd()

	var modeCmd = &cobra.Command{Use: "mode", Short: "Manage modes"}
	modeCmd.AddCommand(unlockCmd, readonlyCmd, lockCmd, compromiseCmd)

	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.SetHelpCommand(&cobra.Command{Hidden: true})

	var setupCmd = &cobra.Command{
		Use:   "setup",
		Short: "Complete APM setup wizard (vault, profile, spaces)",
		Run: func(cmd *cobra.Command, args []string) {
			nonInteractive, _ := cmd.Flags().GetBool("non-interactive")

			totalSteps := 5
			step := 1
			color.HiCyan("APM Setup")
			fmt.Println("Unified setup flow: project configuration, vault initialization, profiles, and spaces.")
			fmt.Println()

			color.Yellow("[%d/%d] Environment and project checks", step, totalSteps)
			step++
			info := src.DetectSystemProfileInfo()
			fmt.Printf("System: %s/%s, CPU cores: %d", info.OS, info.Arch, info.CPUCores)
			if info.MemoryDetected {
				fmt.Printf(", RAM: %d MB", info.TotalMemoryMB)
			}
			fmt.Println()

			vaultDir := filepath.Dir(vaultPath)
			if err := os.MkdirAll(vaultDir, 0700); err != nil {
				color.Red("Setup failed while creating vault directory '%s': %v", vaultDir, err)
				return
			}
			policyDir := filepath.Join(vaultDir, "policies")
			if err := os.MkdirAll(policyDir, 0750); err != nil {
				color.Red("Setup failed while creating policies directory '%s': %v", policyDir, err)
				return
			}
			color.Green("Project directories ready:")
			fmt.Printf("- Vault: %s\n", vaultPath)
			fmt.Printf("- Policies: %s\n", policyDir)
			fmt.Println()

			color.Yellow("[%d/%d] Vault initialization and unlock", step, totalSteps)
			step++

			var masterPassword string
			var vault *src.Vault
			var readonly bool
			var err error

			if !src.VaultExists(vaultPath) {
				color.Cyan("No vault detected. Creating a new vault.")
				for {
					masterPassword, err = promptPassword("Create Master Password: ")
					if err != nil {
						color.Red("Error reading password: %v", err)
						return
					}
					if err := src.ValidateMasterPassword(masterPassword); err != nil {
						color.Red("Invalid password: %v", err)
						continue
					}
					break
				}

				recommended, reason := src.RecommendProfileForSystem(info)
				selectedProfile := recommended
				fmt.Printf("System recommended profile: %s (%s)\n", recommended, reason)
				if !nonInteractive {
					if !promptConfirm(fmt.Sprintf("Use '%s'? (Y/n): ", recommended), true) {
						choice := strings.ToLower(strings.TrimSpace(promptLine(fmt.Sprintf("Choose profile [%s] (%s): ", recommended, strings.Join(src.GetAvailableProfiles(), ", ")))))
						if _, ok := src.Profiles[choice]; ok {
							selectedProfile = choice
						} else if choice != "" {
							color.Yellow("Unknown profile '%s'. Using '%s'.", choice, recommended)
						}
					}
				}
				color.Green("Assigned profile: %s", selectedProfile)

				profileParams := src.GetProfile(selectedProfile)
				if !nonInteractive {
					profileParams.Cipher = readCipherWithDefault("Encryption method", profileParams.Cipher)
					if profileParams.Cipher == src.CipherXChaCha20Poly1305 {
						profileParams.NonceLen = 24
					}
				}
				vault = &src.Vault{
					Profile:              selectedProfile,
					CurrentProfileParams: &profileParams,
					Spaces:               []string{"default"},
				}
				data, err := src.EncryptVault(vault, masterPassword)
				if err != nil {
					color.Red("Error encrypting new vault: %v", err)
					return
				}
				if err := src.SaveVault(vaultPath, data); err != nil {
					color.Red("Error saving new vault: %v", err)
					return
				}
				color.Green("Vault created at %s.", vaultPath)
			} else {
				masterPassword, vault, readonly, err = src_unlockVault()
				if err != nil {
					color.Red("Failed to unlock existing vault: %v", err)
					return
				}
				if readonly {
					color.Red("Vault is currently read-only. Disable read-only mode before running setup.")
					return
				}
				color.Green("Existing vault unlocked.")
			}
			fmt.Println()

			color.Yellow("[%d/%d] Security profile tuning", step, totalSteps)
			step++
			currentProfile := strings.TrimSpace(vault.Profile)
			if currentProfile == "" {
				currentProfile = "standard"
			}
			recommended, reason := src.RecommendProfileForSystem(info)
			fmt.Printf("Current profile: %s\n", currentProfile)
			fmt.Printf("Recommended for this system: %s (%s)\n", recommended, reason)
			if !nonInteractive {
				if promptConfirm("Would you like to switch profile now? (y/n) [n]: ", false) {
					target := strings.ToLower(strings.TrimSpace(promptLine(fmt.Sprintf("Choose profile [%s] (%s): ", recommended, strings.Join(src.GetAvailableProfiles(), ", ")))))
					if target == "" {
						target = recommended
					}
					if err := src.ChangeProfile(vault, target, masterPassword, vaultPath); err != nil {
						color.Red("Profile change failed: %v", err)
					} else {
						vault.Profile = target
						color.Green("Profile switched to %s.", target)
					}
				}
			}
			fmt.Println()

			color.Yellow("[%d/%d] Spaces configuration", step, totalSteps)
			step++
			if len(vault.Spaces) == 0 {
				vault.Spaces = []string{"default"}
			}
			fmt.Printf("Current spaces: %s\n", strings.Join(vault.Spaces, ", "))
			if !nonInteractive {
				rawSpaces := strings.TrimSpace(promptLine("Add spaces now? Enter comma-separated names (or leave blank): "))
				if rawSpaces != "" {
					for _, part := range strings.Split(rawSpaces, ",") {
						name := strings.TrimSpace(part)
						if name == "" || strings.EqualFold(name, "default") {
							continue
						}
						exists := false
						for _, s := range vault.Spaces {
							if strings.EqualFold(s, name) {
								exists = true
								break
							}
						}
						if !exists {
							vault.Spaces = append(vault.Spaces, name)
						}
					}
				}
				targetSpace := strings.TrimSpace(promptLine(fmt.Sprintf("Set active space (%s) [default]: ", strings.Join(vault.Spaces, ", "))))
				if targetSpace == "" || strings.EqualFold(targetSpace, "default") {
					vault.CurrentSpace = ""
				} else {
					found := false
					for _, s := range vault.Spaces {
						if strings.EqualFold(s, targetSpace) {
							vault.CurrentSpace = s
							found = true
							break
						}
					}
					if !found {
						color.Yellow("Space '%s' was not found. Keeping default.", targetSpace)
						vault.CurrentSpace = ""
					}
				}
			}
			fmt.Println()

			color.Yellow("[%d/%d] Finalize and save configuration", step, totalSteps)
			data, err := src.EncryptVault(vault, masterPassword)
			if err != nil {
				color.Red("Final save failed during encryption: %v", err)
				return
			}
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Final save failed: %v", err)
				return
			}

			color.HiGreen("Setup completed successfully.")
			fmt.Printf("Assigned profile: %s\n", vault.Profile)
			activeSpace := vault.CurrentSpace
			if activeSpace == "" {
				activeSpace = "default"
			}
			fmt.Printf("Active space: %s\n", activeSpace)
			src.LogAction("SETUP_COMPLETED", "Unified setup workflow completed")
		},
	}
	setupCmd.Flags().Bool("non-interactive", false, "Run setup with defaults and skip optional prompts")
	var policyCmd = &cobra.Command{
		Use:   "policy",
		Short: "Manage vault policies",
	}

	var policyLoadCmd = &cobra.Command{
		Use:   "load [name]",
		Short: "Load a policy by name from the policies directory",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPwd, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			exitIfVaultNewer(vault)

			policyDir := filepath.Join(filepath.Dir(vaultPath), "policies")
			policies, err := src.LoadPolicies(policyDir)
			if err != nil {
				color.Red("Error loading policies: %v\n", err)
				return
			}

			found := false
			for _, p := range policies {
				if p.Name == args[0] {
					vault.ActivePolicy = p
					found = true
					break
				}
			}

			if !found {
				color.Yellow("Policy '%s' not found in %s\n", args[0], policyDir)
				return
			}

			data, err := src.EncryptVault(vault, masterPwd)
			if err != nil {
				color.Red("Error encrypting vault: %v\n", err)
				return
			}

			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
				return
			}

			color.Green("Policy '%s' loaded and active.\n", args[0])
			src.LogAction("POLICY_LOADED", fmt.Sprintf("Policy: %s", args[0]))
		},
	}

	var policyShowCmd = &cobra.Command{
		Use:   "show",
		Short: "Show the currently active policy",
		Run: func(cmd *cobra.Command, args []string) {
			_, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			if vault.ActivePolicy.Name == "" {
				fmt.Println("No active policy.")
				return
			}

			color.Cyan("Active Policy: %s\n", vault.ActivePolicy.Name)
			fmt.Printf("Min Password Length: %d\n", vault.ActivePolicy.PasswordPolicy.MinLength)
			fmt.Printf("Require Uppercase: %v\n", vault.ActivePolicy.PasswordPolicy.RequireUpper)
			fmt.Printf("Require Numbers: %v\n", vault.ActivePolicy.PasswordPolicy.RequireNumbers)
			fmt.Printf("Require Symbols: %v\n", vault.ActivePolicy.PasswordPolicy.RequireSymbols)
		},
	}

	var policyClearCmd = &cobra.Command{
		Use:   "clear",
		Short: "Clear the active policy (disable enforcement)",
		Run: func(cmd *cobra.Command, args []string) {
			masterPwd, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			exitIfVaultNewer(vault)

			vault.ActivePolicy = src.Policy{}
			data, err := src.EncryptVault(vault, masterPwd)
			if err != nil {
				color.Red("Error encrypting vault: %v\n", err)
				return
			}

			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
				return
			}

			color.Green("Policy cleared. Enforcement disabled.\n")
			src.LogAction("POLICY_CLEARED", "Active policy removed")
		},
	}

	var profileCmd = &cobra.Command{
		Use:   "profile",
		Short: "View and tune encryption profiles",
	}

	var profileSetCmd = &cobra.Command{
		Use:   "set <name>",
		Short: "Switch to a built-in profile",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			target := strings.ToLower(strings.TrimSpace(args[0]))
			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is READ-ONLY.")
				return
			}
			err = src.ChangeProfile(vault, target, masterPassword, vaultPath)
			if err != nil {
				color.Red("Error: %v", err)
				color.Cyan("Available profiles: %s", strings.Join(src.GetAvailableProfiles(), ", "))
				src.LogAction("PROFILE_CHANGE_FAILED", fmt.Sprintf("Profile: %s, Error: %v", target, err))
			} else {
				color.Green("Profile switched to %s.", target)
				src.LogAction("PROFILE_CHANGED", fmt.Sprintf("Profile: %s", target))
			}
		},
	}

	var profileListCmd = &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List profiles and their parameters",
		Run: func(cmd *cobra.Command, args []string) {
			_, vault, _, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}

			current := strings.TrimSpace(vault.Profile)
			if current == "" {
				current = "standard"
			}

			fmt.Println("Available profiles")
			fmt.Println("==================")
			for _, name := range src.GetAvailableProfiles() {
				p := src.GetProfile(name)
				currentMark := " "
				if strings.EqualFold(name, current) {
					currentMark = "*"
				}
				fmt.Printf("%s %s  | KDF: %s, Time: %d, Memory: %d MB, Threads: %d, Salt: %d, Nonce: %d\n",
					currentMark, name, p.KDF, p.Time, p.Memory/1024, p.Parallelism, p.SaltLen, p.NonceLen)
				fmt.Printf("    Cipher: %s\n", displayCipherName(p.Cipher))
			}

			if vault.CurrentProfileParams != nil && !isBuiltinProfileName(current) {
				p := *vault.CurrentProfileParams
				fmt.Printf("* %s (custom active) | KDF: %s, Time: %d, Memory: %d MB, Threads: %d, Salt: %d, Nonce: %d\n",
					p.Name, p.KDF, p.Time, p.Memory/1024, p.Parallelism, p.SaltLen, p.NonceLen)
				fmt.Printf("    Cipher: %s\n", displayCipherName(p.Cipher))
			}
		},
	}

	var profileCurrentCmd = &cobra.Command{
		Use:     "current",
		Aliases: []string{"status"},
		Short:   "Show the active profile",
		Run: func(cmd *cobra.Command, args []string) {
			_, vault, _, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}

			p := activeProfileForVault(vault)
			fmt.Println("Current profile")
			fmt.Println("===============")
			fmt.Printf("Name:        %s\n", p.Name)
			fmt.Printf("KDF:         %s\n", p.KDF)
			fmt.Printf("Memory:      %d MB\n", p.Memory/1024)
			fmt.Printf("Time:        %d\n", p.Time)
			fmt.Printf("Parallelism: %d\n", p.Parallelism)
			fmt.Printf("Cipher:      %s\n", displayCipherName(p.Cipher))
			fmt.Printf("SaltLen:     %d\n", p.SaltLen)
			fmt.Printf("NonceLen:    %d\n", p.NonceLen)
		},
	}

	var profileEditCmd = &cobra.Command{
		Use:   "edit [name]",
		Short: "Interactively tune and apply a custom profile",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is READ-ONLY.")
				return
			}

			base := activeProfileForVault(vault)
			suggestedName := base.Name
			if suggestedName == "" || isBuiltinProfileName(suggestedName) {
				suggestedName = "custom"
			}
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				suggestedName = strings.TrimSpace(args[0])
			}

			fmt.Println("Edit profile values (press Enter to keep defaults)")
			chosenName := strings.TrimSpace(promptLine(fmt.Sprintf("Profile name [%s]: ", suggestedName)))
			if chosenName == "" {
				chosenName = suggestedName
			}

			memMB := readUint32WithDefault("Memory (MB)", base.Memory/1024)
			t := readUint32WithDefault("Time (iterations)", base.Time)
			par := readUint8WithDefault("Parallelism (threads)", base.Parallelism)
			cipherName := readCipherWithDefault("Encryption method", base.Cipher)
			saltLen := readIntWithDefault("Salt length (bytes)", base.SaltLen)
			nonceLen := readIntWithDefault("Nonce length (bytes)", base.NonceLen)
			if cipherName == src.CipherXChaCha20Poly1305 {
				nonceLen = 24
			}

			if memMB == 0 || t == 0 || par == 0 || saltLen <= 0 || nonceLen <= 0 {
				color.Red("Invalid values provided. Memory/time/parallelism must be > 0 and lengths must be positive.")
				return
			}

			customProfile := src.CryptoProfile{
				Name:        chosenName,
				KDF:         "argon2id",
				Cipher:      cipherName,
				Memory:      memMB * 1024,
				Time:        t,
				Parallelism: par,
				SaltLen:     saltLen,
				NonceLen:    nonceLen,
			}

			vault.CurrentProfileParams = &customProfile
			vault.Profile = chosenName
			src.AddCustomProfile(customProfile)

			data, err := src.EncryptVault(vault, masterPassword)
			if err != nil {
				color.Red("Encryption failed: %v", err)
				return
			}
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
				return
			}

			color.Green("Custom profile '%s' applied.", chosenName)
			src.LogAction("PROFILE_EDITED", fmt.Sprintf("Profile: %s, Mem=%dMB, Time=%d, Threads=%d", chosenName, memMB, t, par))
		},
	}

	var profileCreateCmd = &cobra.Command{
		Use:   "create <name>",
		Short: "Create a custom profile",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				reportUnlockError(err)
				return
			}
			if readonly {
				color.Red("Vault is READ-ONLY.")
				return
			}

			fmt.Println("\n--- Custom Security Profile Creation ---")
			fmt.Println("You are about to customize the underlying cryptographic parameters of your vault.")
			fmt.Println("Each field below affects how hard it is for an attacker to crack your vault,")
			fmt.Println("but also how long it takes for you to unlock it.")

			fmt.Println("\n[1] Memory (Argon2 Memory Cost)")
			fmt.Println("Explanation: The amount of RAM required to derive your encryption keys.")
			fmt.Println("Security: Higher memory cost protects against GPU/ASIC brute-force attacks.")
			fmt.Println("Tip: 64MB is standard. 256MB+ is hardened. Use what your system can comfortably spare.")
			memStr := promptLine("Memory (MB) [64]: ")
			mem := uint32(64)
			if memStr != "" {
				_, _ = fmt.Sscanf(memStr, "%d", &mem)
			}

			fmt.Println("\n[2] Time (Argon2 Iterations)")
			fmt.Println("Explanation: The number of times the hashing function is repeated.")
			fmt.Println("Security: More iterations mean a slower hash, making brute-force much slower.")
			fmt.Println("Tip: 3 is standard. Increase this if you want the 'unlock' process to take longer (more secure).")
			timeStr := promptLine("Time (Iterations) [3]: ")
			t := uint32(3)
			if timeStr != "" {
				_, _ = fmt.Sscanf(timeStr, "%d", &t)
			}

			fmt.Println("\n[3] Parallelism (Argon2 Threads)")
			fmt.Println("Explanation: The number of CPU threads used during key derivation.")
			fmt.Println("Security: Typically matched to your CPU's core count.")
			fmt.Println("Tip: 2-4 is usually ideal. Higher values don't necessarily increase security but use more CPU power.")
			parStr := promptLine("Parallelism [2]: ")
			p := uint8(2)
			if parStr != "" {
				_, _ = fmt.Sscanf(parStr, "%d", &p)
			}

			fmt.Println("\n[4] Salt Length")
			fmt.Println("Explanation: Random data added to your password before hashing.")
			fmt.Println("Security: Prevents 'Rainbow Table' attacks where pre-computed hashes are used.")
			fmt.Println("Tip: 16 bytes is standard. 32 bytes is very secure. Increasing this has negligible performance hit.")
			saltLenStr := promptLine("Salt Length (Bytes) [16]: ")
			saltLen := 16
			if saltLenStr != "" {
				_, _ = fmt.Sscanf(saltLenStr, "%d", &saltLen)
			}

			fmt.Println("\n[5] Encryption Method")
			fmt.Println("Explanation: The AEAD cipher used for vault payload and DEK slot encryption.")
			fmt.Println("Options: aes-gcm or xchacha20-poly1305.")
			cipherName := readCipherWithDefault("Encryption method", src.CipherAESGCM)

			fmt.Println("\n[6] Nonce Length (IV Size)")
			fmt.Println("Explanation: A 'Number used ONCE' for the selected AEAD encryption process.")
			fmt.Println("Security: Ensures that the same data encrypted twice looks different.")
			fmt.Println("Tip: 12 bytes is standard for AES-GCM. XChaCha20-Poly1305 requires 24 bytes.")
			defaultNonce := 12
			if cipherName == src.CipherXChaCha20Poly1305 {
				defaultNonce = 24
			}
			nonceLenStr := promptLine(fmt.Sprintf("Nonce Length (Bytes) [%d]: ", defaultNonce))
			nonceLen := defaultNonce
			if nonceLenStr != "" {
				_, _ = fmt.Sscanf(nonceLenStr, "%d", &nonceLen)
			}
			if cipherName == src.CipherXChaCha20Poly1305 {
				nonceLen = 24
			}

			customProfile := src.CryptoProfile{
				Name:        args[0],
				KDF:         "argon2id",
				Cipher:      cipherName,
				Memory:      mem * 1024,
				Time:        t,
				Parallelism: p,
				SaltLen:     saltLen,
				NonceLen:    nonceLen,
			}

			vault.CurrentProfileParams = &customProfile
			vault.Profile = args[0]
			src.AddCustomProfile(customProfile)

			data, err := src.EncryptVault(vault, masterPassword)
			if err != nil {
				color.Red("Encryption failed: %v", err)
				return
			}
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
			}
			color.Green("Custom profile '%s' applied.", args[0])
			src.LogAction("PROFILE_CREATED", fmt.Sprintf("Profile: %s, Params: Mem=%d, Time=%d, Par=%d", args[0], mem, t, p))
		},
	}

	profileCmd.AddCommand(profileListCmd, profileCurrentCmd, profileSetCmd, profileEditCmd, profileCreateCmd)

	var spaceCmd = &cobra.Command{
		Use:   "space",
		Short: "Manage custom spaces (formerly profiles)",
	}

	var spaceCreateCmd = &cobra.Command{
		Use:   "create [name]",
		Short: "Create a new space section",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPwd, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			exitIfVaultNewer(vault)

			newSpace := args[0]
			for _, p := range vault.Spaces {
				if p == newSpace {
					color.Yellow("Space '%s' already exists.", newSpace)
					return
				}
			}

			if len(vault.Spaces) == 0 {
				vault.Spaces = []string{"default"}
			}
			vault.Spaces = append(vault.Spaces, newSpace)
			data, err := src.EncryptVault(vault, masterPwd)
			if err != nil {
				color.Red("Error encrypting vault: %v\n", err)
				return
			}

			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
				return
			}

			color.Green("Space '%s' created successfully.\n", newSpace)
		},
	}

	var spaceSwitchCmd = &cobra.Command{
		Use:   "switch [name]",
		Short: "Switch to a specific space",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			masterPwd, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			exitIfVaultNewer(vault)

			target := args[0]
			if target == "default" {
				vault.CurrentSpace = ""
			} else {
				found := false
				if len(vault.Spaces) == 0 {
					vault.Spaces = []string{"default"}
				}

				for _, p := range vault.Spaces {
					if p == target {
						found = true
						break
					}
				}

				if !found {
					color.Red("Space '%s' not found.", target)
					color.Yellow("Available spaces: %v", vault.Spaces)
					return
				}
				vault.CurrentSpace = target
			}
			data, err := src.EncryptVault(vault, masterPwd)
			if err != nil {
				color.Red("Error encrypting vault: %v\n", err)
				return
			}

			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v\n", err)
				return
			}

			color.Green("Switched to space: %s\n", target)
		},
	}

	var spaceListCmd = &cobra.Command{
		Use:   "list",
		Short: "List all available spaces",
		Run: func(cmd *cobra.Command, args []string) {
			_, vault, _, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}

			if len(vault.Spaces) == 0 {
				vault.Spaces = []string{"default"}
			}

			counts := make(map[string]int)
			results := vault.SearchAll("")
			for _, r := range results {
				ns := r.Space
				if ns == "" {
					ns = "default"
				}
				counts[ns]++
			}

			spacesToList := vault.Spaces
			hasDefault := false
			for _, s := range spacesToList {
				if s == "default" {
					hasDefault = true
					break
				}
			}
			if !hasDefault {

				spacesToList = append([]string{"default"}, spacesToList...)
			}

			fmt.Println("Available Spaces:")
			for _, p := range spacesToList {
				current := " "
				if p == vault.CurrentSpace || (p == "default" && vault.CurrentSpace == "") {
					current = "*"
				}
				count := counts[p]
				fmt.Printf("%s %s (%d entries)\n", current, p, count)
			}
		},
	}

	spaceCmd.AddCommand(spaceSwitchCmd, spaceListCmd, spaceCreateCmd)
	policyCmd.AddCommand(policyLoadCmd, policyShowCmd, policyClearCmd)
	loadedCmd := &cobra.Command{
		Use:   "loaded",
		Short: "Show loaded policies",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("Loaded state")
			fmt.Println("============")

			fmt.Println("\n[policies]")
			policyDir := filepath.Join(filepath.Dir(vaultPath), "policies")
			policies, policyErr := src.LoadPolicies(policyDir)
			if policyErr != nil {
				fmt.Printf("error: %v\n", policyErr)
			} else if len(policies) == 0 {
				fmt.Printf("(none) dir=%s\n", policyDir)
			} else {
				names := make([]string, 0, len(policies))
				for _, p := range policies {
					label := strings.TrimSpace(p.Name)
					if label == "" {
						label = "(unnamed)"
					}
					names = append(names, label)
				}
				sort.Strings(names)
				fmt.Printf("dir=%s\n", policyDir)
				for _, name := range names {
					fmt.Printf("- %s\n", name)
				}
			}
		},
	}
	var cleanupCmd = &cobra.Command{
		Use:   "cleanup",
		Short: "Scan and clean up vault issues (deprecated fields, empty entries, expired items)",
		Run: func(cmd *cobra.Command, args []string) {
			masterPassword, vault, readonly, err := src_unlockVault()
			if err != nil {
				fmt.Println(err)
				return
			}
			if readonly {
				color.Red("Vault is in READ-ONLY mode. Cannot modify vault.\n")
				return
			}

			autoYes, _ := cmd.Flags().GetBool("yes")
			dryRun, _ := cmd.Flags().GetBool("dry-run")

			issues := src.RunCleanup(vault)
			if len(issues) == 0 {
				color.Green("\n  No issues found — vault is clean!\n")
				return
			}

			fmt.Println()
			color.HiCyan("  Vault Cleanup Report")
			color.HiCyan("  ====================")
			fmt.Println()

			var fixable, total int
			for _, iss := range issues {
				total++
				if iss.AutoFix {
					fixable++
				}
				switch iss.Severity {
				case "error":
					color.Red("  [%s] %s\n", iss.Section, iss.Message)
				case "warning":
					color.Yellow("  [%s] %s\n", iss.Section, iss.Message)
				default:
					color.Cyan("  [%s] %s\n", iss.Section, iss.Message)
				}
			}

			fmt.Printf("\n  Found %d issue(s), %d auto-fixable\n", total, fixable)

			if dryRun {
				color.Yellow("  Dry-run mode — no changes made.\n")
				return
			}

			if fixable == 0 {
				fmt.Println("  No auto-fixable issues to resolve.")
				return
			}

			if !autoYes {
				if !promptConfirm("\n  Apply auto-fixes? (y/n): ", false) {
					color.Yellow("  Cleanup cancelled.\n")
					return
				}
			}

			fixed := 0
			// Apply fixes in reverse to avoid index shifting when removing
			// adjacent items from the same slice.
			for i := len(issues) - 1; i >= 0; i-- {
				iss := issues[i]
				if iss.AutoFix && iss.RemoveFn != nil {
					iss.RemoveFn(vault)
					fixed++
				}
			}

			data, err := src.EncryptVault(vault, masterPassword)
			if err != nil {
				color.Red("  Failed to save vault: %v\n", err)
				return
			}
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("  Failed to save vault: %v\n", err)
				return
			}

			color.Green("\n  Cleanup complete! Fixed %d issue(s).\n", fixed)
			src.LogAction("VAULT_CLEANUP", fmt.Sprintf("Fixed %d/%d issues", fixed, total))
		},
	}
	cleanupCmd.Flags().BoolP("yes", "y", false, "Auto-apply all fixes without prompting")
	cleanupCmd.Flags().Bool("dry-run", false, "Scan only, don't make any changes")

	rootCmd.AddCommand(addCmd, getCmd, genCmd, modeCmd, sessionCmd, cinfoCmd, logsCmd, lgitCmd, totpCmd, importCmd, exportCmd, infoCmd, policyCmd, spaceCmd, setupCmd, unlockCmd, lockCmd, profileCmd, compromiseCmd, authCmd, loadedCmd, cleanupCmd, injectcmd.BuildInjectCmd(src_unlockVault))
	authCmd.AddCommand(authEmailCmd, authResetCmd, authChangeCmd, authRecoverCmd, authAlertsCmd, authLevelCmd, authQuorumSetupCmd, authQuorumRecoverCmd, authPasskeyCmd, authCodesCmd, authTouchIDCmd, newAuthLockoutCmd())
	authPasskeyCmd.AddCommand(authPasskeyRegisterCmd, authPasskeyVerifyCmd, authPasskeyDisableCmd)
	authCodesCmd.AddCommand(authCodesGenerateCmd, authCodesStatusCmd)
	authTouchIDCmd.AddCommand(authTouchIDSetupCmd, authTouchIDStatusCmd, authTouchIDRemoveCmd, authTouchIDTestCmd)

	var updateCmd = &cobra.Command{
		Use:   "update",
		Short: "Check for updates and self-update",
		Run: func(cmd *cobra.Command, args []string) {
			force, _ := cmd.Flags().GetBool("force")
			checkForUpdates(force)
		},
	}
	updateCmd.Flags().Bool("force", false, "Force update even if version is latest")
	rootCmd.AddCommand(updateCmd)
	rootCmd.AddCommand(mcpCmd)
	rootCmd.AddCommand(newDesktopCmd())
	rootCmd.AddCommand(newExtensionCmd(), newAutolockCmd(), newWatchtowerCmd())
	rootCmd.AddCommand(newAccountCmd(), newSyncCmd())
	totpCmd.AddCommand(newTOTPLinkCmd(), newTOTPUnlinkCmd())

	rootCmd.PersistentFlags().StringVarP(&vaultPath, "vault", "v", vaultPath, "Vault file path")
	rootCmd.Execute()
}

// Version is the single source of truth for the engine version. It is a var so
// release builds can override it with -ldflags "-X main.Version=...".
var Version = "12.0.0"

// releasesURL is where the update checker looks for the latest release.
const releasesURL = "https://api.github.com/repos/apms-org/apm/releases/latest"

func checkForUpdates(force bool) {
	fmt.Printf("Checking for updates... (Current version: %s)\n", Version)

	resp, err := http.Get(releasesURL)
	if err != nil {
		color.Red("Failed to check for updates: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		color.Red("Failed to fetch release info (Status: %d)", resp.StatusCode)
		return
	}

	var release struct {
		TagName string `json:"tag_name"`
		HtmlUrl string `json:"html_url"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadUrl string `json:"browser_download_url"`
		} `json:"assets"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		color.Red("Failed to decode release info: %v", err)
		return
	}

	latestVer := strings.TrimPrefix(release.TagName, "v")
	currentVer := strings.TrimPrefix(Version, "v")

	if !force && compareVersions(currentVer, latestVer) >= 0 {
		color.Green("You are using the latest version (%s).", release.TagName)
		return
	}

	fmt.Printf("New version available: %s\n", release.TagName)
	fmt.Println("Identifying update asset...")

	targetOS := runtime.GOOS
	if targetOS == "windows" {
		targetOS = "windows"
	}

	var downloadUrl string
	var assetName string

	for _, asset := range release.Assets {
		name := strings.ToLower(asset.Name)
		if strings.Contains(name, targetOS) && (strings.HasSuffix(name, ".exe") || !strings.Contains(name, ".")) {

			if targetOS == "windows" && !strings.HasSuffix(name, ".exe") {
				continue
			}
			downloadUrl = asset.BrowserDownloadUrl
			assetName = asset.Name
			break
		}
	}

	if downloadUrl == "" {
		color.Yellow("No suitable binary found for your OS (%s) in the latest release.", runtime.GOOS)
		color.Yellow("Please visit %s to download manually.", release.HtmlUrl)
		return
	}

	fmt.Printf("Downloading %s...\n", assetName)
	if err := doSelfUpdate(downloadUrl); err != nil {
		color.Red("Update failed: %v", err)
		return
	}

	color.Green("Update successful! Please restart the application.")
}

func compareVersions(v1, v2 string) int {

	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}

	for i := 0; i < maxLen; i++ {
		n1 := 0
		if i < len(parts1) {
			n1, _ = strconv.Atoi(parts1[i])
		}
		n2 := 0
		if i < len(parts2) {
			n2, _ = strconv.Atoi(parts2[i])
		}

		if n1 > n2 {
			return 1
		}
		if n1 < n2 {
			return -1
		}
	}
	return 0
}

func doSelfUpdate(url string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exeDir := filepath.Dir(exe)

	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	tmpFile := filepath.Join(exeDir, "apm.new")
	out, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, resp.Body)
	out.Close()
	if err != nil {
		os.Remove(tmpFile)
		return err
	}

	oldExe := exe + ".old"

	os.Remove(oldExe)

	if err := os.Rename(exe, oldExe); err != nil {
		return fmt.Errorf("failed to rename current binary: %v", err)
	}

	if err := os.Rename(tmpFile, exe); err != nil {
		os.Rename(oldExe, exe)
		return fmt.Errorf("failed to replace binary: %v", err)
	}

	return nil
}

func chooseProfileForInit() string {
	info := src.DetectSystemProfileInfo()
	recommended, reason := src.RecommendProfileForSystem(info)

	fmt.Println("\nProfile recommendation based on system info:")
	fmt.Printf("OS: %s/%s, CPU cores: %d", info.OS, info.Arch, info.CPUCores)
	if info.MemoryDetected {
		fmt.Printf(", RAM: %d MB", info.TotalMemoryMB)
	}
	fmt.Println()
	fmt.Printf("Recommended profile: %s (%s)\n", recommended, reason)
	if promptConfirm(fmt.Sprintf("Use '%s'? (Y/n): ", recommended), true) {
		return recommended
	}

	choice := strings.ToLower(strings.TrimSpace(promptLine(fmt.Sprintf("Choose profile [%s] (%s): ", recommended, strings.Join(src.GetAvailableProfiles(), ", ")))))
	if choice == "" {
		return recommended
	}
	if _, ok := src.Profiles[choice]; !ok {
		color.Yellow("Unknown profile '%s'. Using '%s'.", choice, recommended)
		return recommended
	}
	return choice
}

func activeProfileForVault(vault *src.Vault) src.CryptoProfile {
	if vault.CurrentProfileParams != nil {
		p := src.NormalizeCryptoProfile(*vault.CurrentProfileParams)
		if p.Name == "" {
			if vault.Profile != "" {
				p.Name = vault.Profile
			} else {
				p.Name = "standard"
			}
		}
		if p.KDF == "" {
			p.KDF = "argon2id"
		}
		return p
	}

	name := strings.TrimSpace(vault.Profile)
	if name == "" {
		name = "standard"
	}
	p := src.GetProfile(name)
	if p.Name == "" {
		p.Name = name
	}
	return src.NormalizeCryptoProfile(p)
}

func isBuiltinProfileName(name string) bool {
	_, ok := src.Profiles[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func displayCipherName(cipherName string) string {
	switch src.NormalizeCipherName(cipherName) {
	case src.CipherXChaCha20Poly1305:
		return "XChaCha20-Poly1305"
	default:
		return "AES-256-GCM"
	}
}

func readCipherWithDefault(label, defaultVal string) string {
	defaultVal = src.NormalizeCipherName(defaultVal)
	if defaultVal == "" {
		defaultVal = src.CipherAESGCM
	}
	raw := strings.TrimSpace(promptLine(fmt.Sprintf("%s [%s]: ", label, defaultVal)))
	if raw == "" {
		return defaultVal
	}
	parsed := src.NormalizeCipherName(raw)
	if parsed == "" {
		color.Yellow("Unknown encryption method '%s'. Keeping %s.", raw, defaultVal)
		return defaultVal
	}
	return parsed
}

func readUint32WithDefault(label string, defaultVal uint32) uint32 {
	raw := strings.TrimSpace(promptLine(fmt.Sprintf("%s [%d]: ", label, defaultVal)))
	if raw == "" {
		return defaultVal
	}
	var parsed uint32
	if _, err := fmt.Sscanf(raw, "%d", &parsed); err != nil {
		color.Yellow("Invalid value '%s'. Keeping %d.", raw, defaultVal)
		return defaultVal
	}
	return parsed
}

func readUint8WithDefault(label string, defaultVal uint8) uint8 {
	raw := strings.TrimSpace(promptLine(fmt.Sprintf("%s [%d]: ", label, defaultVal)))
	if raw == "" {
		return defaultVal
	}
	var parsed uint8
	if _, err := fmt.Sscanf(raw, "%d", &parsed); err != nil {
		color.Yellow("Invalid value '%s'. Keeping %d.", raw, defaultVal)
		return defaultVal
	}
	return parsed
}

func readIntWithDefault(label string, defaultVal int) int {
	raw := strings.TrimSpace(promptLine(fmt.Sprintf("%s [%d]: ", label, defaultVal)))
	if raw == "" {
		return defaultVal
	}
	var parsed int
	if _, err := fmt.Sscanf(raw, "%d", &parsed); err != nil {
		color.Yellow("Invalid value '%s'. Keeping %d.", raw, defaultVal)
		return defaultVal
	}
	return parsed
}

func truncateText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func verificationBadge(ok bool) string {
	if ok {
		return color.HiGreenString("[VERIFIED]")
	}
	return color.HiRedString("[UNVERIFIED]")
}

func saveVaultState(vault *src.Vault, masterPassword string) error {
	data, err := src.EncryptVault(vault, masterPassword)
	if err != nil {
		return err
	}
	return src.SaveVault(vaultPath, data)
}

var k_m = []byte("AaravMalooAPMSecureCloudSync2025!")

func d(b []byte) string {
	res := make([]byte, len(b))
	for i, v := range b {
		val := byte(v - 13)
		val = (val >> 3) | (val << 5)
		res[i] = val ^ byte(i) ^ k_m[i%len(k_m)]
	}
	return string(res)
}

func apmSMTPConfig() (string, int, string, string) {
	host := d([]byte{158, 117, 45, 157, 239, 134, 93, 93, 125, 93, 56, 206, 126, 166})
	port := 587
	user := d([]byte{14, 21, 29, 37, 45, 54, 61, 69, 77, 85, 232, 120, 21, 214, 61, 117, 109, 133, 215, 166, 197, 197})
	passEmail := d([]byte{78, 157, 85, 141, 159, 70, 93, 69, 149, 63, 38, 134, 142, 206, 103, 237, 197, 101, 61})
	return host, port, user, passEmail
}

func setAPMEmailBody(msg *gomail.Message, title string, paragraphs []string, code string, tips []string) {
	var textBuilder strings.Builder
	textBuilder.WriteString("APM Security Notification\n\n")
	textBuilder.WriteString(strings.TrimSpace(title))
	textBuilder.WriteString("\n\n")
	for _, p := range paragraphs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		textBuilder.WriteString(p)
		textBuilder.WriteString("\n\n")
	}
	if code != "" {
		textBuilder.WriteString("Verification code: ")
		textBuilder.WriteString(code)
		textBuilder.WriteString("\n\n")
	}
	if len(tips) > 0 {
		textBuilder.WriteString("Security tips:\n")
		for _, t := range tips {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			textBuilder.WriteString("- ")
			textBuilder.WriteString(t)
			textBuilder.WriteString("\n")
		}
	}
	msg.SetBody("text/plain", strings.TrimSpace(textBuilder.String())+"\n")

	var htmlBuilder strings.Builder
	htmlBuilder.WriteString(`<!doctype html>
<html>
<body style="margin:0;padding:28px;background:linear-gradient(160deg,#f8fafc 0%,#edf2f7 100%);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:680px;margin:0 auto;">
    <tr>
      <td style="padding:0 0 14px;">
        <div style="display:inline-block;background:#0f172a;color:#ffffff;font-size:12px;letter-spacing:0.08em;padding:6px 10px;border-radius:999px;">APM SECURITY</div>
      </td>
    </tr>
    <tr>
      <td style="background:#ffffff;border:1px solid #e5e7eb;border-radius:14px;padding:34px;box-shadow:0 16px 45px rgba(2,6,23,0.07);">
        <div style="font-size:30px;font-weight:800;letter-spacing:0.06em;margin-bottom:18px;">APM</div>
        <h1 style="font-size:29px;line-height:1.3;margin:0 0 20px;">`)
	htmlBuilder.WriteString(html.EscapeString(strings.TrimSpace(title)))
	htmlBuilder.WriteString(`</h1>`)
	for _, p := range paragraphs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		htmlBuilder.WriteString(`<p style="font-size:18px;line-height:1.65;margin:0 0 14px;">`)
		htmlBuilder.WriteString(html.EscapeString(p))
		htmlBuilder.WriteString(`</p>`)
	}
	if code != "" {
		htmlBuilder.WriteString(`<div style="margin:20px 0 16px;"><span style="display:inline-block;padding:18px 24px;border-radius:12px;background:#f3f4f6;color:#111827;font-size:46px;font-weight:800;letter-spacing:0.28em;">`)
		htmlBuilder.WriteString(html.EscapeString(code))
		htmlBuilder.WriteString(`</span></div>`)
	}
	if len(tips) > 0 {
		htmlBuilder.WriteString(`<div style="margin-top:18px;padding:16px 18px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:10px;"><div style="font-size:14px;font-weight:700;color:#334155;letter-spacing:0.04em;margin-bottom:8px;">SECURITY TIPS</div><ul style="padding-left:20px;margin:0;">`)
		for _, t := range tips {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			htmlBuilder.WriteString(`<li style="font-size:14px;line-height:1.55;color:#475569;margin:0 0 6px;">`)
			htmlBuilder.WriteString(html.EscapeString(t))
			htmlBuilder.WriteString(`</li>`)
		}
		htmlBuilder.WriteString(`</ul></div>`)
	}
	htmlBuilder.WriteString(`</td>
    </tr>
    <tr>
      <td style="padding:14px 2px 0;color:#64748b;font-size:12px;line-height:1.6;">
        This is an automated security message from APM.
      </td>
    </tr>
  </table>
</body>
</html>`)
	msg.AddAlternative("text/html", htmlBuilder.String())
}

func copyToClipboardWithExpiry(text string) {
	if text == "" {
		return
	}
	copyToClipboard(text)
	color.Green("Secret copied to clipboard.")
}

func copyToClipboard(text string) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell", "Set-Clipboard", "-Value", fmt.Sprintf("'%s'", strings.ReplaceAll(text, "'", "''")))
	} else if runtime.GOOS == "darwin" {
		cmd = exec.Command("pbcopy")
		cmd.Stdin = strings.NewReader(text)
	} else {
		cmd = exec.Command("xclip", "-selection", "clipboard")
		cmd.Stdin = strings.NewReader(text)
	}
	cmd.Run()
}

// syncTouchIDCredential keeps the Keychain (Touch ID) copy of the master
// password in sync when the master password changes. The Keychain item is only
// ever written here (during a deliberate rotation) or by an explicit
// `pm auth touchid setup` — routine unlocks never write to it.
func syncTouchIDCredential(newPass string) {
	if !touchid.IsConfigured() {
		return
	}
	if err := touchid.Setup(newPass); err != nil {
		color.Yellow("Touch ID credential not updated: %v. Run 'pm auth touchid setup'.", err)
		return
	}
	color.Green("Touch ID credential updated with the new master password.")
}

// vaultNewerMessage is shown when the vault was written by a newer engine.
const vaultNewerMessage = "This vault was updated by a newer version of pm. Update pm to edit it."

// src_unlockVault is the shared unlock entry point for CLI commands. A vault
// written by a newer pm opens read-only: reads keep working, while writes are
// refused here (readonly) and again by src.EncryptVault (ErrVaultNewer).
func src_unlockVault() (string, *src.Vault, bool, error) {
	pass, vault, readonly, err := unlockVaultCredentials()
	if err == nil && vault.IsNewerFormat() {
		warnVaultNewer()
		readonly = true
	}
	return pass, vault, readonly, err
}

func warnVaultNewer() {
	fmt.Fprintln(os.Stderr, color.YellowString(vaultNewerMessage))
}

// exitIfVaultNewer stops a write command up front when the vault belongs to a
// newer pm, before any side effect. src_unlockVault has already said why.
func exitIfVaultNewer(v *src.Vault) {
	if v.IsNewerFormat() {
		os.Exit(1)
	}
}

// cliSaveError prints a failed vault save, using the plain-language message
// when the vault belongs to a newer pm.
func cliSaveError(err error) {
	if errors.Is(err, src.ErrVaultNewer) {
		color.Red(vaultNewerMessage)
		return
	}
	color.Red("Error saving vault: %v", err)
}

// unlockVaultCredentials tries reusable credentials first and only falls back
// to the interactive path when no valid ephemeral or session-based unlock is
// available.
func unlockVaultCredentials() (string, *src.Vault, bool, error) {
	if !src.VaultExists(vaultPath) {
		return "", nil, false, fmt.Errorf("Vault not found. Run 'pm setup'.")
	}

	if ephID := strings.TrimSpace(os.Getenv("APM_EPHEMERAL_ID")); ephID != "" {
		eph, err := src.ValidateEphemeralSession(ephID, os.Getpid(), strings.TrimSpace(os.Getenv("APM_EPHEMERAL_AGENT")))
		if err == nil {
			data, lerr := src.LoadVault(vaultPath)
			if lerr == nil {
				vault, derr := src.DecryptVault(data, eph.MasterPassword, 1)
				if derr == nil {
					readonly := eph.Scope == "read"
					src.LogAction("EPHEMERAL_UNLOCK", fmt.Sprintf("Unlocked using ephemeral session '%s' scope=%s", eph.ID, eph.Scope))
					return eph.MasterPassword, vault, readonly, nil
				}
			}
		}
	}

	if session, err := src.GetSession(); err == nil {
		data, err := src.LoadVault(vaultPath)
		if err == nil {
			vault, err := src.DecryptVault(data, session.MasterPassword, 1)
			if err == nil {
				if vault.NeedsRepair && !vault.IsNewerFormat() && !session.ReadOnly {
					updatedData, _ := src.EncryptVault(vault, session.MasterPassword)
					src.SaveVault(vaultPath, updatedData)
				}
				return session.MasterPassword, vault, session.ReadOnly, nil
			}
		}
		src.KillSession()
	}

	data, err := src.LoadVault(vaultPath)
	if err != nil {
		return "", nil, false, err
	}

	for i := 0; i < 3; i++ {
		if err := src.CheckUnlockAllowed(data); err != nil {
			return "", nil, false, cliGuardError(err, data)
		}

		var pass string
		var err error
		var usedTouchID bool

		// Try Touch ID first if configured
		if i == 0 && strings.TrimSpace(os.Getenv("APM_DESKTOP_NO_TOUCHID")) == "" && touchid.IsConfigured() {
			if p, terr := touchid.GetPassword(); terr == nil {
				pass = p
				usedTouchID = true
				unlockNote(fmt.Sprintf, "  Unlocked via Touch ID")
			} else if terr != touchid.ErrAuthFailed {
				unlockNote(color.YellowString, "Touch ID error: %v — falling back to password", terr)
			}
		}

		if pass == "" {
			pass, err = promptPassword(fmt.Sprintf("Master Password (attempt %d/3): ", i+1))
			if err != nil {
				return "", nil, false, err
			}
		}

		vault, err := src.DecryptVault(data, pass, 1)

		// Touch ID provided a stale password: unlock with the current password,
		// but NEVER rewrite the Keychain item implicitly here. The stored
		// credential is only written by an explicit `pm auth touchid setup` or a
		// master-password change — create once, read afterwards.
		if err != nil && usedTouchID {
			unlockNote(color.YellowString, "\n  Touch ID password is outdated. Run 'pm auth touchid setup' to refresh it.\n")
			newPass, rErr := promptPassword("  Master Password: ")
			if rErr == nil {
				pass = newPass
				vault, err = src.DecryptVault(data, newPass, 1)
			}
		}

		if err == nil {
			via := "password"
			if usedTouchID {
				via = "Touch ID"
			}
			failed := src.RecordUnlockSuccess()
			touch := touchid.IsConfigured()
			events := src.RecordUnlockActivity(vault, src.UnlockActivity{Source: src.UnlockSourceCLI, Via: via, FailedSince: failed, TouchID: &touch})
			src.LogAction("VAULT_UNLOCKED", "CLI unlock via "+via)

			// A vault from a newer pm opens read-only and is not rewritten.
			if !vault.IsNewerFormat() {
				updatedData, _ := src.EncryptVault(vault, pass)
				src.SaveVault(vaultPath, updatedData)
			}

			policy := lockPolicyOf(vault)
			_ = policy.startSession(pass, false)
			if !quietUnlockLine {
				unlockNote(color.CyanString, "%s", policy.unlockedLine())
			}
			printUnlockActivity(vault, failed, events)

			return pass, vault, false, nil
		}

		src.LogAction("UNLOCK_FAILED", "Incorrect master password (CLI)")
		guardErr := src.RecordUnlockFailure(src.UnlockSourceCLI, data)
		var wrong *src.ErrWrongPassword
		if errors.As(guardErr, &wrong) && wrong.Wait == 0 {
			unlockNote(color.RedString, "Wrong password.")
			continue
		}
		return "", nil, false, cliGuardError(guardErr, data)
	}

	return "", nil, false, fmt.Errorf("too many failed attempts")
}

// quietUnlockLine is set by pm unlock, which prints its own "Vault unlocked"
// line with the session limits it was given.
var quietUnlockLine bool

// unlockNote prints a line about the unlock itself on stderr, so it never
// mixes with what the command prints (pm watchtower --json, pm get x > file).
func unlockNote(c func(format string, a ...interface{}) string, format string, a ...interface{}) {
	fmt.Fprintln(os.Stderr, c(format, a...))
}

// reportUnlockError prints why the unlock failed, on stderr, for commands
// that have no message of their own for it.
func reportUnlockError(err error) {
	fmt.Fprintln(os.Stderr, color.RedString("%v", err))
}

// unlockGuardError is a guard error worded for the terminal. The unlock
// returns it without printing it, and the command prints it once, like any
// other reason the unlock failed.
type unlockGuardError struct {
	msg string
	err error
}

func (e *unlockGuardError) Error() string { return e.msg }
func (e *unlockGuardError) Unwrap() error { return e.err }

// cliGuardError words a guard error for pm. When the vault needs recovery it
// names the command that works for this vault. vaultData may be nil.
func cliGuardError(err error, vaultData []byte) error {
	var rec *src.ErrRecoveryRequired
	if !errors.As(err, &rec) {
		return err
	}
	how := "run 'pm auth recover'"
	if info, ok := src.ParseVaultHeaderRecovery(vaultData); ok {
		key := len(info.EmailHash) > 0 && len(info.KeyHash) > 0 && len(info.DEKSlot) > 0
		quorum := info.RecoveryShareThreshold >= 2 && len(info.RecoveryShareHashes) > 0
		switch {
		case key && quorum:
			how = "run 'pm auth recover' (recovery key) or 'pm auth quorum-recover' (trustee shares)"
		case quorum:
			how = "run 'pm auth quorum-recover'"
		}
	}
	return &unlockGuardError{msg: fmt.Sprintf("%d wrong passwords. This vault now needs recovery to open: %s.", rec.Failures, how), err: err}
}

// printUnlockActivity is the short note after an unlock: wrong passwords
// since the last one, and how much new activity there is to review.
func printUnlockActivity(v *src.Vault, failed *src.FailedSince, events []src.ActivityEvent) {
	if failed != nil && failed.Count > 0 {
		sources := strings.Join(failed.Sources, ", ")
		if sources == "" {
			sources = "unknown"
		}
		noun := "wrong passwords"
		if failed.Count == 1 {
			noun = "wrong password"
		}
		unlockNote(color.YellowString, "%d %s since your last unlock (last: %s, %s).", failed.Count, noun, src.HumanWhen(failed.Last, time.Now()), sources)
	}
	_, unack := src.ListActivity(v, 0, false)
	if unack > 0 {
		noun := "events"
		if unack == 1 {
			noun = "event"
		}
		unlockNote(color.YellowString, "%d new security %s. Run 'pm watchtower activity' to review.", unack, noun)
	}
}

type ScoredResult struct {
	Result src.SearchResult
	Score  int
}

func rankMatch(query, target string) int {
	if query == "" {
		return 1
	}
	q := strings.ToLower(query)
	t := strings.ToLower(target)

	if q == t {
		return 1000
	}

	terms := strings.Fields(q)
	totalScore := 0
	foundAll := true

	for _, term := range terms {
		termScore := 0
		if term == t {
			termScore = 500
		} else if strings.HasPrefix(t, term) {
			termScore = 200
		} else if strings.Contains(t, term) {
			termScore = 100
		} else {
			qi := 0
			ti := 0
			matchCount := 0
			for qi < len(term) && ti < len(t) {
				if term[qi] == t[ti] {
					matchCount++
					qi++
				}
				ti++
			}
			if matchCount == len(term) {
				termScore = 50
			} else {
				foundAll = false
				break
			}
		}
		totalScore += termScore
	}

	if !foundAll {
		return 0
	}

	return totalScore
}

func handleInteractiveEntries(v *src.Vault, masterPassword, initialQuery string, readonly, showPass bool) {
	query := []rune(initialQuery)
	cursor := len(query)
	selectedIndex := 0
	selectedItems := make(map[string]src.SearchResult)

	if !tty.Interactive() {
		results := performSearch(v, string(query))
		if len(results) == 0 {
			fmt.Println("No matching entries found.")
			return
		}
		if len(results) == 1 {
			displayEntry(v, results[0], showPass, false)
		} else {
			look := newItemLookup(v)
			for i, r := range results {
				fmt.Printf("%s %s\n", resultIndex(i, len(results)), resultLine(look, r))
			}
		}
		return
	}

	screen := &rawScreen{}
	if err := screen.enter(); err != nil {
		fmt.Printf("Error entering raw mode: %v\n", err)
		return
	}
	defer screen.leave()

	const (
		focusSearch = 0
		focusList   = 1
	)
	const displayLimit = 20
	focusMode := focusSearch

	// Editing the query always moves the focus to it and starts the list over.
	edited := func() {
		selectedIndex = 0
		focusMode = focusSearch
	}
	insert := func(rs []rune) {
		if len(rs) == 0 {
			return
		}
		q := make([]rune, 0, len(query)+len(rs))
		q = append(q, query[:cursor]...)
		q = append(q, rs...)
		query = append(q, query[cursor:]...)
		cursor += len(rs)
		edited()
	}
	deleteRange := func(from, to int) {
		from, to = max(from, 0), min(to, len(query))
		if from >= to {
			return
		}
		query = append(query[:from:from], query[to:]...)
		cursor = from
		edited()
	}
	wordLeft := func() int {
		i := cursor
		for i > 0 && unicode.IsSpace(query[i-1]) {
			i--
		}
		for i > 0 && !unicode.IsSpace(query[i-1]) {
			i--
		}
		return i
	}
	selectionKey := func(r src.SearchResult) string { return fmt.Sprintf("%s:%s", r.Type, r.Identifier) }

	for {
		look := newItemLookup(v)
		results := searchItems(look, string(query))
		if len(results) > 0 {
			if selectedIndex >= len(results) {
				selectedIndex = len(results) - 1
			}
			if selectedIndex < 0 {
				selectedIndex = 0
			}
		} else {
			selectedIndex = 0
		}

		profileDisplay := v.CurrentSpace
		if profileDisplay == "" {
			profileDisplay = "default"
		}

		fmt.Print("\033[H\033[J")
		fmt.Printf("\x1b[1;36mAPM Search & Manage\x1b[0m | Space: \x1b[1;32m%s\x1b[0m (readonly: %v)\r\n", profileDisplay, readonly)

		if focusMode == focusSearch {
			at, after := " ", ""
			if cursor < len(query) {
				at, after = string(query[cursor]), string(query[cursor+1:])
			}
			fmt.Printf("\x1b[1;33mQuery:\x1b[0m \x1b[1;37m%s\x1b[7m%s\x1b[27m%s\x1b[0m\r\n", string(query[:cursor]), at, after)
		} else {
			fmt.Printf("\x1b[1;33mQuery:\x1b[0m %s\r\n", string(query))
		}
		fmt.Print("\r--------------------------------------------------\r\n")

		start := 0
		if len(results) > displayLimit {
			if selectedIndex >= displayLimit {
				start = selectedIndex - displayLimit + 1
			}
			maxStart := len(results) - displayLimit
			if start > maxStart {
				start = maxStart
			}
		}
		end := len(results)
		if end > start+displayLimit {
			end = start + displayLimit
		}
		for i := start; i < end; i++ {
			r := results[i]
			prefix := "  "
			if _, exists := selectedItems[selectionKey(r)]; exists {
				prefix = "* "
			}
			line := fmt.Sprintf("%s%s %s", prefix, resultIndex(i, len(results)), resultLine(look, r))
			if i == selectedIndex {
				if focusMode == focusList {
					fmt.Printf("\x1b[1;7m %s \x1b[0m \x1b[1;32m<-- PRESS E/D/V/SPACE/S\x1b[0m\r\n", line)
				} else {
					fmt.Printf("\x1b[1;7m %s \x1b[0m\r\n", line)
				}
			} else {
				fmt.Printf(" %s \r\n", line)
			}
		}

		if len(results) == 0 {
			fmt.Print("\r (No entries found)\r\n")
		}

		fmt.Print("\r\n\r--------------------------------------------------------------\r\n")
		if focusMode == focusSearch {
			fmt.Print("\r\x1b[1;37mType to Search\x1b[0m | \x1b[1;37m←→ Home/End\x1b[0m: Cursor | \x1b[1;37m^U\x1b[0m: Clear | \x1b[1;37m^W\x1b[0m: Word | \x1b[1;37m↑↓ PgUp/PgDn\x1b[0m: Navigate\r\n")
			fmt.Print("\r\x1b[1;37mTab/Enter\x1b[0m: Focus List | \x1b[1;37mEsc\x1b[0m: Exit\r\n")
		} else {
			fmt.Print("\r\x1b[1;37m↑↓/j/k PgUp/PgDn Home/End\x1b[0m: Navigate | \x1b[1;37mSpace\x1b[0m: Quicklook | \x1b[1;37ms\x1b[0m: Select | \x1b[1;37ma\x1b[0m: All | \x1b[1;37mc\x1b[0m: Clear\r\n")
			fmt.Print("\r\x1b[1;37mEnter/v\x1b[0m: View | \x1b[1;37mi\x1b[0m: Metadata | \x1b[1;37me\x1b[0m: Edit | \x1b[1;37md\x1b[0m: Delete | \x1b[1;37mEsc/Tab\x1b[0m: Focus Search\r\n")
		}

		k, err := tty.ReadKey()
		if err != nil {
			fmt.Print("\033[H\033[J")
			if errors.Is(err, tty.ErrInterrupted) {
				exitInterrupted()
			}
			break
		}

		// act runs a sub-screen (view, edit, delete...) in cooked mode.
		act := func(action byte) {
			if len(results) == 0 {
				return
			}
			res := results[selectedIndex]
			screen.cooked(func() { handleAction(v, masterPassword, res, action, readonly, showPass) })
		}
		inList := focusMode == focusList
		plain := k.Type == tty.KeyRune && k.Mod&(tty.ModAlt|tty.ModCtrl|tty.ModMeta) == 0

		switch {
		case k.Type == tty.KeyResume, k.IsCtrl('l'):
			// Redraw.
		case k.Type == tty.KeyUp, inList && k.IsRune('k'), k.IsCtrl('p'):
			if selectedIndex > 0 {
				selectedIndex--
			}
		case k.Type == tty.KeyDown, inList && k.IsRune('j'), k.IsCtrl('n'):
			if selectedIndex < len(results)-1 {
				selectedIndex++
			}
		case k.Type == tty.KeyPgUp:
			selectedIndex = max(selectedIndex-displayLimit, 0)
		case k.Type == tty.KeyPgDn:
			selectedIndex = max(min(selectedIndex+displayLimit, len(results)-1), 0)
		case k.Type == tty.KeyHome && inList:
			selectedIndex = 0
		case k.Type == tty.KeyEnd && inList:
			selectedIndex = max(len(results)-1, 0)
		case k.Type == tty.KeyHome, k.IsCtrl('a') && !inList:
			cursor = 0
		case k.Type == tty.KeyEnd, k.IsCtrl('e') && !inList:
			cursor = len(query)
		case k.Type == tty.KeyLeft:
			focusMode = focusSearch
			if k.Mod&(tty.ModAlt|tty.ModCtrl|tty.ModMeta) != 0 {
				cursor = wordLeft()
			} else if cursor > 0 {
				cursor--
			}
		case k.Type == tty.KeyRight:
			focusMode = focusSearch
			if k.Mod&(tty.ModAlt|tty.ModCtrl|tty.ModMeta) != 0 {
				for cursor < len(query) && unicode.IsSpace(query[cursor]) {
					cursor++
				}
				for cursor < len(query) && !unicode.IsSpace(query[cursor]) {
					cursor++
				}
			} else if cursor < len(query) {
				cursor++
			}
		case k.Type == tty.KeyTab, k.Type == tty.KeyShiftTab:
			focusMode = 1 - focusMode
		case k.Type == tty.KeyEnter:
			if !inList {
				focusMode = focusList
			} else {
				act('v')
			}
		case k.Type == tty.KeyEsc:
			if !inList {
				fmt.Print("\033[H\033[J")
				return
			}
			focusMode = focusSearch
		case k.IsCtrl('d'):
			if len(query) == 0 {
				fmt.Print("\033[H\033[J")
				return
			}
			deleteRange(cursor, cursor+1)
		case k.Type == tty.KeyBackspace:
			if k.Mod&(tty.ModAlt|tty.ModCtrl|tty.ModMeta) != 0 {
				deleteRange(wordLeft(), cursor)
			} else {
				deleteRange(cursor-1, cursor)
			}
		case k.Type == tty.KeyDelete:
			deleteRange(cursor, cursor+1)
		case k.IsCtrl('u'):
			deleteRange(0, len(query))
		case k.IsCtrl('k'):
			deleteRange(cursor, len(query))
		case k.IsCtrl('w'):
			deleteRange(wordLeft(), cursor)
		case k.Type == tty.KeyPaste:
			var rs []rune
			for _, r := range k.Paste {
				switch {
				case r == '\r' || r == '\n' || r == '\t':
					rs = append(rs, ' ')
				case unicode.IsPrint(r):
					rs = append(rs, r)
				}
			}
			insert([]rune(strings.TrimSpace(string(rs))))
		case inList && k.IsRune(' '):
			act('q')
		case inList && (k.IsRune('s') || k.IsRune('S')):
			if len(results) > 0 {
				key := selectionKey(results[selectedIndex])
				if _, exists := selectedItems[key]; exists {
					delete(selectedItems, key)
				} else {
					selectedItems[key] = results[selectedIndex]
				}
			}
		case inList && k.IsRune('a'):
			for _, r := range results {
				selectedItems[selectionKey(r)] = r
			}
		case inList && k.IsRune('c'):
			selectedItems = make(map[string]src.SearchResult)
		case inList && k.IsRune('e'):
			if len(selectedItems) == 0 {
				act('e')
				break
			}
			screen.cooked(func() {
				for key, res := range selectedItems {
					fmt.Print("\033[H\033[J")
					editEntryInVault(v, masterPassword, res)
					delete(selectedItems, key)
					pressEnterToContinue()
				}
			})
		case inList && k.IsRune('d'):
			if len(selectedItems) == 0 {
				act('d')
				break
			}
			screen.cooked(func() {
				fmt.Print("\033[H\033[J")
				if readonly {
					color.Red("Vault is READ-ONLY.")
					pressEnterToContinue()
					return
				}
				if !promptConfirm(fmt.Sprintf("Are you sure you want to delete %d selected items? (y/n): ", len(selectedItems)), false) {
					return
				}
				for key, res := range selectedItems {
					if deleteEntryByResult(v, res) {
						delete(selectedItems, key)
					}
				}
				data, err := src.EncryptVault(v, masterPassword)
				if err == nil {
					err = src.SaveVault(vaultPath, data)
				}
				if err != nil {
					cliSaveError(err)
				} else {
					color.Green("Bulk deletion complete.")
				}
				pressEnterToContinue()
			})
		case inList && k.IsRune('v'):
			act('v')
		case inList && k.IsRune('i'):
			if len(selectedItems) == 0 {
				act('i')
				break
			}
			screen.cooked(func() {
				for _, res := range selectedItems {
					fmt.Print("\033[H\033[J")
					displayEntryMetadata(v, res)
					pressEnterToContinue()
				}
			})
		case plain && unicode.IsPrint(k.Rune):
			insert([]rune{k.Rune})
		}
	}

	// Clear the screen on exit so the shell prompt doesn't
	// appear in the middle of the UI area.
	fmt.Print("\033[H\033[J")
}

func performSearch(v *src.Vault, query string) []src.SearchResult {
	return searchItems(newItemLookup(v), query)
}

// searchItems ranks items by name first. A login also matches on its
// username, its websites and its passkeys' sites, and an Authenticator code on
// its linked sites, below any name match.
func searchItems(look *itemLookup, query string) []src.SearchResult {
	q := strings.ToLower(strings.TrimSpace(query))
	var scored []ScoredResult
	for _, r := range look.v.SearchAll("") {
		score := rankMatch(query, r.Identifier)
		if ref, ok := look.ref(r); ok && q != "" {
			if t := itemTitle(ref); t != r.Identifier {
				score = max(score, rankMatch(query, t))
			}
			for _, term := range look.searchTerms(ref) {
				if term != "" && strings.Contains(strings.ToLower(term), q) {
					score = max(score, 90)
				}
			}
		}
		if score > 0 {
			scored = append(scored, ScoredResult{r, score})
		}
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score == scored[j].Score {
			return scored[i].Result.Identifier < scored[j].Result.Identifier
		}
		return scored[i].Score > scored[j].Score
	})

	var out []src.SearchResult
	for _, s := range scored {
		out = append(out, s.Result)
	}
	return out
}

func currentSpaceDisplay(v *src.Vault) string {
	if v == nil || strings.TrimSpace(v.CurrentSpace) == "" {
		return "default"
	}
	return strings.TrimSpace(v.CurrentSpace)
}

func normalizeDomainInput(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "www.")
	if idx := strings.Index(raw, "/"); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(raw)
}

func totpOrderKey(entry src.TOTPEntry) string {
	space := strings.TrimSpace(entry.Space)
	if space == "" {
		space = "default"
	}
	return strings.ToLower(space + "|" + strings.TrimSpace(entry.Account))
}

func orderedTOTPEntries(v *src.Vault) []src.TOTPEntry {
	if v == nil {
		return nil
	}
	all := v.AllTOTPs()
	if len(all) == 0 {
		return nil
	}
	current := currentSpaceDisplay(v)
	target := make([]src.TOTPEntry, 0, len(all))
	for _, entry := range all {
		space := strings.TrimSpace(entry.Space)
		if space == "" {
			space = "default"
		}
		if strings.EqualFold(space, current) {
			target = append(target, entry)
		}
	}

	if len(target) == 0 {
		return target
	}

	orderIndex := make(map[string]int, len(v.TOTPOrder))
	for i, key := range v.TOTPOrder {
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "" {
			orderIndex[key] = i
		}
	}

	sort.SliceStable(target, func(i, j int) bool {
		keyI := totpOrderKey(target[i])
		keyJ := totpOrderKey(target[j])
		idxI, okI := orderIndex[keyI]
		idxJ, okJ := orderIndex[keyJ]
		if okI && okJ {
			return idxI < idxJ
		}
		if okI != okJ {
			return okI
		}
		return strings.ToLower(target[i].Account) < strings.ToLower(target[j].Account)
	})
	return target
}

func persistTOTPOrder(v *src.Vault, masterPassword string, ordered []src.TOTPEntry) error {
	kept := make([]string, 0, len(v.TOTPOrder)+len(ordered))
	seen := make(map[string]struct{}, len(v.TOTPOrder)+len(ordered))

	currentPrefix := strings.ToLower(currentSpaceDisplay(v) + "|")
	for _, entry := range ordered {
		key := totpOrderKey(entry)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		kept = append(kept, key)
	}
	for _, key := range v.TOTPOrder {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" || strings.HasPrefix(key, currentPrefix) {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		kept = append(kept, key)
	}

	v.TOTPOrder = kept
	data, err := src.EncryptVault(v, masterPassword)
	if err != nil {
		return err
	}
	return src.SaveVault(vaultPath, data)
}

func findTOTPEntry(entries []src.TOTPEntry, query string) (src.TOTPEntry, bool) {
	query = strings.TrimSpace(query)
	if query == "" {
		return src.TOTPEntry{}, false
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Account, query) {
			return entry, true
		}
	}

	lowerQuery := strings.ToLower(query)
	for _, entry := range entries {
		if strings.Contains(strings.ToLower(entry.Account), lowerQuery) {
			return entry, true
		}
	}
	return src.TOTPEntry{}, false
}

func runInteractiveTOTP(v *src.Vault, masterPassword string) {
	entries := orderedTOTPEntries(v)
	if len(entries) == 0 {
		fmt.Println("No TOTP entries found.")
		return
	}

	if !tty.Interactive() {
		for i, entry := range entries {
			code, err := src.GenerateTOTP(entry.Secret)
			if err != nil {
				code = "INVALID"
			}
			fmt.Printf("[%d] %-24s : %s%s\n", i+1, entry.Account, code, totpSiteSuffix(v, entry.Account))
		}
		return
	}

	screen := &rawScreen{}
	if err := screen.enter(); err != nil {
		color.Red("Failed to initialize interactive TOTP view: %v", err)
		return
	}
	defer screen.leave()

	fmt.Print("\x1b[?25l\r\n")
	defer fmt.Print("\x1b[?25h")

	selected := 0
	status := ""
	copyEntry := func(entry src.TOTPEntry) {
		code, err := src.GenerateTOTP(entry.Secret)
		if err != nil {
			status = color.RedString("Failed to generate TOTP for %s", entry.Account)
			return
		}
		copyToClipboard(code)
		src.LogAction("TOTP_COPIED", fmt.Sprintf("Account: %s", entry.Account))
		status = color.GreenString("Copied TOTP for %s", entry.Account)
	}
	move := func(entries []src.TOTPEntry, to int) {
		entries[selected], entries[to] = entries[to], entries[selected]
		if err := persistTOTPOrder(v, masterPassword, entries); err != nil {
			status = color.RedString("Failed to save TOTP order: %v", err)
			return
		}
		dir := "up"
		if to > selected {
			dir = "down"
		}
		selected = to
		status = color.CyanString("Moved %s %s", entries[selected].Account, dir)
	}

	for {
		entries = orderedTOTPEntries(v)
		if len(entries) == 0 {
			fmt.Print("\033[H\033[J")
			fmt.Print("\rNo TOTP entries left in the current space.\r\n")
			return
		}
		if selected < 0 {
			selected = 0
		}
		if selected >= len(entries) {
			selected = len(entries) - 1
		}

		fmt.Print("\033[H\033[J")
		fmt.Printf("\rAPM TOTP | Space: %s | Refresh: %ds\r\n", currentSpaceDisplay(v), src.TimeRemaining())
		fmt.Print("\rEnter: copy selected | 1-9: copy by number | Shift+Up/Down: reorder | Up/Down/Home/End: move | q/Esc: exit\r\n")
		if status != "" {
			fmt.Printf("\r%s\r\n", status)
			status = ""
		}
		fmt.Print("\r--------------------------------------------------------------\r\n")
		for i, entry := range entries {
			code, err := src.GenerateTOTP(entry.Secret)
			if err != nil {
				code = "INVALID"
			}
			marker := " "
			if i == selected {
				marker = ">"
			}
			fmt.Printf("\r%s [%d] %-26s %s%s\r\n", marker, i+1, entry.Account, code, totpSiteSuffix(v, entry.Account))
		}

		// Redraw at least once a second so the codes and countdown stay live.
		k, ok, err := tty.ReadKeyTimeout(time.Second)
		if err != nil {
			fmt.Print("\x1b[?25h")
			if errors.Is(err, tty.ErrInterrupted) {
				exitInterrupted()
			}
			return
		}
		if !ok {
			continue
		}
		shift := k.Mod&tty.ModShift != 0
		switch {
		case k.Type == tty.KeyEsc, k.IsRune('q'), k.IsRune('Q'), k.IsCtrl('d'):
			return
		case k.Type == tty.KeyEnter:
			copyEntry(entries[selected])
		case k.Type == tty.KeyRune && k.Mod == 0 && k.Rune >= '1' && k.Rune <= '9':
			if idx := int(k.Rune - '1'); idx < len(entries) {
				copyEntry(entries[idx])
				selected = idx
			}
		case k.Type == tty.KeyUp && shift:
			if selected > 0 {
				move(entries, selected-1)
			}
		case k.Type == tty.KeyDown && shift:
			if selected < len(entries)-1 {
				move(entries, selected+1)
			}
		case k.Type == tty.KeyUp, k.IsRune('k'), k.IsCtrl('p'):
			if selected > 0 {
				selected--
			}
		case k.Type == tty.KeyDown, k.IsRune('j'), k.IsCtrl('n'):
			if selected < len(entries)-1 {
				selected++
			}
		case k.Type == tty.KeyHome, k.Type == tty.KeyPgUp:
			selected = 0
		case k.Type == tty.KeyEnd, k.Type == tty.KeyPgDn:
			selected = len(entries) - 1
		case k.Type == tty.KeyResume:
			fmt.Print("\x1b[?25l")
		}
	}
}

// handleAction runs one action of `pm get` on res. The terminal is in cooked
// mode while it runs.
func handleAction(v *src.Vault, mp string, res src.SearchResult, action byte, readonly, showPass bool) {
	fmt.Print("\033[H\033[2J")

	switch action {
	case 'v':
		// The view ends with its own copy prompt, which also waits for Enter.
		displayEntry(v, res, showPass, true)
		return
	case 'q':
		displayQuicklook(v, res)
	case 'i':
		displayEntryMetadata(v, res)
	case 'e':
		if readonly {
			color.Red("Vault is READ-ONLY.")
		} else {
			editEntryInVault(v, mp, res)
		}
	case 'd':
		if readonly {
			color.Red("Vault is READ-ONLY.")
		} else {
			name, kind, warning := res.Identifier, res.Type, ""
			look := newItemLookup(v)
			if ref, ok := look.ref(res); ok {
				name, kind, warning = itemTitle(ref), kindOf(ref).Label, deleteWarning(look, ref)
			}
			if promptConfirm(fmt.Sprintf("Delete %s (%s)? %s(y/n): ", name, kind, warning), false) {
				if deleteEntryByResult(v, res) {
					data, err := src.EncryptVault(v, mp)
					if err == nil {
						err = src.SaveVault(vaultPath, data)
					}
					if err != nil {
						cliSaveError(err)
					} else {
						src.SendAlert(v, src.LevelAll, "ENTRY DELETED", fmt.Sprintf("Deleted entry: %s (%s)", res.Identifier, res.Type))
						color.Green("Deleted.")
					}
				} else {
					color.Red("Delete failed.")
				}
			}
		}
	}
	pressEnterToContinue()
}

func displayQuicklook(v *src.Vault, res src.SearchResult) {
	switch res.Type {
	case "Note":
		n := res.Data.(src.SecureNoteEntry)
		fmt.Printf("Quicklook: Note/%s\n", n.Name)
		fmt.Println("--------------------------------------------------")
		content := strings.TrimSpace(n.Content)
		if content == "" {
			fmt.Println("(empty note)")
			return
		}
		lines := strings.Split(content, "\n")
		limit := 18
		if len(lines) > limit {
			for _, line := range lines[:limit] {
				fmt.Println(line)
			}
			fmt.Printf("... (%d more lines)\n", len(lines)-limit)
			return
		}
		for _, line := range lines {
			fmt.Println(line)
		}
	case "Photo":
		p := res.Data.(src.PhotoEntry)
		fmt.Printf("Quicklook: Photo/%s (%s)\n", p.Name, p.FileName)
		fmt.Println("--------------------------------------------------")
		preview, err := renderPhotoASCIIQuicklook(p.Content, 64)
		if err != nil {
			fmt.Printf("Photo preview unavailable: %v\n", err)
			fmt.Printf("Size: %.2f KB\n", float64(len(p.Content))/1024)
			return
		}
		fmt.Println(preview)
	case "Audio":
		a := res.Data.(src.AudioEntry)
		fmt.Printf("Quicklook: Audio/%s (%s)\n", a.Name, a.FileName)
		fmt.Printf("Size: %.2f KB\n", float64(len(a.Content))/1024)
	case "Video":
		v := res.Data.(src.VideoEntry)
		fmt.Printf("Quicklook: Video/%s (%s)\n", v.Name, v.FileName)
		fmt.Printf("Size: %.2f KB\n", float64(len(v.Content))/1024)
	case "Document":
		d := res.Data.(src.DocumentEntry)
		fmt.Printf("Quicklook: Document/%s (%s)\n", d.Name, d.FileName)
		fmt.Printf("Size: %.2f KB\n", float64(len(d.Content))/1024)
	default:
		look := newItemLookup(v)
		if ref, ok := look.ref(res); ok {
			lines, _ := itemCard(look, ref, false)
			fmt.Println(strings.Join(lines, "\n"))
		}
	}
}

func renderPhotoASCIIQuicklook(content []byte, maxWidth int) (string, error) {
	if maxWidth <= 0 {
		maxWidth = 64
	}
	img, _, err := image.Decode(bytes.NewReader(content))
	if err != nil {
		return "", err
	}
	bounds := img.Bounds()
	width := bounds.Dx()
	height := bounds.Dy()
	if width <= 0 || height <= 0 {
		return "", fmt.Errorf("invalid image dimensions")
	}

	targetWidth := width
	if targetWidth > maxWidth {
		targetWidth = maxWidth
	}
	if targetWidth < 1 {
		targetWidth = 1
	}

	targetHeight := int(float64(height) * (float64(targetWidth) / float64(width)) * 0.5)
	if targetHeight < 1 {
		targetHeight = 1
	}

	palette := []rune(" .:-=+*#%@")
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%dx%d -> %dx%d\n", width, height, targetWidth, targetHeight))
	for y := 0; y < targetHeight; y++ {
		srcY := bounds.Min.Y + (y*height)/targetHeight
		for x := 0; x < targetWidth; x++ {
			srcX := bounds.Min.X + (x*width)/targetWidth
			r, g, bl, _ := img.At(srcX, srcY).RGBA()
			gray := (299*int(r>>8) + 587*int(g>>8) + 114*int(bl>>8)) / 1000
			idx := (gray * (len(palette) - 1)) / 255
			b.WriteRune(palette[idx])
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func resultTypeToHistoryCategory(resultType string) string {
	switch resultType {
	case "Password":
		return "PASSWORD"
	case "TOTP":
		return "TOTP"
	case "Token":
		return "TOKEN"
	case "Note":
		return "NOTE"
	case "API Key":
		return "APIKEY"
	case "SSH Key":
		return "SSHKEY"
	case "Wi-Fi":
		return "WIFI"
	case "Recovery Codes":
		return "RECOVERY"
	case "Certificate":
		return "CERTIFICATE"
	case "Banking":
		return "BANKING"
	case "Document":
		return "DOCUMENT"
	case "Audio":
		return "AUDIO"
	case "Video":
		return "VIDEO"
	case "Photo":
		return "PHOTO"
	case "Government ID":
		return "GOVID"
	case "Medical Record":
		return "MEDICAL"
	case "Travel":
		return "TRAVEL"
	case "Contact":
		return "CONTACT"
	case "Cloud Credentials":
		return "CLOUDCRED"
	case "Kubernetes Secret":
		return "K8S"
	case "Docker Registry":
		return "DOCKER"
	case "SSH Config":
		return "SSHCONFIG"
	case "CI/CD Secret":
		return "CICD"
	case "Software License":
		return "LICENSE"
	case "Legal Contract":
		return "CONTRACT"
	default:
		return strings.ToUpper(strings.ReplaceAll(resultType, " ", ""))
	}
}

func inferCreatorFromAudit(identifier string) string {
	logs, err := src.GetAuditLogs(500)
	if err != nil {
		return ""
	}
	target := "'" + strings.ToLower(identifier) + "'"
	for i := len(logs) - 1; i >= 0; i-- {
		details := strings.ToLower(logs[i].Details)
		if strings.Contains(details, target) && strings.Contains(logs[i].Action, "MCP_ENTRY_ADDED") {
			return "AI (MCP)"
		}
	}
	return ""
}

func displayEntryMetadata(v *src.Vault, res src.SearchResult) {
	category := resultTypeToHistoryCategory(res.Type)
	space := res.Space
	if space == "" {
		space = "default"
	}

	telemetry, hasTelemetry := v.GetSecretTelemetry(category, res.Identifier, res.Space)

	var createdAt time.Time
	var lastAccessed time.Time
	var lastUpdated time.Time
	var createdBy string
	var lastAccessedBy string
	var lastUpdatedBy string
	addCount := 0
	viewCount := 0
	editCount := 0
	deleteCount := 0
	lastAction := ""
	lastActionAt := time.Time{}

	for _, h := range v.History {
		if h.Category != category || h.Identifier != res.Identifier {
			continue
		}
		if createdAt.IsZero() || h.Timestamp.Before(createdAt) {
			createdAt = h.Timestamp
		}
		if h.Timestamp.After(lastActionAt) {
			lastActionAt = h.Timestamp
			lastAction = h.Action
		}
		switch h.Action {
		case "ADD":
			addCount++
			if h.Timestamp.After(lastUpdated) {
				lastUpdated = h.Timestamp
			}
		case "GET", "VIEW":
			viewCount++
			if h.Timestamp.After(lastAccessed) {
				lastAccessed = h.Timestamp
			}
		case "EDIT":
			editCount++
			if h.Timestamp.After(lastUpdated) {
				lastUpdated = h.Timestamp
			}
		case "DEL":
			deleteCount++
		}
	}

	if hasTelemetry {
		if createdAt.IsZero() || (!telemetry.CreatedAt.IsZero() && telemetry.CreatedAt.Before(createdAt)) {
			createdAt = telemetry.CreatedAt
		}
		if telemetry.LastAccessed.After(lastAccessed) {
			lastAccessed = telemetry.LastAccessed
		}
		if telemetry.UpdatedAt.After(lastUpdated) {
			lastUpdated = telemetry.UpdatedAt
		}
		createdBy = telemetry.CreatedBy
		lastAccessedBy = telemetry.LastAccessedBy
		lastUpdatedBy = telemetry.UpdatedBy
	}

	if createdBy == "" {
		createdBy = inferCreatorFromAudit(res.Identifier)
		if createdBy == "" {
			createdBy = "User (history inference)"
		}
	}
	if lastAccessedBy == "" {
		lastAccessedBy = "Unknown"
	}
	if lastUpdatedBy == "" {
		lastUpdatedBy = "Unknown"
	}

	var trustScore *src.TrustScore
	name, kind := res.Identifier, res.Type
	if ref, ok := refForResult(v, res); ok {
		name, kind = itemTitle(ref), kindOf(ref).Label
		ts := src.ItemTrust(v, ref)
		trustScore = &ts
	}
	fmt.Printf("Metadata: %s (%s)\n", name, kind)
	fmt.Println("--------------------------------------------------")
	fmt.Printf("Space:                %s\n", space)
	fmt.Printf("Category Key:         %s\n", category)
	if !createdAt.IsZero() {
		fmt.Printf("Created At:           %s\n", createdAt.Format(time.RFC3339))
	} else {
		fmt.Println("Created At:           Unknown")
	}
	fmt.Printf("Created By:           %s\n", createdBy)
	if !lastAccessed.IsZero() {
		fmt.Printf("Last Accessed:        %s\n", lastAccessed.Format(time.RFC3339))
	} else {
		fmt.Println("Last Accessed:        Unknown")
	}
	fmt.Printf("Last Accessed By:     %s\n", lastAccessedBy)
	if !lastUpdated.IsZero() {
		fmt.Printf("Last Updated:         %s\n", lastUpdated.Format(time.RFC3339))
	} else {
		fmt.Println("Last Updated:         Unknown")
	}
	fmt.Printf("Last Updated By:      %s\n", lastUpdatedBy)
	if hasTelemetry {
		fmt.Printf("Access Count:         %d\n", telemetry.AccessCount)
		fmt.Printf("Privilege:            %s\n", telemetry.Privilege)
		fmt.Printf("Exposure Flag:        %v\n", telemetry.Exposed)
		fmt.Printf("Telemetry Source:     %s\n", telemetry.Source)
	} else {
		fmt.Println("Access Count:         Unknown (legacy entry)")
		fmt.Println("Privilege:            Unknown")
		fmt.Println("Exposure Flag:        Unknown")
	}
	if trustScore != nil {
		fmt.Printf("Trust Score:          %d (%s risk)\n", trustScore.Score, trustScore.Level)
		if len(trustScore.Reasons) > 0 {
			factors := make([]string, 0, len(trustScore.Reasons))
			for _, r := range trustScore.Reasons {
				factors = append(factors, fmt.Sprintf("%s (%d)", r.Text, r.Delta))
			}
			fmt.Printf("Trust Factors:        %s\n", strings.Join(factors, "; "))
		}
	} else {
		fmt.Println("Trust Score:          Not computed yet")
	}
	fmt.Printf("History Totals:       ADD=%d VIEW=%d EDIT=%d DEL=%d\n", addCount, viewCount, editCount, deleteCount)
	if lastAction != "" {
		fmt.Printf("Last History Action:  %s @ %s\n", lastAction, lastActionAt.Format(time.RFC3339))
	}
}

func editEntryInVault(v *src.Vault, mp string, res src.SearchResult) {
	ref, ok := refForResult(v, res)
	if !ok {
		color.Red("%s is no longer in the vault.", res.Identifier)
		return
	}
	editItemInteractive(v, mp, ref)
}

// displayEntry prints an item's card. With promptCopy it ends by offering to
// copy its secrets, or to open its file, until the user presses Enter.
func displayEntry(v *src.Vault, res src.SearchResult, showPass, promptCopy bool) {
	look := newItemLookup(v)
	ref, ok := look.ref(res)
	if !ok {
		color.Red("%s is no longer in the vault.", res.Identifier)
		return
	}
	lines, copies := itemCard(look, ref, showPass)
	fmt.Println(strings.Join(lines, "\n"))
	switch d := res.Data.(type) {
	case src.CertificateEntry:
		if left := time.Until(d.Expiry); !d.Expiry.IsZero() && left < 0 {
			color.Red("\n  This certificate expired on %s.", d.Expiry.Format("2006-01-02"))
		} else if !d.Expiry.IsZero() && left < 30*24*time.Hour {
			color.Red("\n  This certificate expires in %d days.", int(left.Hours()/24))
		}
	case src.PhotoEntry:
		if preview, err := renderPhotoASCIIQuicklook(d.Content, 80); err == nil {
			fmt.Println()
			fmt.Println(preview)
		}
	}
	if !promptCopy {
		return
	}
	var open func()
	switch d := res.Data.(type) {
	case src.DocumentEntry:
		open = func() { openSecureDocument(d) }
	case src.AudioEntry:
		open = func() { openTempMediaFile(d.FileName, d.Content) }
	case src.VideoEntry:
		open = func() { openTempMediaFile(d.FileName, d.Content) }
	case src.PhotoEntry:
		open = func() { openTempMediaFile(d.FileName, d.Content) }
	}
	copyMenu(copies, open)
}

func openSecureDocument(d src.DocumentEntry) {
	if d.Password != "" {
		// Esc here only skips opening the document.
		pass, err := readLineOpts(tty.LineOptions{Prompt: "Document password: ", Hidden: true})
		if errors.Is(err, tty.ErrCanceled) {
			return
		}
		if pass != d.Password {
			color.Red("Incorrect document password.")
			return
		}
	}
	color.Green("Opening %s...", d.FileName)
	openTempMediaFile(d.FileName, d.Content)
}

func openTempMediaFile(fileName string, content []byte) {
	tmpDir := os.TempDir()
	tmpFile := filepath.Join(tmpDir, fileName)
	if err := os.WriteFile(tmpFile, content, 0600); err != nil {
		color.Red("Error writing temporary file: %v\n", err)
		return
	}
	defer func() {
		time.Sleep(5 * time.Second)
		_ = os.Remove(tmpFile)
	}()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "start", "", tmpFile)
	} else if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", tmpFile)
	} else {
		cmd = exec.Command("xdg-open", tmpFile)
	}
	if err := cmd.Run(); err != nil {
		color.Red("Open failed: %v", err)
	}
}

func deleteEntryByResult(v *src.Vault, res src.SearchResult) bool {
	switch res.Type {
	case "Password":
		return v.DeleteEntry(res.Identifier)
	case "TOTP":
		return v.DeleteTOTPEntry(res.Identifier)
	case "Token":
		return v.DeleteToken(res.Identifier)
	case "Note":
		return v.DeleteSecureNote(res.Identifier)
	case "API Key":
		return v.DeleteAPIKey(res.Identifier)
	case "SSH Key":
		return v.DeleteSSHKey(res.Identifier)
	case "Wi-Fi":
		return v.DeleteWiFi(res.Identifier)
	case "Recovery Codes":
		return v.DeleteRecoveryCode(res.Identifier)
	case "Certificate":
		return v.DeleteCertificate(res.Identifier)
	case "Banking":
		return v.DeleteBankingItem(res.Identifier)
	case "Document":
		return v.DeleteDocument(res.Identifier)
	case "Audio":
		return v.DeleteAudio(res.Identifier)
	case "Video":
		return v.DeleteVideo(res.Identifier)
	case "Photo":
		return v.DeletePhoto(res.Identifier)
	case "Government ID":
		return v.DeleteGovID(res.Identifier)
	case "Medical Record":
		return v.DeleteMedicalRecord(res.Identifier)
	case "Travel":
		return v.DeleteTravelDoc(res.Identifier)
	case "Contact":
		return v.DeleteContact(res.Identifier)
	case "Cloud Credentials":
		return v.DeleteCloudCredential(res.Identifier)
	case "Kubernetes Secret":
		return v.DeleteK8sSecret(res.Identifier)
	case "Docker Registry":
		return v.DeleteDockerRegistry(res.Identifier)
	case "SSH Config":
		return v.DeleteSSHConfig(res.Identifier)
	case "CI/CD Secret":
		return v.DeleteCICDSecret(res.Identifier)
	case "Software License":
		return v.DeleteSoftwareLicense(res.Identifier)
	case "Legal Contract":
		return v.DeleteLegalContract(res.Identifier)
	}
	return false
}

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Manage authentication and recovery",
}

var authPasskeyCmd = &cobra.Command{
	Use:   "passkey",
	Short: "Manage WebAuthn passkey recovery factor",
}

var authPasskeyRegisterCmd = &cobra.Command{
	Use:   "register",
	Short: "Register a recovery passkey using WebAuthn",
	Run: func(cmd *cobra.Command, args []string) {
		pass, vault, readonly, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if readonly {
			color.Red("Vault is READ-ONLY. Cannot register passkey.")
			return
		}

		color.Cyan("Opening browser for passkey registration on localhost...")
		userID, credJSON, err := src.RunRecoveryPasskeyRegistration()
		if err != nil {
			color.Red("Passkey registration failed: %v", err)
			return
		}
		vault.RecoveryPasskeyEnabled = true
		vault.RecoveryPasskeyUserID = userID
		vault.RecoveryPasskeyCred = credJSON

		data, err := src.EncryptVault(vault, pass)
		if err != nil {
			color.Red("Error encrypting vault: %v", err)
			return
		}
		if err := src.SaveVault(vaultPath, data); err != nil {
			color.Red("Error saving vault: %v", err)
			return
		}
		src.LogAction("RECOVERY_PASSKEY_REGISTERED", "Registered recovery passkey")
		color.Green("Recovery passkey registered successfully.")
	},
}

var authPasskeyVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify current recovery passkey configuration",
	Run: func(cmd *cobra.Command, args []string) {
		_, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if !vault.RecoveryPasskeyEnabled || len(vault.RecoveryPasskeyUserID) == 0 || len(vault.RecoveryPasskeyCred) == 0 {
			color.Yellow("Recovery passkey is not configured.")
			return
		}
		info := src.RecoveryData{
			RecoveryPasskeyEnabled: vault.RecoveryPasskeyEnabled,
			RecoveryPasskeyUserID:  vault.RecoveryPasskeyUserID,
			RecoveryPasskeyCred:    vault.RecoveryPasskeyCred,
		}
		color.Cyan("Opening browser for passkey verification...")
		if err := src.VerifyRecoveryPasskeyFromHeader(info); err != nil {
			color.Red("Passkey verification failed: %v", err)
			return
		}
		color.Green("Passkey verification successful.")
	},
}

var authPasskeyDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Disable recovery passkey factor",
	Run: func(cmd *cobra.Command, args []string) {
		pass, vault, readonly, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if readonly {
			color.Red("Vault is READ-ONLY. Cannot modify recovery factors.")
			return
		}
		vault.RecoveryPasskeyEnabled = false
		vault.RecoveryPasskeyUserID = nil
		vault.RecoveryPasskeyCred = nil
		data, err := src.EncryptVault(vault, pass)
		if err != nil {
			color.Red("Error encrypting vault: %v", err)
			return
		}
		if err := src.SaveVault(vaultPath, data); err != nil {
			color.Red("Error saving vault: %v", err)
			return
		}
		src.LogAction("RECOVERY_PASSKEY_DISABLED", "Disabled recovery passkey")
		color.Green("Recovery passkey disabled.")
	},
}

var authCodesCmd = &cobra.Command{
	Use:   "codes",
	Short: "Manage one-time recovery codes",
}

var authCodesGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate one-time recovery codes",
	Run: func(cmd *cobra.Command, args []string) {
		count, _ := cmd.Flags().GetInt("count")
		pass, vault, readonly, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if readonly {
			color.Red("Vault is READ-ONLY. Cannot generate recovery codes.")
			return
		}
		codes, err := src.GenerateOneTimeRecoveryCodes(vault, count)
		if err != nil {
			color.Red("Failed to generate recovery codes: %v", err)
			return
		}
		data, err := src.EncryptVault(vault, pass)
		if err != nil {
			color.Red("Error encrypting vault: %v", err)
			return
		}
		if err := src.SaveVault(vaultPath, data); err != nil {
			color.Red("Error saving vault: %v", err)
			return
		}
		fmt.Println("Recovery codes generated (store these securely; they are shown once):")
		for i, c := range codes {
			fmt.Printf("%2d. %s\n", i+1, c)
		}
		src.LogAction("RECOVERY_CODES_GENERATED", fmt.Sprintf("Generated %d recovery codes", len(codes)))
	},
}

var authCodesStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show recovery code status",
	Run: func(cmd *cobra.Command, args []string) {
		_, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		total := len(vault.RecoveryCodeHashes)
		if total == 0 {
			fmt.Println("No recovery codes configured.")
			return
		}
		remaining := src.CountRemainingRecoveryCodes(vault)
		fmt.Printf("Recovery codes: %d total, %d remaining, %d used\n", total, remaining, total-remaining)
	},
}

var authTouchIDCmd = &cobra.Command{
	Use:   "touchid",
	Short: "Manage Touch ID / biometric unlock (macOS only)",
}

var authTouchIDSetupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Store your vault password in the Keychain protected by Touch ID",
	Long: `Prompts for your master password once, then stores it in the
macOS login keychain. Future unlocks can use Touch ID instead.`,
	Run: func(cmd *cobra.Command, args []string) {
		pass, _, readonly, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if readonly {
			color.Red("Vault is READ-ONLY. Cannot set up Touch ID.")
			return
		}

		if !touchid.IsAvailable() {
			color.Red("Touch ID is not available on this Mac.\n")
			return
		}

		if err := touchid.Setup(pass); err != nil {
			color.Red("Failed to set up Touch ID: %v\n", err)
			return
		}

		color.Green("Touch ID configured successfully. You can now use 'pm unlock' with Touch ID.\n")
	},
}

var authTouchIDStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show Touch ID configuration status",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(touchid.StatusText())
	},
}

var authTouchIDRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove Touch ID configuration from the Keychain",
	Run: func(cmd *cobra.Command, args []string) {
		if !touchid.IsConfigured() {
			color.Yellow("Touch ID is not configured. Nothing to remove.\n")
			return
		}

		if err := touchid.Remove(); err != nil {
			color.Red("Failed to remove Touch ID: %v\n", err)
			return
		}
		color.Green("Touch ID configuration removed.\n")
	},
}

var authTouchIDTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Test Touch ID authentication",
	Run: func(cmd *cobra.Command, args []string) {
		if !touchid.IsAvailable() {
			color.Red("Touch ID is not available on this Mac.\n")
			return
		}

		fmt.Println("Touch ID is available. Attempting authentication...")
		if err := touchid.Authenticate("Test Touch ID for APM"); err != nil {
			color.Red("Touch ID failed: %v\n", err)
			return
		}
		color.Green("Touch ID authentication successful!\n")
	},
}

var authRecoverCmd = &cobra.Command{
	Use:   "recover",
	Short: "Recover vault access using recovery key",
	Run: func(cmd *cobra.Command, args []string) {
		data, err := src.LoadVault(vaultPath)
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}

		info, err := src.GetVaultRecoveryInfo(data)
		if err != nil {
			color.Red("Recovery not available for this vault version.\n")
			return
		}

		if len(info.EmailHash) == 0 {
			color.Yellow("Recovery is not configured for this vault. Run 'pm auth email [id]' to set it up.")
			return
		}
		// The typed recovery key is checked against the key hash and opens the
		// data key slot, as in the desktop app. The masked copy of the key in
		// the header isn't needed, and a password unlock drops it on save.
		if len(info.KeyHash) == 0 || len(info.DEKSlot) == 0 {
			color.Red("Recovery record found but key is missing. Manual recovery required.")
			return
		}

		email := strings.ToLower(promptLine("Enter recovery email to confirm identity: "))
		h := sha256.Sum256([]byte(email))
		if !hmac.Equal(h[:], info.EmailHash) {
			color.Red("Identity verification failed.\n")
			return
		}

		color.HiGreen("Identity verified.")

		codeBytes := make([]byte, 6)
		if _, err := rand.Read(codeBytes); err != nil {
			color.Red("Failed to create verification code: %v", err)
			return
		}
		for i := range codeBytes {
			codeBytes[i] = '0' + (codeBytes[i] % 10)
		}
		verificationCode := string(codeBytes)
		codeHash := sha256.Sum256([]byte(verificationCode))
		startTime := time.Now()
		expiryDuration := 15 * time.Minute

		host, port, user, passEmail := apmSMTPConfig()

		m := gomail.NewMessage()
		m.SetHeader("From", user)
		m.SetHeader("To", email)
		m.SetHeader("Subject", fmt.Sprintf("%s - APM Recovery Verification Code", verificationCode))
		setAPMEmailBody(
			m,
			"Verify your email for vault recovery",
			[]string{
				"We received a recovery attempt for your APM vault.",
				"Enter this 6-digit code in your terminal.",
				"This code expires in 15 minutes and is valid only for this recovery flow.",
			},
			verificationCode,
			[]string{
				"Never share this code.",
				"APM support will never ask for this code.",
				"If this was not you, ignore this message and rotate your master password.",
			},
		)

		dialer := gomail.NewDialer(host, port, user, passEmail)
		if err := dialer.DialAndSend(m); err != nil {
			color.Red("Failed to send recovery verification email: %v", err)
			return
		}

		color.HiCyan("Verification email sent. Complete recovery key check first, then enter the 6-digit code.")

		var dek []byte
		usedRecoveryCodeIndex := -1
		maxRecoveryKeyAttempts := 3
		for attempt := 1; attempt <= maxRecoveryKeyAttempts; attempt++ {
			if time.Since(startTime) > expiryDuration {
				color.Red("Recovery session expired before key verification. Please run 'pm auth recover' again.")
				return
			}
			enteredRecoveryKey, err := promptPassword("Enter recovery key: ")
			if err != nil {
				color.Red("Error reading recovery key: %v", err)
				return
			}
			dek, err = src.CheckRecoveryKey(data, strings.TrimSpace(enteredRecoveryKey))
			if err == nil {
				color.HiGreen("Recovery key verified.")
				break
			}
			color.Red("Invalid recovery key. Attempt %d/%d.", attempt, maxRecoveryKeyAttempts)
			if attempt == maxRecoveryKeyAttempts {
				return
			}
		}

		maxCodeAttempts := 5
		emailCodeVerified := false
		for attempt := 1; attempt <= maxCodeAttempts; attempt++ {
			if time.Since(startTime) > expiryDuration {
				color.Red("Email verification code expired. Please initiate a new recovery request.")
				return
			}
			remaining := expiryDuration - time.Since(startTime)
			enteredCode := strings.TrimSpace(strings.ReplaceAll(promptLine(fmt.Sprintf("Enter 6-digit email code (attempt %d/%d, expires in %v): ", attempt, maxCodeAttempts, remaining.Truncate(time.Second))), " ", ""))
			h := sha256.Sum256([]byte(enteredCode))
			if hmac.Equal(h[:], codeHash[:]) {
				emailCodeVerified = true
				break
			}
			color.Red("Invalid email code.")
		}
		if !emailCodeVerified {
			color.Red("Too many invalid code attempts. Start recovery again.")
			return
		}

		if info.RecoveryPasskeyEnabled || len(info.RecoveryCodeHashes) > 0 {
			if info.RecoveryPasskeyEnabled && len(info.RecoveryCodeHashes) > 0 {
				fmt.Println("Choose recovery second factor:")
				fmt.Println("1. Passkey (WebAuthn)")
				fmt.Println("2. One-time recovery code")
				choice := strings.TrimSpace(promptLine("Selection (1/2): "))
				if choice == "1" {
					color.Cyan("Opening browser for passkey verification...")
					if err := src.VerifyRecoveryPasskeyFromHeader(info); err != nil {
						color.Red("Passkey verification failed: %v", err)
						return
					}
				} else if choice == "2" {
					code := strings.TrimSpace(promptLine("Enter one-time recovery code: "))
					idx, ok := src.ValidateRecoveryCodeFromHeader(info, code)
					if !ok {
						color.Red("Invalid or already-used recovery code.")
						return
					}
					usedRecoveryCodeIndex = idx
				} else {
					color.Red("Invalid selection.")
					return
				}
			} else if info.RecoveryPasskeyEnabled {
				color.Cyan("Opening browser for passkey verification...")
				if err := src.VerifyRecoveryPasskeyFromHeader(info); err != nil {
					color.Red("Passkey verification failed: %v", err)
					return
				}
			} else {
				code := strings.TrimSpace(promptLine("Enter one-time recovery code: "))
				idx, ok := src.ValidateRecoveryCodeFromHeader(info, code)
				if !ok {
					color.Red("Invalid or already-used recovery code.")
					return
				}
				usedRecoveryCodeIndex = idx
			}
		}

		color.HiGreen("Email code verified. Authorizing cryptographic unlock...")
		codeHash = [32]byte{}

		if len(dek) == 0 {
			color.Red("Recovery key verification state missing. Start recovery again.")
			return
		}

		color.HiGreen("Cryptographic verification successful! DEK unlocked.")

		newPass, _ := promptPassword("enter new master passwod: ")
		confPass, _ := promptPassword("retype new master password: ")

		if newPass != confPass {
			color.Red("Passwords do not match.\n")
			return
		}

		vault, err := src.DecryptVaultWithDEK(data, dek)
		if err != nil {
			color.Red("Error decrypting vault data with DEK: %v\n", err)
			return
		}

		failed := src.RecordUnlockSuccess()
		src.RecordUnlockActivity(vault, src.UnlockActivity{Source: src.UnlockSourceCLI, Via: "recovery", FailedSince: failed})
		if usedRecoveryCodeIndex >= 0 {
			src.MarkRecoveryCodeUsed(vault, usedRecoveryCodeIndex)
		}

		newData, err := src.EncryptVault(vault, newPass)
		if err != nil {
			color.Red("Error re-encrypting vault: %v\n", err)
			return
		}

		if err := src.SaveVault(vaultPath, newData); err != nil {
			color.Red("Error saving vault: %v\n", err)
		} else {
			src.SendAlert(vault, src.LevelCritical, "RECOVERY SUCCESS", "Vault has been successfully recovered and master password reset.")
			color.Green("Vault recovered and Master Password updated successfully!\n")
			syncTouchIDCredential(newPass)
		}
	},
}

var authEmailCmd = &cobra.Command{
	Use:   "email [address]",
	Short: "Register recovery email",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		email := strings.ToLower(strings.TrimSpace(args[0]))
		pass, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		exitIfVaultNewer(vault)

		host, port, user, passEmail := apmSMTPConfig()

		codeBytes := make([]byte, 6)
		if _, err := rand.Read(codeBytes); err != nil {
			color.Red("Failed to create verification code: %v", err)
			return
		}
		for i := range codeBytes {
			codeBytes[i] = '0' + (codeBytes[i] % 10)
		}
		verificationCode := string(codeBytes)
		codeHash := sha256.Sum256([]byte(verificationCode))
		verificationStart := time.Now()
		verificationTTL := 15 * time.Minute

		verificationMsg := gomail.NewMessage()
		verificationMsg.SetHeader("From", user)
		verificationMsg.SetHeader("To", email)
		verificationMsg.SetHeader("Subject", fmt.Sprintf("%s - APM Email Verification", verificationCode))
		setAPMEmailBody(
			verificationMsg,
			"Verify your email for recovery setup",
			[]string{
				"Use this code to verify ownership of this email for vault recovery setup.",
				"This code expires in 15 minutes.",
			},
			verificationCode,
			[]string{
				"If you did not request this, ignore this email.",
			},
		)

		dialer := gomail.NewDialer(host, port, user, passEmail)
		if err := dialer.DialAndSend(verificationMsg); err != nil {
			color.Red("Error sending verification email: %v", err)
			return
		}
		color.HiCyan("Verification code sent to %s.", email)

		verified := false
		maxCodeAttempts := 5
		for attempt := 1; attempt <= maxCodeAttempts; attempt++ {
			if time.Since(verificationStart) > verificationTTL {
				color.Red("Verification code expired. Re-run 'pm auth email <address>'.")
				return
			}
			remaining := verificationTTL - time.Since(verificationStart)
			entered := strings.TrimSpace(strings.ReplaceAll(promptLine(fmt.Sprintf("Enter 6-digit verification code (attempt %d/%d, expires in %v): ", attempt, maxCodeAttempts, remaining.Truncate(time.Second))), " ", ""))
			h := sha256.Sum256([]byte(entered))
			if hmac.Equal(h[:], codeHash[:]) {
				verified = true
				break
			}
			color.Red("Invalid verification code.")
		}
		if !verified {
			color.Red("Too many invalid verification attempts.")
			return
		}
		codeHash = [32]byte{}

		vault.SetRecoveryEmail(email)
		if vault.CurrentProfileParams == nil {
			p := src.GetProfile(vault.Profile)
			vault.CurrentProfileParams = &p
		}

		key := src.GenerateRecoveryKey()
		salt, _ := src.GenerateSalt(vault.CurrentProfileParams.SaltLen)
		if err := vault.SetRecoveryKey(key, salt); err != nil {
			color.Red("Error setting recovery key: %v\n", err)
			return
		}

		m := gomail.NewMessage()
		m.SetHeader("From", user)
		m.SetHeader("To", email)
		m.SetHeader("Subject", "SECURITY ALERT: APM Vault Recovery Configured")
		setAPMEmailBody(
			m,
			"Recovery access has been configured for your APM vault",
			[]string{
				"For your security, the recovery key was not sent in this email.",
				"It was displayed only once in your terminal during setup.",
				"This is a zero-knowledge system: we cannot recover your vault without your physical recovery key.",
			},
			"",
			[]string{
				"If you did not initiate this setup, your vault may be compromised.",
				"Change your master password immediately.",
			},
		)

		err = dialer.DialAndSend(m)
		if err != nil {
			color.Red("Error sending alert email: %v", err)
			return
		}

		color.HiGreen("Recovery registered successfully!")
		color.HiCyan("Registration alert sent to %s", email)
		color.HiYellow("\nYOUR RECOVERY KEY (STAY SECURE):")
		color.HiMagenta("  %s", key)
		color.White("\nIMPORTANT: Store this key in a physically secure location.")
		color.White("It will NEVER be shown again and is NOT stored in plain text.")

		data, err := src.EncryptVault(vault, pass)
		if err == nil {
			err = src.SaveVault(vaultPath, data)
		}
		if err != nil {
			cliSaveError(err)
		}
	},
}

var authAlertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "Toggle security alerts",
	Long:  "Enable or disable global security alerts for vault changes.",
	Run: func(cmd *cobra.Command, args []string) {
		enable, _ := cmd.Flags().GetBool("enable")
		disable, _ := cmd.Flags().GetBool("disable")

		pass, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		exitIfVaultNewer(vault)

		if enable {
			vault.AlertsEnabled = true
			color.Green("Security alerts enabled.")
		} else if disable {
			vault.AlertsEnabled = false
			color.Yellow("Security alerts disabled.")
		} else {
			status := "disabled"
			if vault.AlertsEnabled {
				status = "enabled"
			}
			color.Cyan("Security alerts are currently %s.", status)
			return
		}

		data, err := src.EncryptVault(vault, pass)
		if err == nil {
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v", err)
			} else {
				status := "OFF"
				if vault.AlertsEnabled {
					status = "ON"
				}
				src.SendAlert(vault, src.LevelSettings, "ALERT SETTINGS", fmt.Sprintf("Global security alerts turned %s.", status))
			}
		}
	},
}

var authLevelCmd = &cobra.Command{
	Use:   "level [1-3]",
	Short: "Set security paranoia level",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		pass, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		exitIfVaultNewer(vault)

		if len(args) == 0 {
			color.Cyan("Current security level: %d", vault.SecurityLevel)
			color.White("1: Standard, 2: Enhanced, 3: Paranoid")
			return
		}

		level, err := strconv.Atoi(args[0])
		if err != nil || level < 1 || level > 3 {
			color.Red("Invalid level. Please choose 1, 2, or 3.")
			return
		}

		vault.SecurityLevel = level
		color.HiGreen("Security level updated to %d.", level)

		data, err := src.EncryptVault(vault, pass)
		if err == nil {
			if err := src.SaveVault(vaultPath, data); err != nil {
				color.Red("Error saving vault: %v", err)
			} else {
				src.SendAlert(vault, src.LevelSettings, "SECURITY LEVEL", fmt.Sprintf("Security paranoia level updated to %d.", vault.SecurityLevel))
			}
		}
	},
}

var authResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Remove recovery email ID",
	Run: func(cmd *cobra.Command, args []string) {
		pass, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		exitIfVaultNewer(vault)

		lockout := vault.LockoutAfter
		vault.ClearRecoveryInfo()
		data, err := src.EncryptVault(vault, pass)
		if err == nil {
			err = src.SaveVault(vaultPath, data)
		}
		if err != nil {
			cliSaveError(err)
		} else {
			src.SendAlert(vault, src.LevelSettings, "RECOVERY RESET", "Recovery email and associated metadata have been cleared.")
			color.Green("Recovery email and records removed successfully.\n")
			if lockout > 0 {
				src.LogAction("SETTINGS_CHANGED", "lockout after 0")
				color.Yellow("Lockout off: without recovery, nothing could open the vault after %d wrong passwords. Wrong passwords only add a wait before the next try.", lockout)
			}
		}
	},
}

var authChangeCmd = &cobra.Command{
	Use:   "change",
	Short: "Change the master password (requires current password)",
	Run: func(cmd *cobra.Command, args []string) {
		oldPass, vault, _, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		exitIfVaultNewer(vault)

		color.Yellow("Enter new master password: ")
		newPass, _ := readPassword()
		confPass, _ := promptPassword("Confirm new master password: ")

		if newPass != confPass {
			color.Red("Passwords do not match.\n")
			return
		}

		// With an APM Sync account, the account moves to the new password first.
		if err := changeCLISyncPassword(vault, oldPass, newPass); err != nil {
			color.Red("%v\n", err)
			return
		}

		data, err := src.UpdateMasterPassword(vault, oldPass, newPass)
		if err != nil {
			color.Red("Error re-encrypting vault: %v\n", err)
			return
		}

		if err := src.SaveVault(vaultPath, data); err != nil {
			color.Red("Error saving vault: %v\n", err)
		} else {
			src.SendAlert(vault, src.LevelSettings, "PASSWORD CHANGE", "Master password has been successfully rotated.")
			color.Green("Master password changed successfully.\n")
			// Keep the Touch ID / Keychain credential in sync exactly once, at
			// this explicit rotation event, so routine unlocks stay read-only.
			syncTouchIDCredential(newPass)
		}
	},
}

var authQuorumSetupCmd = &cobra.Command{
	Use:   "quorum-setup",
	Short: "Split recovery key into threshold shares (e.g. 2-of-3)",
	Run: func(cmd *cobra.Command, args []string) {
		threshold, _ := cmd.Flags().GetInt("threshold")
		shares, _ := cmd.Flags().GetInt("shares")
		recoveryKey, _ := cmd.Flags().GetString("key")

		pass, vault, readonly, err := src_unlockVault()
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}
		if readonly {
			color.Red("Vault is READ-ONLY. Cannot configure quorum recovery.")
			return
		}

		if vault.RecoveryEmail == "" && len(vault.RecoveryHash) == 0 {
			color.Yellow("Recovery is not configured yet. Run 'pm auth email <address>' first.")
			return
		}

		shareMap, err := src.SetupRecoveryQuorumWithKey(vault, recoveryKey, threshold, shares)
		if err != nil && recoveryKey == "" && strings.Contains(strings.ToLower(err.Error()), "provide the recovery key explicitly") {
			inputKey, rErr := promptPassword("Recovery key required for this vault. Enter recovery key: ")
			if rErr != nil {
				color.Red("Failed to read recovery key: %v", rErr)
				return
			}
			shareMap, err = src.SetupRecoveryQuorumWithKey(vault, inputKey, threshold, shares)
		}
		if err != nil {
			color.Red("Failed to configure recovery quorum: %v", err)
			return
		}

		data, err := src.EncryptVault(vault, pass)
		if err != nil {
			color.Red("Error encrypting vault: %v", err)
			return
		}
		if err := src.SaveVault(vaultPath, data); err != nil {
			color.Red("Error saving vault: %v", err)
			return
		}

		fmt.Printf("Recovery quorum configured: %d-of-%d\n", threshold, shares)
		fmt.Println("Distribute these shares to distinct trustees. Each share is shown only here:")
		for i := 1; i <= shares; i++ {
			fmt.Printf("Share %d: %s\n", i, shareMap[i])
		}
		src.LogAction("RECOVERY_QUORUM_CONFIGURED", fmt.Sprintf("Configured %d-of-%d quorum recovery", threshold, shares))
	},
}

var authQuorumRecoverCmd = &cobra.Command{
	Use:   "quorum-recover",
	Short: "Recover vault using trustee shares (threshold recovery)",
	Run: func(cmd *cobra.Command, args []string) {
		data, err := src.LoadVault(vaultPath)
		if err != nil {
			color.Red("Error: %v\n", err)
			return
		}

		info, err := src.GetVaultRecoveryInfo(data)
		if err != nil {
			color.Red("Recovery not available for this vault version.\n")
			return
		}
		if info.RecoveryShareThreshold < 2 || len(info.RecoveryShareHashes) == 0 {
			color.Red("Quorum recovery is not configured for this vault.")
			return
		}

		if len(info.EmailHash) > 0 {
			email := strings.ToLower(promptLine("Enter recovery email to confirm identity: "))
			h := sha256.Sum256([]byte(email))
			if !hmac.Equal(h[:], info.EmailHash) {
				color.Red("Identity verification failed.\n")
				return
			}
		}

		tempVault := &src.Vault{
			RecoveryShareThreshold: info.RecoveryShareThreshold,
			RecoveryShareCount:     info.RecoveryShareCount,
			RecoveryShareHashes:    info.RecoveryShareHashes,
		}

		fmt.Printf("Enter at least %d valid shares.\n", info.RecoveryShareThreshold)
		shares := make([]string, 0, info.RecoveryShareThreshold)
		for i := 0; i < info.RecoveryShareThreshold; i++ {
			share := strings.TrimSpace(promptLine(fmt.Sprintf("Share %d: ", i+1)))
			if share == "" {
				color.Red("Share cannot be empty.")
				return
			}
			shares = append(shares, share)
		}

		recoveryKey, err := src.CombineRecoveryQuorumShares(tempVault, shares)
		if err != nil {
			color.Red("Share verification failed: %v", err)
			return
		}

		dek, err := src.CheckRecoveryKey(data, recoveryKey)
		if err != nil {
			color.Red("Recovery key validation failed: %v", err)
			return
		}

		newPass, _ := promptPassword("Enter new master password: ")
		confPass, _ := promptPassword("Retype new master password: ")
		if newPass != confPass {
			color.Red("Passwords do not match.")
			return
		}

		vault, err := src.DecryptVaultWithDEK(data, dek)
		if err != nil {
			color.Red("Error decrypting vault with recovered DEK: %v", err)
			return
		}
		failed := src.RecordUnlockSuccess()
		src.RecordUnlockActivity(vault, src.UnlockActivity{Source: src.UnlockSourceCLI, Via: "recovery", FailedSince: failed})

		newData, err := src.EncryptVault(vault, newPass)
		if err != nil {
			color.Red("Error re-encrypting vault: %v", err)
			return
		}
		if err := src.SaveVault(vaultPath, newData); err != nil {
			color.Red("Error saving vault: %v", err)
			return
		}
		syncTouchIDCredential(newPass)
		src.LogAction("RECOVERY_QUORUM_SUCCESS", "Vault recovered with quorum shares")
		color.Green("Vault recovered successfully with trustee quorum.")
	},
}

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Let AI assistants use your vault over MCP",
	Long: `Let AI assistants use your vault over MCP.

Run 'pm mcp add' to set up an assistant. The first time it starts APM, approve
it in the prompt. It can then read your items and ask to change them, and you
approve every change. Revoke it with 'pm mcp revoke' or in APM settings.`,
}

func buildMCPConfigForToken(token string) map[string]interface{} {
	return map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"apm": src.BuildMCPServerConfigWithToken(token),
		},
	}
}

// mcpServerJSON is an MCP server entry, with command before args.
type mcpServerJSON struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// mcpGenericConfig is the server entry any MCP client can use. The client is
// paired the first time it starts pm.
func mcpGenericConfig() map[string]interface{} {
	return map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"apm": mcpServerJSON{Command: "pm", Args: src.MCPServeArgs("")},
		},
	}
}

var mcpConfigCmd = &cobra.Command{
	Use:   "config",
	Short: "Show the MCP server entry for an assistant's config",
	Run: func(cmd *cobra.Command, args []string) {
		configJSON, _ := json.MarshalIndent(mcpGenericConfig(), "", "  ")
		fmt.Println(string(configJSON))
		fmt.Fprintln(os.Stderr, "\nAdd this to your assistant's MCP settings, or run 'pm mcp add' to have pm do it.")
	},
}

var mcpTokenCmd = &cobra.Command{
	Use:    "token",
	Short:  "Create a legacy MCP access token",
	Long:   "Legacy. Assistants no longer need a token: run 'pm mcp add' and approve the assistant in APM. Existing tokens keep working with 'pm mcp serve --token'.",
	Hidden: true,
	Run: func(cmd *cobra.Command, args []string) {
		auto, _ := cmd.Flags().GetBool("auto")

		color.HiCyan("APM MCP Server Setup")

		cancelled := func(err error) bool {
			if errors.Is(err, tty.ErrCanceled) {
				fmt.Println("Token creation cancelled.")
				return true
			}
			return false
		}

		var name string
		for name == "" {
			in, err := readLineOpts(tty.LineOptions{Prompt: "Token name: "})
			if cancelled(err) {
				return
			}
			if err != nil {
				color.Red("Setup aborted: %v", err)
				return
			}
			name = strings.TrimSpace(in)
			if name == "" {
				if !tty.Interactive() {
					color.Red("Token name is required.")
					return
				}
				color.Yellow("Token name is required.")
			}
		}

		expiry := -1
		for expiry < 0 {
			in, err := readLineOpts(tty.LineOptions{Prompt: "Expiry in minutes (0 for never) [0]: "})
			if cancelled(err) {
				return
			}
			if err != nil {
				color.Red("Setup aborted: %v", err)
				return
			}
			in = strings.TrimSpace(in)
			if in == "" {
				in = "0"
			}
			n, convErr := strconv.Atoi(in)
			switch {
			case convErr != nil:
				err = fmt.Errorf("expiry must be a whole number")
			case n < 0:
				err = fmt.Errorf("expiry must be 0 or greater")
			default:
				expiry = n
				continue
			}
			if !tty.Interactive() {
				color.Red("Setup aborted: %v", err)
				return
			}
			color.Yellow("%v", err)
		}

		options := src.MCPToolPermissions()
		picked, err := tty.MultiSelect(tty.SelectOptions{Title: "Permissions (space to select, enter to confirm):", Options: options})
		if err = exitOnInputError(err); cancelled(err) {
			return
		}
		if err != nil {
			color.Red("Setup aborted: %v", err)
			return
		}
		permissions := []string{}
		for _, i := range picked {
			permissions = append(permissions, options[i])
		}

		if len(permissions) == 0 {
			color.Red("You must select at least one permission.")
			return
		}

		token, err := src.GenerateMCPToken(name, permissions, expiry)
		if err != nil {
			color.Red("Token generation failed: %v", err)
			return
		}

		if auto {
			files := src.FindMCPConfigFiles()
			updatedAny := false
			for _, f := range files {
				if err := src.UpdateMCPConfigWithToken(f, token); err == nil {
					color.Green("Automatically updated config: %s", f)
					updatedAny = true
				}
			}
			if !updatedAny {
				color.Yellow("Could not automatically find an IDE config to update.")
			}
		}

		color.HiGreen("\nMCP Token generated successfully!")
		color.HiCyan("Token: %s", token)
		fullConfig := buildMCPConfigForToken(token)
		configJSON, _ := json.MarshalIndent(fullConfig, "", "  ")
		color.HiYellow("\nAdd the following configuration to your MCP settings:")
		fmt.Println(string(configJSON))
		color.HiCyan("\nNote: The MCP server requires an active APM session. Run 'pm unlock' to start a session before using the agent.")
	},
}

var mcpAddCmd = &cobra.Command{
	Use:   "add [assistant]",
	Short: "Set up an AI assistant to use APM",
	Long: `Set up an AI assistant to use APM.

Without an argument pm asks which assistant you use. pm then runs the
assistant's own setup command, adds APM to its config file, or opens its
install link. The first time the assistant starts APM, approve it in the
prompt.

Assistants: ` + strings.Join(mcpHarnessIDs(), ", "),
	Args: cobra.MaximumNArgs(1),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return mcpHarnessIDs(), cobra.ShellCompDirectiveNoFileComp
	},
	Run: func(cmd *cobra.Command, args []string) {
		yes, _ := cmd.Flags().GetBool("yes")
		h, ok := pickMCPHarness(args)
		if !ok {
			return
		}
		ask := func(question string) bool {
			if yes {
				return true
			}
			return promptConfirm(question, true)
		}
		done := false
		switch h.Kind {
		case "cli":
			done = mcpAddWithCommand(h, ask)
		case "file":
			done = mcpAddToFile(h, ask)
		case "deeplink":
			done = mcpAddWithLink(h, ask)
		default:
			color.Red("pm can't set up %s yet. Run 'pm mcp config' and add the entry yourself.", h.Name)
			return
		}
		if !done {
			return
		}
		fmt.Println()
		if h.Restart != "" {
			fmt.Println(h.Restart)
		}
		fmt.Printf("The first time %s starts APM, approve it in the prompt.\n", h.Name)
	},
}

func mcpHarnessIDs() []string {
	ids := []string{}
	for _, h := range src.MCPHarnesses() {
		ids = append(ids, h.ID)
	}
	return ids
}

// pickMCPHarness finds the assistant named on the command line, or asks.
func pickMCPHarness(args []string) (src.MCPHarness, bool) {
	list := src.MCPHarnesses()
	if len(args) == 1 {
		if h, ok := src.GetMCPHarness(args[0]); ok {
			return h, true
		}
		for _, h := range list {
			if strings.EqualFold(h.Name, strings.TrimSpace(args[0])) {
				return h, true
			}
		}
		color.Red("pm doesn't know the assistant %q.", args[0])
		fmt.Printf("Known assistants: %s\n", strings.Join(mcpHarnessIDs(), ", "))
		fmt.Println("For any other assistant, run 'pm mcp config' and add the entry to its MCP settings.")
		return src.MCPHarness{}, false
	}
	if !tty.Interactive() {
		color.Red("Name the assistant, for example 'pm mcp add %s'.", list[0].ID)
		fmt.Printf("Known assistants: %s\n", strings.Join(mcpHarnessIDs(), ", "))
		return src.MCPHarness{}, false
	}
	names := make([]string, len(list))
	for i, h := range list {
		names[i] = h.Name
	}
	i, err := selectOption(tty.SelectOptions{Title: "Which assistant do you use?", Options: names})
	if err != nil {
		if errors.Is(err, tty.ErrCanceled) {
			fmt.Println("Cancelled.")
		} else {
			color.Red("Could not read your choice: %v", err)
		}
		return src.MCPHarness{}, false
	}
	return list[i], true
}

// mcpAddWithCommand runs the assistant's own setup command. pm builds the
// argument list itself and runs it without a shell.
func mcpAddWithCommand(h src.MCPHarness, ask func(string) bool) bool {
	argv := h.Argv
	if len(argv) == 0 {
		color.Red("pm has no setup command for %s.", h.Name)
		return false
	}
	fmt.Printf("To add APM to %s, run:\n\n  %s\n\n", h.Name, src.FormatArgv(argv))
	if !ask("Run it now? [Y/n] ") {
		fmt.Println("Run the command above when you're ready.")
		return true
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		color.Red("Could not find %s. Install %s first, then run the command above.", argv[0], h.Name)
		return false
	}
	c := exec.Command(bin, argv[1:]...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		color.Red("The command did not finish: %v", err)
		if h.Notes != "" {
			fmt.Println(h.Notes)
		}
		return false
	}
	color.Green("Added APM to %s.", h.Name)
	return true
}

// mcpServerEntry is the apm entry for a harness's config file, starting
// "pm" (see mcpFileEntry for what is written).
func mcpServerEntry(h src.MCPHarness) json.RawMessage {
	if len(h.Entry) > 0 {
		return h.Entry
	}
	entry, _ := json.Marshal(mcpServerJSON{Command: "pm", Args: src.MCPServeArgs(h.ID)})
	return entry
}

// mcpFileEntry is the entry pm writes into a config file. Desktop apps don't
// inherit the shell's PATH, so it names pm by its full path.
func mcpFileEntry(h src.MCPHarness) json.RawMessage {
	entry := mcpServerEntry(h)
	pmPath := mcpPMPath()
	if pmPath == "pm" {
		return entry
	}
	if withPath, err := src.MCPEntryWithCommand(entry, pmPath); err == nil {
		return withPath
	}
	return entry
}

// mcpPMPath is the full path of the running pm, preferring a stable link
// (/usr/local/bin/pm, which the app installs, or pm on PATH) to this same
// binary over a versioned install path.
func mcpPMPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "pm"
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		real = exe
	}
	sameBinary := func(p string) bool {
		r, err := filepath.EvalSymlinks(p)
		return err == nil && r == real
	}
	if runtime.GOOS != "windows" && sameBinary("/usr/local/bin/pm") {
		return "/usr/local/bin/pm"
	}
	if p, err := exec.LookPath("pm"); err == nil {
		if abs, err := filepath.Abs(p); err == nil && sameBinary(abs) {
			return abs
		}
	}
	return exe
}

func printMCPEntry(h src.MCPHarness) {
	var buf bytes.Buffer
	_ = json.Indent(&buf, mcpFileEntry(h), "  ", "  ")
	key := h.ConfigKey
	if key == "" {
		key = "mcpServers"
	}
	fmt.Printf("\nAdd this under %q, as \"apm\":\n\n  %s\n", key, buf.String())
}

// mcpAddToFile merges the apm entry into the config file the harness reads.
func mcpAddToFile(h src.MCPHarness, ask func(string) bool) bool {
	path := h.ConfigFile()
	if path == "" || (h.ConfigFormat != "" && h.ConfigFormat != "json" && h.ConfigFormat != "jsonc") {
		fmt.Printf("pm can't change %s's settings on this computer.", h.Name)
		printMCPEntry(h)
		return true
	}
	verb := "Add APM to"
	if _, err := os.Stat(path); os.IsNotExist(err) {
		verb = "Create"
	}
	fmt.Printf("%s's MCP settings are in:\n\n  %s\n\n", h.Name, path)
	if !ask(verb + " this file now? [Y/n] ") {
		printMCPEntry(h)
		return true
	}
	backup, replaced, err := src.MergeMCPConfigFile(path, h.ConfigKey, "apm", mcpFileEntry(h))
	if errors.Is(err, src.ErrMCPConfigUnparseable) {
		color.Red("%s isn't plain JSON (it may have comments), so pm left it alone to keep them.", path)
		printMCPEntry(h)
		return false
	}
	if err != nil {
		color.Red("Could not change %s: %v", path, err)
		return false
	}
	if replaced {
		color.Green("Updated APM in %s.", path)
	} else {
		color.Green("Added APM to %s.", path)
	}
	if backup != "" {
		fmt.Printf("The previous version is in %s.\n", backup)
	}
	return true
}

// mcpOpenURLArgv is the command that opens url with the system's handler.
func mcpOpenURLArgv(goos, url string) []string {
	switch goos {
	case "darwin":
		return []string{"open", url}
	case "windows":
		return []string{"rundll32", "url.dll,FileProtocolHandler", url}
	}
	return []string{"xdg-open", url}
}

// mcpAddWithLink opens the harness's install link.
func mcpAddWithLink(h src.MCPHarness, ask func(string) bool) bool {
	if h.URL == "" {
		color.Red("pm has no install link for %s.", h.Name)
		return false
	}
	fmt.Printf("To add APM to %s, open this link:\n\n  %s\n\n", h.Name, h.URL)
	if !ask("Open it now? [Y/n] ") {
		fmt.Println("Open the link above when you're ready.")
		return true
	}
	argv := mcpOpenURLArgv(runtime.GOOS, h.URL)
	if err := exec.Command(argv[0], argv[1:]...).Run(); err != nil {
		color.Red("Could not open the link: %v", err)
		return false
	}
	fmt.Printf("Confirm the install in %s.\n", h.Name)
	return true
}

var mcpListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the assistants allowed to use APM",
	Run: func(cmd *cobra.Command, args []string) {
		assistants, err := src.ListMCPAssistants()
		if err != nil {
			color.Red("Could not read the allowed assistants: %v", err)
			return
		}
		tokens, err := src.ListMCPTokens()
		if err != nil {
			color.Red("Could not read the MCP tokens: %v", err)
			return
		}
		if len(assistants) == 0 && len(tokens) == 0 {
			fmt.Println("No assistants are allowed yet. Run 'pm mcp add' to set one up.")
			return
		}
		when := func(t time.Time) string {
			if t.IsZero() {
				return "Never"
			}
			return t.Format("2006-01-02 15:04")
		}
		if len(assistants) > 0 {
			fmt.Printf("%-20s %-16s %-17s %-6s %-18s %s\n", "NAME", "ASSISTANT", "LAST USED", "USES", "CHANGES", "ID")
			fmt.Println(strings.Repeat("-", 104))
			now := time.Now()
			for _, a := range assistants {
				harness := a.Harness
				if harness == "" {
					harness = "-"
				}
				changes := "ask first"
				switch a.BypassMode(now) {
				case src.MCPBypassAlways:
					changes = "approved"
				case src.MCPBypassHour:
					changes = "approved to " + a.BypassUntil.Format("15:04")
				}
				fmt.Printf("%-20s %-16s %-17s %-6d %-18s %s\n", a.Name, harness, when(a.LastUsedAt), a.Uses, changes, a.ID)
			}
		}
		if len(tokens) > 0 {
			if len(assistants) > 0 {
				fmt.Println()
			}
			fmt.Println("Legacy tokens")
			fmt.Printf("%-20s %-25s %-10s %-25s\n", "NAME", "CREATED", "USES", "EXPIRES")
			fmt.Println(strings.Repeat("-", 85))
			for _, t := range tokens {
				fmt.Printf("%-20s %-25s %-10d %-25s\n",
					t.Name,
					t.CreatedAt.Format("2006-01-02 15:04"),
					t.UsageCount,
					when(t.ExpiresAt))
			}
		}
	},
}

var mcpRevokeCmd = &cobra.Command{
	Use:   "revoke <name|id>",
	Short: "Stop an assistant or legacy token from using APM",
	Long:  "Stop an assistant or legacy token from using APM. A running assistant is denied from its next request; restart it to ask again.",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		a, ok, err := src.RevokeMCPAssistant(args[0])
		if err != nil {
			color.Red("Could not revoke %q: %v", args[0], err)
			return
		}
		if ok {
			color.Green("Revoked %s. Its next request is denied.", a.Name)
			return
		}
		ok, err = src.RevokeMCPToken(args[0])
		if err != nil {
			color.Red("Could not revoke %q: %v", args[0], err)
			return
		}
		if ok {
			color.Green("Revoked the token %q.", args[0])
			return
		}
		color.Yellow("No assistant or token called %q. Run 'pm mcp list' to see them.", args[0])
	},
}

var mcpServeCmd = &cobra.Command{
	Use:    "serve",
	Short:  "Start the MCP server for an assistant (stdio)",
	Hidden: true,
	Run: func(cmd *cobra.Command, args []string) {
		token, _ := cmd.Flags().GetString("token")
		client, _ := cmd.Flags().GetString("client")
		opts := src.MCPServeOptions{Token: strings.TrimSpace(token), Harness: strings.TrimSpace(client)}
		if err := src.ServeMCP(opts, vaultPath, nil); err != nil {
			fmt.Fprintf(os.Stderr, "MCP Server Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var mcpPauseCmd = &cobra.Command{
	Use:   "pause",
	Short: "Refuse every assistant's requests until you resume",
	Long: `Refuse every tool call from every assistant until you run 'pm mcp resume'.
While MCP access is paused nothing an assistant asks for runs or is shown.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		paused := true
		runMCPPolicyChange(src.MCPPolicyPatch{Paused: &paused})
	},
}

var mcpResumeCmd = &cobra.Command{
	Use:   "resume",
	Short: "Let assistants use APM again",
	Long: `Let assistants use APM again after 'pm mcp pause'.
Resuming needs you at the terminal: confirm with Touch ID or your master password.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		paused := false
		runMCPPolicyChange(src.MCPPolicyPatch{Paused: &paused})
	},
}

var mcpSettingsCmd = &cobra.Command{
	Use:   "settings",
	Short: "Show or change how APM handles assistants",
	Long: `Show how APM handles assistants, or change it with the flags.

Making a setting stricter takes effect at once. Making it looser (approving
without Touch ID, a longer expiry, accepting new assistants, not asking before
secrets are read) needs you at the terminal: confirm with Touch ID or your
master password.`,
	Example: `  pm mcp settings
  pm mcp settings --approve-with touchid --expiry 5m
  pm mcp settings --new-assistants block --ask-before-secrets on`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		patch, err := parseMCPSettingsFlags(cmd)
		if err != nil {
			color.Red("%v", err)
			os.Exit(1)
		}
		if patch.Empty() {
			p, err := src.LoadMCPPolicy()
			if err != nil {
				color.Red("Could not read the MCP settings: %v", err)
				os.Exit(1)
			}
			printMCPPolicy(p)
			return
		}
		runMCPPolicyChange(patch)
	},
}

var mcpBypassCmd = &cobra.Command{
	Use:   "bypass <assistant> ask|always|1h",
	Short: "Choose whether an assistant's changes ask first",
	Long: `Choose whether an assistant's changes are approved in the prompt or without asking.

  ask      every add, edit and delete asks you first (the default)
  always   its changes are approved without asking
  1h       its changes are approved without asking for the next hour

Connect requests and reads always ask. Approving without asking needs you at
the terminal: confirm with Touch ID or your master password.`,
	Example: `  pm mcp bypass "Claude Code" 1h
  pm mcp bypass "Claude Code" ask`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		if err := setMCPBypass(args[0], args[1]); err != nil {
			color.Red("%v", err)
			os.Exit(1)
		}
	},
}

// errMCPNeedsTerminal is the refusal for loosening MCP settings without a
// person at the terminal.
var errMCPNeedsTerminal = errors.New("Loosening MCP settings needs you at the terminal.")

func mcpOnOffFlag(name, v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "yes":
		return true, nil
	case "off", "false", "no":
		return false, nil
	}
	return false, fmt.Errorf("--%s must be on or off, not %q.", name, v)
}

// parseMCPExpiry reads --expiry: 5m, 15m, 30m or 1h.
func parseMCPExpiry(v string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "5m", "5":
		return 5, nil
	case "15m", "15":
		return 15, nil
	case "30m", "30":
		return 30, nil
	case "1h", "60m", "60":
		return 60, nil
	}
	return 0, fmt.Errorf("--expiry must be 5m, 15m, 30m or 1h, not %q.", v)
}

// parseMCPSettingsFlags turns the pm mcp settings flags into a change; flags
// that weren't given stay as they are.
func parseMCPSettingsFlags(cmd *cobra.Command) (src.MCPPolicyPatch, error) {
	var patch src.MCPPolicyPatch
	fs := cmd.Flags()
	if fs.Changed("approve-with") {
		v, _ := fs.GetString("approve-with")
		v = strings.ToLower(strings.TrimSpace(v))
		if v != src.MCPApproveAny && v != src.MCPApproveTouchID {
			return patch, fmt.Errorf("--approve-with must be any or touchid, not %q.", v)
		}
		patch.ApproveWith = &v
	}
	if fs.Changed("expiry") {
		v, _ := fs.GetString("expiry")
		m, err := parseMCPExpiry(v)
		if err != nil {
			return patch, err
		}
		patch.ExpiryMinutes = &m
	}
	if fs.Changed("new-assistants") {
		v, _ := fs.GetString("new-assistants")
		v = strings.ToLower(strings.TrimSpace(v))
		if v != src.MCPNewAsk && v != src.MCPNewBlock {
			return patch, fmt.Errorf("--new-assistants must be ask or block, not %q.", v)
		}
		patch.NewAssistants = &v
	}
	if fs.Changed("ask-before-secrets") {
		v, _ := fs.GetString("ask-before-secrets")
		b, err := mcpOnOffFlag("ask-before-secrets", v)
		if err != nil {
			return patch, err
		}
		patch.AskBeforeSecrets = &b
	}
	return patch, nil
}

func printMCPPolicy(p src.MCPPolicy) {
	fmt.Println("MCP settings")
	for _, l := range src.MCPPolicyLines(p) {
		fmt.Printf("  %-24s %s\n", l[0], l[1])
	}
	fmt.Println("\nChange them with 'pm mcp settings --help', or in APM settings.")
}

// confirmMCPPresence checks that the user is at the terminal before MCP
// access gets looser: Touch ID when this Mac has it, otherwise the master
// password, checked by opening the vault.
var confirmMCPPresence = func(what []string) error {
	if !atTerminal() {
		return errMCPNeedsTerminal
	}
	fmt.Printf("To %s, confirm it's you.\n", strings.Join(what, " and "))
	if strings.TrimSpace(os.Getenv("APM_DESKTOP_NO_TOUCHID")) == "" && touchid.IsAvailable() {
		err := touchid.Authenticate("change APM's MCP settings")
		if err == nil {
			return nil
		}
		if errors.Is(err, touchid.ErrAuthFailed) {
			return errors.New("Touch ID didn't confirm it's you. Nothing changed.")
		}
		color.Yellow("Touch ID isn't working (%v). Use your master password.", err)
	}
	data, err := src.LoadVault(vaultPath)
	if err != nil {
		return fmt.Errorf("Could not read the vault: %v", err)
	}
	// This check is a password try like an unlock, so it shares the guard.
	if err := src.CheckUnlockAllowed(data); err != nil {
		return fmt.Errorf("%v Nothing changed.", err)
	}
	pass, err := promptPassword("Master password: ")
	if err != nil {
		return errors.New("No password entered. Nothing changed.")
	}
	if _, err := src.DecryptVault(data, pass, 1); err != nil {
		src.LogAction("MCP_SETTINGS_DENIED", "Wrong master password when loosening MCP settings")
		return fmt.Errorf("%v Nothing changed.", src.RecordUnlockFailure(src.UnlockSourceCLI, data))
	}
	return nil
}

// applyMCPPolicyChange makes a settings change from the terminal, asking for
// the user's presence when it loosens anything, and returns what changed.
func applyMCPPolicyChange(patch src.MCPPolicyPatch) ([]string, error) {
	before, err := src.LoadMCPPolicy()
	if err != nil {
		return nil, fmt.Errorf("Could not read the MCP settings: %v", err)
	}
	after, err := before.Apply(patch)
	if err != nil {
		return nil, fmt.Errorf("Could not change the MCP settings: %v", err)
	}
	if loosens := src.MCPPolicyLoosens(before, after); len(loosens) > 0 {
		if err := confirmMCPPresence(loosens); err != nil {
			return nil, err
		}
	}
	b, a, err := src.UpdateMCPPolicy(patch, true, "from the terminal")
	if err != nil {
		return nil, fmt.Errorf("Could not change the MCP settings: %v", err)
	}
	return src.DescribeMCPPolicyChanges(b, a), nil
}

func runMCPPolicyChange(patch src.MCPPolicyPatch) {
	changes, err := applyMCPPolicyChange(patch)
	if err != nil {
		color.Red("%v", err)
		os.Exit(1)
	}
	if len(changes) == 0 {
		fmt.Println("Nothing changed.")
		return
	}
	for _, c := range changes {
		color.Green("%s.", c)
	}
	if patch.Paused != nil && *patch.Paused && len(changes) > 0 {
		fmt.Println("Every assistant's requests are refused until you run 'pm mcp resume'.")
	}
}

// setMCPBypass sets an assistant's bypass from the terminal. Approving
// without asking needs the user's presence; going back to asking doesn't.
func setMCPBypass(query, modeArg string) error {
	mode, err := src.ParseMCPBypassMode(modeArg)
	if err != nil {
		return fmt.Errorf("Choose ask, always or 1h, not %q.", modeArg)
	}
	list, err := src.ListMCPAssistants()
	if err != nil {
		return fmt.Errorf("Could not read the allowed assistants: %v", err)
	}
	found := false
	for _, a := range list {
		if a.ID == strings.TrimSpace(query) || strings.EqualFold(a.Name, strings.TrimSpace(query)) {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("No assistant called %q. Run 'pm mcp list' to see them.", query)
	}
	if mode != src.MCPBypassAsk {
		if err := confirmMCPPresence([]string{"approve this assistant's changes without asking"}); err != nil {
			return err
		}
	}
	a, err := src.SetMCPAssistantBypass(query, mode)
	if err != nil {
		return fmt.Errorf("Could not change %q: %v", query, err)
	}
	color.Green("%s: %s.", a.Name, src.MCPBypassDescription(a, time.Now()))
	return nil
}

func init() {
	mcpCmd.AddCommand(mcpPauseCmd, mcpResumeCmd, mcpSettingsCmd, mcpBypassCmd)
	addMCPSettingsFlags(mcpSettingsCmd)
}

func addMCPSettingsFlags(cmd *cobra.Command) {
	cmd.Flags().String("approve-with", "", "What approves a request: any (Touch ID, Space or click) or touchid (Touch ID only)")
	cmd.Flags().String("expiry", "", "How long a request waits for you: 5m, 15m, 30m or 1h")
	cmd.Flags().String("new-assistants", "", "What happens when a new assistant starts: ask or block")
	cmd.Flags().String("ask-before-secrets", "", "Ask before an assistant reads secrets, reads 2FA codes or searches: on or off")
}

func init() {
	mcpCmd.AddCommand(mcpAddCmd, mcpConfigCmd, mcpTokenCmd, mcpListCmd, mcpRevokeCmd, mcpServeCmd)
	mcpAddCmd.Flags().BoolP("yes", "y", false, "Make the change without asking")
	mcpServeCmd.Flags().String("token", "", "Legacy MCP access token")
	mcpServeCmd.Flags().String("client", "", "The assistant this server is for, as set up by 'pm mcp add'")
	mcpTokenCmd.Flags().Bool("auto", false, "Automatically configure IDEs")
	authAlertsCmd.Flags().Bool("enable", false, "Enable security alerts")
	authAlertsCmd.Flags().Bool("disable", false, "Disable security alerts")
	authQuorumSetupCmd.Flags().Int("threshold", 2, "Minimum shares required to recover")
	authQuorumSetupCmd.Flags().Int("shares", 3, "Total shares to generate")
	authQuorumSetupCmd.Flags().String("key", "", "Optional recovery key (used if vault cannot auto-resolve it)")
	authCodesGenerateCmd.Flags().Int("count", 10, "Number of one-time recovery codes to generate")
}
