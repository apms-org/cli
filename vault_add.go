package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	src "github.com/aaravmaloo/apm/src"

	"github.com/fatih/color"
)

// The one way files go into the Vault from the terminal: pm vault add and
// pm add.

// addToVault adds each file and pushes the change.
func addToVault(vs *vaultSession, paths []string, in src.NewMedia) {
	ctx, cancel := vaultCtx()
	defer cancel()
	for _, p := range paths {
		label := filepath.Base(p)
		_, err := vs.sy.AddMedia(ctx, vs.m, p, in, func(phase string, done, total int) {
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
}

// promptAddToVault asks for what pm add needs for one file. path may be empty.
func promptAddToVault(h *cliSyncHost, sy *src.Syncer, path string) {
	if path == "" {
		path = expandHome(promptLine("File path (Enter to browse): "))
	}
	if path == "" {
		picked, err := pickFiles(false)
		if err != nil {
			cliFail("%v", err)
		}
		if len(picked) == 0 {
			fmt.Println("No file chosen.")
			return
		}
		path = picked[0]
	}
	if st, err := os.Stat(path); err != nil {
		cliFail("%v", err)
	} else if st.IsDir() {
		cliFail("%s is a folder. Add the files in it one by one.", path)
	}
	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	in := src.NewMedia{Name: promptLine(fmt.Sprintf("Name [%s]: ", stem))}
	if promptConfirm("Lock with its own password? [y/N] ", false) {
		in.Password = promptNewPassword("File password: ")
	}
	in.Tags = splitTags(promptLine("Tags, comma separated (Enter to skip): "))
	in.Expiry = strings.TrimSpace(promptLine("Expires, YYYY-MM-DD (Enter to skip): "))
	addToVault(unlockedVaultSession(h, sy), []string{path}, in)
}

func splitTags(raw string) []string {
	var tags []string
	for _, t := range strings.Split(raw, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	return tags
}

// expandHome expands a leading ~/ and drops the quotes a dragged path has.
func expandHome(path string) string {
	path = strings.Trim(strings.TrimSpace(path), `"'`)
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return path
}
