<p align="center">
  <a href="https://apmwebsite.vercel.app"><picture><source media="(prefers-color-scheme: dark)" srcset="https://apmwebsite.vercel.app/release/v12/logo-dark.png"><img alt="APM" src="https://apmwebsite.vercel.app/release/v12/logo-light.png" width="140"></picture></a>
</p>

<h1 align="center">APM<br><sub>The open source password manager. One encrypted file, every surface.</sub></h1>

<p align="center">
  <a href="https://github.com/apms-org/cli/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="https://apmwebsite.vercel.app/release/v12/pm-dark.png"><img alt="Download pm" src="https://apmwebsite.vercel.app/release/v12/pm-light.png" height="44"></picture></a>&nbsp; <a href="https://github.com/apms-org/extension/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="https://apmwebsite.vercel.app/release/v12/extension-dark.png"><img alt="Chrome extension" src="https://apmwebsite.vercel.app/release/v12/extension-light.png" height="44"></picture></a>
</p>

<p align="center">
  <a href="https://apmwebsite.vercel.app"><b>Website</b></a> &nbsp;·&nbsp; <a href="https://apmwebsite.vercel.app/docs"><b>Docs</b></a> &nbsp;·&nbsp; <a href="https://apmwebsite.vercel.app/releases"><b>Releases</b></a> &nbsp;·&nbsp; <a href="https://github.com/apms-org/extension"><b>Extension</b></a>
</p>

`pm` is the command line and vault engine of APM. Your secrets live in one encrypted file on your computer. No account is needed.

https://github.com/user-attachments/assets/c2938034-48a1-4204-bcaa-6c74904b64b0

## Features

<table>
<tr>
<td width="50%" align="center" valign="top">
<h3>Find anything</h3>
<p><code>pm get</code> searches as you type and shows one item with its copy keys.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-view.png"><img alt="Find anything" src="https://apmwebsite.vercel.app/release/v12/n-view.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Add anything</h3>
<p>Over 25 types: logins, cards, API keys, SSH keys, IDs, documents.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-add.png"><img alt="Add anything" src="https://apmwebsite.vercel.app/release/v12/n-add.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>Edit in place</h3>
<p>Several websites, notes, a 2FA key and custom fields on one login.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-edit.png"><img alt="Edit in place" src="https://apmwebsite.vercel.app/release/v12/n-edit.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Generate</h3>
<p><code>pm gen</code> for a strong password.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-generate.png"><img alt="Generate" src="https://apmwebsite.vercel.app/release/v12/n-generate.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>One-time codes</h3>
<p><code>pm totp</code> shows live codes and the sites they belong to.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-totp.png"><img alt="One-time codes" src="https://apmwebsite.vercel.app/release/v12/n-totp.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Identities</h3>
<p>Your details for filling address and contact forms.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-identity.png"><img alt="Identities" src="https://apmwebsite.vercel.app/release/v12/n-identity.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>Watchtower</h3>
<p>Weak, reused, old and breached passwords, scored from 0 to 100.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-watchtower.png"><img alt="Watchtower" src="https://apmwebsite.vercel.app/release/v12/n-watchtower.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Trust scores</h3>
<p><code>pm watchtower trust</code> ranks what to fix, item by item.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-trust.png"><img alt="Trust scores" src="https://apmwebsite.vercel.app/release/v12/n-trust.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>Import with a review</h3>
<p>1Password, Bitwarden, KeePass, Credential Exchange, CSV and APM.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-import.png"><img alt="Import with a review" src="https://apmwebsite.vercel.app/release/v12/n-import.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Export anywhere</h3>
<p>Encrypted if you like, passkeys included where the format allows.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-export.png"><img alt="Export anywhere" src="https://apmwebsite.vercel.app/release/v12/n-export.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>Vault for files</h3>
<p>Photos, videos, audio and documents, encrypted.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-files.png"><img alt="Vault for files" src="https://apmwebsite.vercel.app/release/v12/n-files.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>History and undo</h3>
<p>Every save is signed. Go back with <code>pm lgit</code>.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-history.png"><img alt="History and undo" src="https://apmwebsite.vercel.app/release/v12/n-history.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>Auto-lock</h3>
<p>Lock when idle, after a maximum time and on sleep.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-autolock.png"><img alt="Auto-lock" src="https://apmwebsite.vercel.app/release/v12/n-autolock.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Encryption profiles</h3>
<p>Choose how hard your master password is to guess.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-profiles.png"><img alt="Encryption profiles" src="https://apmwebsite.vercel.app/release/v12/n-profiles.png" width="100%"></a>
</td>
</tr>
<tr>
<td width="50%" align="center" valign="top">
<h3>AI assistants</h3>
<p>One command to connect one. You approve every change.</p>
<a href="https://apmwebsite.vercel.app/release/v12/n-mcp.png"><img alt="AI assistants" src="https://apmwebsite.vercel.app/release/v12/n-mcp.png" width="100%"></a>
</td>
<td width="50%" align="center" valign="top">
<h3>Browser extension</h3>
<p>Fill logins, codes and passkeys in Chromium browsers.</p>
<a href="https://apmwebsite.vercel.app/release/v12/x-popup-site.png"><img alt="Browser extension" src="https://apmwebsite.vercel.app/release/v12/x-popup-site.png" width="100%"></a>
</td>
</tr>
</table>

<p align="center"><sub>Real screens with a demo vault.</sub></p>

Also here: **APM Sync** (`pm account`, `pm sync`), optional end-to-end encrypted sync that is off by default; **spaces** (`pm space`) to keep work and personal apart; **recovery** (`pm auth`) with email, a recovery key, one-time codes, a passkey or trustee shares; and short-lived **sessions** (`pm session`) for scripts and agents.

## Install

With [Homebrew](https://brew.sh), on macOS and Linux:

```sh
brew install aaravmaloo/tap/pm
```

Update later with `brew upgrade pm`.

Or download the archive for your computer from the [latest release](https://github.com/apms-org/cli/releases/latest), unpack it and rename the program to `pm`.

| | Apple silicon / ARM64 | Intel / x64 |
|---|---|---|
| **macOS** | `darwin_arm64` | `darwin_amd64` |
| **Linux** | `linux_arm64` | `linux_amd64` |
| **Windows** | `windows_arm64` | `windows_amd64` |

Or build it with Go 1.25 or newer:

```sh
git clone https://github.com/apms-org/cli.git
cd cli
go build -o pm .
```

The desktop app is coming soon. More in [Installation](https://apmwebsite.vercel.app/docs/cli/installation).

## Quick start

```sh
pm setup            # create your vault
pm unlock           # start a session
pm add              # save something
pm get github       # find it again
pm lock             # done
```

| Command | What it does |
|---|---|
| `pm get`, `pm add`, `pm gen` | Find, save and generate |
| `pm totp` | One-time codes |
| `pm watchtower` | Check the vault's health |
| `pm import`, `pm export` | Move in and out |
| `pm vault` | Encrypted files |
| `pm lgit` | History and undo |
| `pm autolock` | When the vault locks |
| `pm extension` | Connect the browser extension |
| `pm mcp` | Connect AI assistants |

Every command is in the [CLI reference](https://apmwebsite.vercel.app/docs/cli/commands).

## Security

- Keys are derived from your master password with Argon2id. The password is never stored.
- The vault is encrypted with AES-256-GCM, or XChaCha20-Poly1305 if you choose it in a profile, and checked with HMAC-SHA256.
- Files in Vault are encrypted with XChaCha20-Poly1305.
- Wrong passwords add a growing wait.
- A signed audit log records what happens to the vault.
- The extension bridge listens only on `127.0.0.1` and needs a pairing you approve.

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

<details>
<summary><b>Why APM exists</b></summary>

I started APM as a truly personal project. It started at a random evening, when I wanted to create my own password manager. I was sick of zoho password, since I used it for TOTPs. It was incredibly slow to ever function, and I used plaintext files for my tokens, which is not secure. 

As of now, I DO NOT plan to abandon/retire the project. It will remain functional for a long time. I try to make it better everyday and use it everyday. Sometimes, the repo may be inactive, and that is when I test and experiment with the application.

</details>

<details>
<summary><b>AI usage policy</b></summary>

Developing APM and maintaining the entire suite is not easy to do all at once. Hence, we use **25%** AI generated code (mostly UI changes and non-critical & non-cryptographical changes). However, at APM, we have some policies for using AI; listed below.
- AI is only used to develop small features and features that do not mess with vault
- AI edits must be treated with care and reviewed carefully
- AI edits must be tested thoroughly
These policies make sure we use AI responsibly and make APM better for everyone!

</details>

## License

[GPL-3.0](LICENSE) © Aarav Maloo
