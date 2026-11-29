# Recovery

The current `pm` implementation supports recovery as a set of separate mechanisms layered around the v4 vault header. Recovery metadata is stored in the vault record outside the main encrypted payload so APM can verify recovery state before normal unlock succeeds.

## Recovery components in the code

### Recovery email

`pm auth email <address>` verifies an email address with an emailed code and then stores recovery state in the vault.

What happens in the current flow:

1. A verification code is emailed.
2. You confirm the code in the terminal.
3. A recovery key is generated.
4. The recovery key is shown once.
5. Recovery metadata is saved with the vault.

## Recovery key

The recovery key is the main cryptographic recovery factor used by `pm auth recover`.

Important behavior:

- it is generated in a human-readable grouped format
- it is displayed once during recovery setup
- it is used to unwrap the vault DEK during the recovery flow

## Additional recovery factors

The current code also supports:

- one-time recovery codes through `pm auth codes generate`
- passkey registration and verification through `pm auth passkey ...`
- trustee quorum shares through `pm auth quorum-setup` and `pm auth quorum-recover`

If both passkeys and recovery codes are configured, the recovery flow lets the user choose which second factor to use.

## Commands

```bash
pm auth email you@example.com
pm auth recover
pm auth codes generate
pm auth codes status
pm auth passkey register
pm auth passkey verify
pm auth passkey disable
pm auth quorum-setup
pm auth quorum-recover
pm auth alerts --enable
pm auth level 2
```

## Security levels and alerts

The current code exposes:

- `pm auth level [1-3]`
- `pm auth alerts --enable`
- `pm auth alerts --disable`

The alert level only gates the noisier alerts: item added, changed or deleted are emailed at level 3. Failed unlocks, lockouts and unusual activity are emailed to the alert email while alerts are on.

Emails about sensitive actions are always sent, whatever the level: master password changes, recovery being used, set up, replaced or removed, encryption and lockout settings, exports, deleting the vault, Touch ID, AI assistants being allowed, revoked or given more access, browser pairing, and sessions. They go to the APM account email when the vault is signed in, otherwise to the alert email (while alerts are on), otherwise to the recovery email. With none of these, nothing is sent. After such an action, pm prints "APM will email a•••@example.com about this."

### How emails are sent

pm holds no mail credentials. It asks the APM server (`APM_SYNC_URL`, by default `https://apm.aaravmaloo.dpdns.org`) to send one of a fixed set of emails, passing only typed fields such as a code, a count or the kind of change. Item names, file paths and other vault contents never leave the device. This is the only network use without an APM account, and it happens only once you set an alert or recovery email.

## What `pm auth recover` actually does

The implemented recovery flow in `main.go` is:

1. verify the recovery email identity by hash match
2. send a six-digit email code
3. verify the recovery key
4. optionally require a passkey or one-time recovery code
5. decrypt the vault with the recovered DEK
6. prompt for a new master password
7. re-encrypt and save the vault

Quorum recovery is a separate path that reconstructs the recovery key from trustee shares before the vault is re-encrypted under a new master password.

## Accuracy notes

- Recovery metadata is available from the vault header in v4.
- The alert email address is stored as part of recovery metadata.
- One-time recovery codes are tracked for used and unused state.
- Recovery configuration is optional and must be set up explicitly.
