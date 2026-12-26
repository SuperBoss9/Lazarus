# Security

Русский: [../SECURITY.md](../SECURITY.md).

This is the Lazarus 0.1.0 security policy. It describes actual behaviour and
residual risk. It is not a certification and does not claim absolute safety.

## Actual behaviour

- Open mode does not store passwords.
- Encrypted mode seals the catalog with Argon2id (64 MiB, 3 passes, 4 lanes)
  and AES-256-GCM.
- The master password is not stored. A forgotten master password cannot be
  recovered.
- DPAPI cache and a recovery key are not implemented in 0.1.0.
- Passwords are not placed on the command line.
- Windows Credential Manager secrets are not read into the UI.
- A saved SSH password is supplied through a local askpass pipe after the
  host key is trusted. Interactive SSH without a saved password leaves the
  host-key check to the client. PuTTY, PuTTY-compatible clients and MobaXterm
  do not receive a saved Lazarus password. A MobaXterm launch passes
  `StrictHostKeyChecking=ask`.
- A saved password (SSH or Wake-on-LAN) is released only after an explicit
  recipient confirmation that shows the computer or method, host, port and
  login. Changing an address, login or credential resets the confirmation. The
  router client lookup needs its own confirm-recipient button.
- A release build ignores `LAZARUS_DATA_DIR`; the data root is always the folder
  of `Lazarus.exe`.
- Windows Terminal does not receive a saved SSH password.
- A saved Lazarus password is not injected into `mstsc` automatically.
- An explicit action can write a Windows Credential Manager copy with
  `CredWriteW`.
- Save is refused while merge conflicts remain unresolved, and a read-only
  folder is reported as an error.
- Askpass releases a password only to a helper whose full image path matches
  the current `Lazarus.exe`, and only if that process is Lazarus itself or a
  child of the SSH process Lazarus started.
- It is recommended not to sync `local/` between computers, so it does not
  create extra traffic. If the folder is still copied, each computer writes
  under `local/<machine>/`.
- The session log stays in `local/<machine>/session.log` and does not store passwords.

## Threats

Lazarus works with personal and work infrastructure. Threats include leakage
of Git, Syncthing or another shared folder; replacement of the EXE or JSON;
master-password guessing; a wrong endpoint; and compromise of a trusted PC.

Lazarus does not protect against malware or an administrator in an already
unlocked Windows session. Full wiping of secrets in Slint `SharedString`, the
pagefile and crash dumps is not guaranteed. Do not bypass MFA, NLA, UAC,
Windows credential policy or certificate checks.

Open JSON shows infrastructure metadata: names, addresses and notes. Enable
encryption if the catalog must stay confidential.

## Synchronization and backups

Synchronize the Lazarus folder. It is recommended not to sync `local/`, so it
does not create extra traffic.

Changing the master password on several PCs is not one transaction: there is
no key epoch. Change the password on one computer, wait for synchronization,
then unlock the others with the current password. Keep a backup.

Syncthing cannot make several files one transaction. If files arrive only in
part, Lazarus keeps the original revisions.

Every copy of an encrypted catalog stays encrypted. Open configuration does
not contain passwords, but it remains readable.

## Residual risks in 0.1.0

- The EXE is not Authenticode-signed. Windows SmartScreen may warn about an
  unknown publisher.
- Byte-for-byte reproducible builds are not achieved.
- There is no key epoch for master-password changes across PCs.
- A saved SSH password is not passed to Windows Terminal.
- A temporary `.rdp` file may remain until the next start or 24 hours and
  does not have a separate current-user-only ACL.
- An external client is launched without process-tree control.
- An SSH password that contains a line break is not supported by the askpass
  channel.
- Several `CredWrite` operations are not an OS transaction.
- After recovery from `.bak` or history, Save with catalog changes stays
  closed until the current file can be authenticated.
- The UI still has a few Low localization and recovery-message observations.
  They do not change data on disk.
- For ssh without a saved password the error is shown in a console through
  `cmd.exe /c … || pause`. If a path or argument contains spaces or cmd
  metacharacters the shell is skipped, ssh starts directly and the console may
  close at once.

Live-target acceptance is only through
[MANUAL_ACCEPTANCE.md](../../MANUAL_ACCEPTANCE.md) and a separate owner
decision.

## Git and distribution

Git stores sources, tests and documentation with synthetic data. The working
Lazarus folder stays separate. Secrets are not committed.

Third-party components keep their own licenses. Lazarus is licensed under
MIT, see `LICENSE`.
