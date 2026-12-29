# Changelog

## 0.1.25 — 29.12.2026

- A network without a Keenetic / Netcraze router is checked by pinging the
  first address of its IPv4 subnet. IPv6 networks use a remote wake method.

## 0.1.24 — 29.12.2026

- The session log records each wake attempt with the method name, type,
  destination and result.
- While connecting, Lazarus tries the next wake method when the computer
  stays unavailable after a share of the timeout. A wake error is shown when
  no method could be sent.
- A cancelled operation no longer interferes with the next one. Short stages
  are kept in the log, and log messages are translated correctly.
- Each network in the side panel shows whether its Keenetic / Netcraze router
  answers.

## 0.1.23 — 28.12.2026

- Repeated saves on one computer no longer cause a false configuration
  conflict with an older file from another computer. Each save keeps a
  direct link to the other computers' revisions it already includes.

## 0.1.22 — 28.12.2026

- Windowed RDP profiles can scale the session image to fit the window
  (`smart sizing`). The option is stored in the profile and kept by `.rdp`
  import and export.
- The profile editor and documentation explain that mstsc updates the
  resolution only in full screen.

## 0.1.21 — 28.12.2026

- Automatic maximum work area now opens a maximized RDP window sized to the
  monitor that holds Lazarus, instead of the mstsc 800×600 fallback.
- RDP files disable redirections that Lazarus does not offer, including
  WebAuthn. The profile editor explains that Windows may ask again to
  confirm the selected redirections.
- Nested groups in the connection profile editor use the same spacing as
  the rest of the form.

## 0.1.20 — 27.12.2026

- The saved footer shows the configuration time in this computer's local
  time and the UTC offset of that moment, for example UTC+3 or UTC-8.

## 0.1.19 — 27.12.2026

- Choosing a conflict version marks the working configuration as unsaved,
  even when that version matches the copy already open. The floppy button
  lights, the footer shows unsaved changes, autosave can write the
  resolution, and closing asks to save. The conflict dialog says that Save
  or Ctrl+S is still required.
- The saved footer shows the date, time and source computer of the loaded
  or last written revision.
- The session log records a configuration conflict, the chosen resolution
  and whether the configuration was saved.

## 0.1.18 — 27.12.2026

- The conflict dialog lists each independent revision with its save date and
  time. The time is a hint only; Lazarus still chooses by revision history,
  not by the clock.

## 0.1.17 — 27.12.2026

- After unlocking an encrypted configuration, Lazarus opens the conflict
  dialog when two computers left independent revisions. Save or Ctrl+S
  opens that dialog again if it was postponed. A successful save then
  clears the conflict and unsaved-change notices.

## 0.1.16 — 26.12.2026

- Opening a computer connection profile without a selected network, or before
  the computer draft can be created, shows an error instead of closing the
  application.
- PuTTY, KiTTY, RuTTY and other compatible clients share one PuTTY-compatible
  SSH choice and one local path. Older profile names and per-client paths are
  still read.

## 0.1.15 — 26.12.2026

- The language switch is a globe pictogram of the same size as the neighboring
  icons.
- SSH profiles can open PuTTY, KiTTY, RuTTY, another PuTTY-compatible client,
  or MobaXterm. These clients ask for sign-in themselves. A saved Lazarus
  password is not placed on their command line. MobaXterm is started with
  `StrictHostKeyChecking=ask`.

## 0.1.14 — 26.12.2026

- The RU/EN language switch letters match the height of the neighboring
  pictograms.

## 0.1.13 — 26.12.2026

- Interactive SSH without a saved Lazarus password leaves host-key
  confirmation to the SSH client. Lazarus still checks the host key before
  it hands a saved password to OpenSSH, and internal Wake-on-LAN SSH keeps
  its own `known_hosts` check.

## 0.1.12 — 26.12.2026

- The session log footer uses two rows so Copy, Refresh, Clear, Auto-reload
  and Close stay fully visible.

## 0.1.11 — 26.12.2026

- Copy selected in the session log keeps the selection and copies it to the
  clipboard.
- Opening the session log scrolls to the latest line. The log window has
  Refresh and an Auto-reload checkbox.
- Availability checks write the TCP result to the session log, including
  timeout, connection refused and other OS errors.

## 0.1.10 — 26.12.2026

- Saved SSH and Wake-on-LAN passwords are used only after an explicit recipient
  confirmation that shows the computer or method, host, port and login;
  changing an address, login or credential resets the confirmation. The router
  client lookup follows the same rule with its own Confirm the lookup recipient
  button.
- Web URLs are re-validated as HTTP(S) without user information before they
  reach the OS handler.
- A release build ignores `LAZARUS_DATA_DIR`; the data root is always the
  folder of `Lazarus.exe`.
- The SSH error console wrapper (`cmd.exe /c … || pause`) is skipped for paths
  or arguments with spaces or cmd metacharacters; ssh is then started directly.
- Confirming an empty SSH host-key fingerprint never trusts an unknown key.

## 0.1.9 — 25.12.2026

- Restored left alignment of the Lazarus name and version; both stay vertically
  centered against the logo.
- Each computer now keeps its local state in `local/<machine>/`. The Lazarus
  folder is meant to be synchronized; `local/` is recommended to stay out of
  sync so it does not create extra traffic. Settings warns about this and shows
  a Syncthing Ignore Patterns example.
- The session log records the Lazarus version and platform at start.

## 0.1.8 — 25.12.2026

- Aligned each network overflow button under the Add network plus in the left
  panel.
- Moved Save, Settings and About to the bottom of the left panel, next to the
  theme and language controls. About is now an icon.
- Centered the Lazarus name with the logo; the version stays under the name.
- Added a COMPUTERS group in the left panel with All computers, Favorites and
  Add computer. The add-computer plus was removed from the right header.
- Removed the Back to computers button from Settings.
- Saving, the periodic external-change check, enabling/disabling encryption and
  master password rotation now run on a worker thread instead of the UI thread.
- The revision graph and history cleanup read sealed file headers, so history
  is no longer decrypted on every save; history keeps three generations per
  branch and drops unreachable revisions on the next save.
- Saves coalesce rapid edits, keep unchanged local settings untouched, and can
  be cancelled before the first file write; the status line shows the saving
  state with a Cancel save button.

## 0.1.7 — 25.12.2026

- Made the Cancel wait button compact and vertically centered inside the fixed
  status line.
- Clicking any free area of a computer card now selects it (and double-clicking
  connects the default profile).
- Clicking Info on the currently selected computer while the details panel is
  open now closes the details panel.
- Placed Change master password and Switch to open configuration side by side
  with the standard 8 px spacing in Settings.
- Reopening the Session log window now restores, raises, and focuses it when it
  is already open in the background or minimized.
- Enlarged and centered the Lazarus icon artwork, added 28, 56, and 96 px ICO
  frames, and loaded native window icons using per-window DPI metrics.

## 0.1.6 — 25.12.2026

- A connection attempt now shows a highlighted status line with the computer
  name and current stage. The profile button reads Connecting, and Cancel wait
  is available on that line.
- A session log can be opened from the right side of the status line. The log
  window can copy all text, copy the selection, or clear the journal. Settings
  can turn session logging on or off. The journal stays in `local/` and does
  not store passwords.

## 0.1.5 — 25.12.2026

- Removed the "Lock configuration" button from Settings. Closing the window is
  the only exit, and the master password and saved passwords are now wiped from
  memory whenever the window closes or Lazarus exits. The startup unlock dialog
  and the `configuration-locked` state are unchanged.

## 0.1.4 — 25.12.2026

- Availability checks can run when Lazarus starts, when a network is selected,
  and periodically. A check is no longer skipped just because the catalog was
  still locked at the first timer tick.
- After the master password is entered, the dialog stays visible and reports
  that the password is being checked and the configuration is loading. Password
  verification and catalog decryption both run off the UI thread, then the
  dialog closes.
- Clicking a computer selects it. The details panel opens from the Info button
  and stays open until Close. Selecting another computer updates the open panel.
- Background SSH host-key tools no longer flash console windows. OpenSSH starts
  through a correctly quoted `cmd.exe` command, so the client path is found and
  the console stays open if SSH exits with an error.

## 0.1.3 — 25.12.2026

- The computers header keeps a fixed status line. It shows Idle when nothing is
  running, the current operation while work is in progress, and diagnostic
  notices in the same place so the computer list no longer jumps.
- SSH host-key checks can read a server key even when Windows `ssh-keyscan`
  cannot negotiate the server KEX. Interactive SSH no longer starts with an
  unknown ED25519 key, and an OpenSSH console stays open if the client exits
  with an error.
- Confirming an SSH host key now stores that server key and retries the
  connection. Host-key checks run off the UI thread so the window stays
  responsive. Master-password verification also runs in the background.

## 0.1.2 — 25.12.2026

- Router lookup no longer opens a black SSH console. Internal SSH stays hidden
  and checks the host key even when no password is saved.
- Confirming a router host key no longer crashes the program when lookup retries.
- The program version is shown under the Lazarus name in the left panel.

## 0.1.1 — 25.12.2026

- Redesigned the master password dialogs: compact layout, field labels, focus on
  the first field, Enter to confirm. The confirm button stays disabled until all
  fields are filled.
- An old error message no longer remains when a master password dialog is reopened.
- Redesigned Settings: section tabs, cards and buttons sized by their text.
- External client statuses and the storage mode now follow a language change.
- SSH host-key confirmation now stores every real router key and ignores
  `ssh-keyscan` status lines. Lookup can confirm the key while adding a computer
  and then retries automatically.
- Router lookup lists Keenetic/Netcraze clients even when the search field is
  empty; MAC or address only preselects a matching row.
- Nested Keenetic `interface`/`dhcp` blocks no longer overwrite the client name.
- Idle availability checks no longer overlap, and unchanged configuration files
  are not decrypted again every few seconds.
- The computer overflow menu no longer opens the details panel.

## 0.1.0 — 25.12.2026

First complete Windows portable release of Lazarus.

Lazarus is a compact native manager for remote connections and Wake-on-LAN.
It stores networks, computers, accounts and connection profiles locally,
launches the installed Windows clients, and does not install a background
service or start with Windows.

### Included

- Networks, computers, IP/DNS addresses, accounts and RDP, SSH, Web,
  TailRemote and TwinDesk profiles.
- Card and table views, search, favorites, details panel and keyboard control.
- Light and dark themes, Russian and English interface.
- Manual save, optional autosave, origin files for Syncthing, revision history
  and field-level three-way merge.
- Open configuration without passwords, or encrypted configuration with a
  master password (Argon2id and AES-256-GCM).
- Availability check by TCP to the selected profile port.
- Local UDP Wake-on-LAN, Keenetic/Netcraze SSH and Linux SSH relay.
- Windows RDP history import, `.rdp` import and secret-free `.rdp` export.
- Portable layout: `Lazarus.exe` with `config/` and `local/` beside it.

### License

Lazarus is licensed under the MIT License. Third-party components keep their
own licenses. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.

### Known limitations

See the README and `docs/SECURITY.md`. This release is not Authenticode-signed.
A forgotten master password cannot be recovered. Saved Lazarus passwords are
not injected into `mstsc` automatically.
