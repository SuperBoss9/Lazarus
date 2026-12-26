# Lazarus

**Wake. Connect. Control.**

Русская версия: [README.ru.md](README.ru.md)

Lazarus is a compact native manager for remote connections and Wake-on-LAN on
Windows. It keeps networks, computers, accounts and connection profiles on the
local machine, checks whether a selected service answers, can wake a computer,
and then opens the installed client.

The application is portable: one `Lazarus.exe`, no installer, no background
service and no autostart. The interface is Slint, not Electron or a WebView.

![Lazarus](docs/images/lazarus.png)

## Why Lazarus

- Compact Windows desktop program with a native window and low idle overhead.
- Portable folder layout. Copy the EXE, run it, and the catalog stays beside it.
- Networks and computers in one place, with cards or a table.
- Several connection profiles per computer, including a default profile.
- Local and remote Wake-on-LAN without treating a sent packet as proof of boot.
- Optional encryption of the catalog. Open mode never stores passwords.
- Synchronization through ordinary files, typically with Syncthing.
- No cloud account and no telemetry.

## Screenshots

All screenshots use synthetic demonstration data.

Main window, dark theme:

![Main window, dark theme](docs/screenshots/main-dark.png)

Main window, light theme:

![Main window, light theme](docs/screenshots/main-light.png)

Table view:

![Table view](docs/screenshots/table.png)

Computer with several connection profiles:

![Computer with several connection profiles](docs/screenshots/computer-profiles.png)

Network and Wake-on-LAN settings:

![Network and Wake-on-LAN settings](docs/screenshots/network-wol.png)

Application settings and configuration protection:

![Application settings and configuration protection](docs/screenshots/settings-protection.png)

## Features

- Networks with optional IPv4/IPv6 subnets.
- Computers with OS type, addresses, MAC, notes and favorites.
- Connection profiles: RDP, SSH, HTTP/HTTPS, browser TailRemote, TwinDesk.
- Accounts attached to a computer and reusable by several profiles.
- Card view, table view, search, sort and a details panel.
- Manual save, optional autosave, revision history and conflict merge.
- Import of Windows RDP history and `.rdp` files; secret-free `.rdp` export.
- Availability check by TCP to the selected profile port.
- Light and dark themes; Russian and English interface.

## Protocols

| Protocol | How Lazarus opens it |
|---|---|
| RDP | Installed `mstsc.exe` and a temporary `.rdp` file without a password |
| SSH | Windows OpenSSH or Windows Terminal, with host-key checks |
| Web | Default or selected browser after an `http`/`https` check |
| TailRemote | Confirmed browser modes; native viewer launch is not confirmed |
| TwinDesk | Installed client; directed peer launch is not confirmed |

Lazarus does not install clients and does not embed an RDP or SSH codec.

## Wake-on-LAN

Wake runs only after an explicit action. Sending a packet does not prove that
the computer started.

- Local UDP Magic Packet, default port 9, broadcast from a matching local interface.
- Keenetic/Netcraze over SSH.
- Linux SSH relay.

A MAC address is optional for saving a computer and required for wake.

## Networks, computers, profiles and accounts

A network groups computers and holds Wake-on-LAN methods. A computer belongs to
one network and can have several addresses and several profiles. Double-click
starts the default profile.

Accounts are optional. One account can serve several profiles. Lazarus can ask
for a password at connect time, reuse existing Windows credentials, keep a
password in the encrypted catalog, or leave sign-in to the external client.

## RDP import

You can add an RDP profile manually, import Windows Remote Desktop history, or
import an existing `.rdp` file. If the address is not yet on the computer,
Lazarus asks before adding it. Export writes `.rdp` without secrets.

## Encryption

Open mode stores readable JSON without passwords. Encrypted mode seals the
catalog and secrets with Argon2id and AES-256-GCM. The master password is not
stored. A forgotten master password cannot be recovered.

Saved Lazarus passwords are not injected into `mstsc`. An explicit action can
write a Windows Credential Manager copy. SSH saved passwords use a local
askpass pipe after the host key is trusted. Interactive SSH without a saved
password leaves host-key confirmation to the client. Windows Terminal, PuTTY,
PuTTY clones and MobaXterm do not receive a saved SSH password.

## Syncthing

Synchronize the Lazarus folder. It is recommended not to sync `local/`, so it
does not create extra traffic. `local/` holds this PC's origin, write lock,
temporary files, `known_hosts` and quarantine under `local/<machine>/`.
Exclude `local/` in the synchronizer. In Syncthing add `local` and `local/**`
to Ignore Patterns.

Each computer writes its own origin file. Conflicts are resolved by fields.
Passwords are not shown in the conflict dialog.

Details: [docs/en/SYNC.md](docs/en/SYNC.md), [docs/en/STORAGE.md](docs/en/STORAGE.md).

## System requirements

- Windows 11 x64. Windows 10 is a best-effort target.
- Installed clients as needed: `mstsc.exe`, OpenSSH, a browser, TwinDesk.
- Write access to the folder that contains `Lazarus.exe`.
- Administrator rights are not required for ordinary use.

## First start

1. Copy `Lazarus.exe` into its own folder.
2. Start the EXE. Lazarus creates `config/` and `local/` beside it.
3. Add a network, then a computer and a connection profile.
4. Apply updates the working copy. The floppy icon or Ctrl+S writes the file.
5. For Syncthing, sync `config/` and exclude `local/`.

User guide: [docs/en/USER_GUIDE.md](docs/en/USER_GUIDE.md).

## Build

See [docs/en/BUILD.md](docs/en/BUILD.md).

```powershell
cargo build --release --locked
```

The binary is `target\release\Lazarus.exe`.

## Measurements

Numbers below are from a local Windows 11 x64 run of this 0.1.0 build. They
are observations, not a guarantee for every PC.

- `Lazarus.exe`: 19,113,984 bytes.
- SHA-256: `DFFEC141DD9ACEE0B914575A4A7C1C3F68EF877696B8C9C10C90933658E73B92`.
- Time from process start until the main window handle exists: 316 ms.
- Working set shortly after the window appeared: 41,963,520 bytes.
- Private bytes at the same moment: 8,388,608 bytes.

Conditions: release build with `--locked` and path remapping, empty catalog,
no master-password prompt, first start of a clean folder that then created
only `config/` and `local/`. Startup was timed from process start to the main
window handle. Memory was read from the same process about 800 ms later.

## Known limitations

- Saved Lazarus passwords are not sent to `mstsc` automatically.
- Windows Terminal does not receive a saved SSH password.
- TailRemote native viewer and directed TwinDesk launch are unconfirmed.
- Network locality and route fields are stored and not used for routing.
- DPAPI cache and a recovery key are not implemented.
- A forgotten master password cannot be recovered.
- The EXE is not Authenticode-signed.
- Lazarus does not claim absolute security or a professional certification.

Security policy: [docs/en/SECURITY.md](docs/en/SECURITY.md).
Manual acceptance: [MANUAL_ACCEPTANCE.md](MANUAL_ACCEPTANCE.md).

## Documentation

- User guide: [docs/en/USER_GUIDE.md](docs/en/USER_GUIDE.md)
- Build: [docs/en/BUILD.md](docs/en/BUILD.md)
- Architecture: [ARCHITECTURE.md](ARCHITECTURE.md)
- Security: [docs/en/SECURITY.md](docs/en/SECURITY.md)
- Manual acceptance: [MANUAL_ACCEPTANCE.md](MANUAL_ACCEPTANCE.md)
- Further development: [ROADMAP.md](ROADMAP.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## Author and license

Author: Vladislav Kravchenko  
Copyright © 2026 Vladislav Kravchenko

Lazarus is licensed under the [MIT License](LICENSE).

Third-party components keep their own licenses. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and `docs/licenses/`.
The MIT License of Lazarus does not replace those licenses. The About screen
includes the required Slint attribution.
