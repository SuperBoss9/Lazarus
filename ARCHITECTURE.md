# Lazarus architecture

Lazarus 0.1.0 is a Windows x64 portable desktop application. The GUI is Slint
with the Winit backend and the software renderer. There is no Electron, no
WebView, no background service and no autostart.

## Workspace

```text
Cargo.toml
Cargo.lock
crates/lazarus-core/     domain model, validation, open config, sealed codec
crates/lazarus-app/      Slint UI, storage, probes, Wake-on-LAN, client launch
docs/
```

`lazarus-core` does not import Slint or Windows APIs. `lazarus-app` owns the
Windows process, filesystem layout, Credential Manager writes and client
launch.

Asynchronous work uses worker threads. The Slint event loop stays on the UI
thread. Network checks, Wake-on-LAN and client launch are cancellable.

## Runtime layout

The data root is the folder that contains `Lazarus.exe`, not the current
working directory.

```text
Lazarus.exe
config/                  shared catalog; the Lazarus folder is synchronized
  Lazarus-<name>-<origin8>.json|.enc
  *.bak
  storage-mode.json
  history/
local/                   machine-local state; recommended to exclude from sync
  <machine>/
    settings.json
    write.lock
    rdp-temp/
    ssh/known_hosts
    session.log
    quarantine/
```

Each computer writes its own origin file. Revision choice is causal. File
modification time is not used as the source of truth.

`local/` holds this computer's origin, write lock, unfinished-write journal,
temporary `.rdp` files, Lazarus `known_hosts`, the session log and quarantine copies.
Each computer writes those files under `local/<machine>/`. The Lazarus folder
is synchronized; exclude `local/` so it does not create extra traffic. If the
folder is still copied, the per-computer subfolders keep locks, logs and
quarantine from overwriting each other.

## Data and protection

Open mode stores the catalog as JSON without passwords. Encrypted mode seals
the catalog and secrets in a `lazarus-sealed` container: Argon2id
(64 MiB, 3 passes, 4 lanes) and AES-256-GCM. The master password is not stored.
A forgotten master password cannot be recovered. DPAPI cache and a recovery
key are not implemented in 0.1.0.

Save writes a new revision only after Apply has updated the working copy, or
when autosave is enabled. Unresolved merge conflicts block Save.

## Connections and wake

Lazarus does not implement RDP, SSH or remote-desktop codecs. It launches
installed clients: `mstsc.exe`, OpenSSH or Windows Terminal, PuTTY and
PuTTY-compatible clients, MobaXterm, the default or selected browser, and
TwinDesk when a path is configured.

Availability is a TCP check of one profile address and port. ICMP ping is not
used. A successful Wake-on-LAN send does not prove that the computer started.

Wake methods: local UDP Magic Packet, Keenetic/Netcraze over SSH, Linux SSH
relay. Internal SSH operations check the host key in `local/<machine>/ssh/known_hosts`
before a saved password is sent.

## Clients and secrets

Passwords are never placed on a command line. SSH saved passwords use a local
askpass pipe after the host key is trusted. Interactive SSH without a saved
password leaves host-key confirmation to the client. Windows Terminal, PuTTY,
PuTTY clones and MobaXterm do not receive a saved SSH password. Saved Lazarus passwords are not injected into `mstsc`.
An explicit action can write a Windows Credential Manager copy through
`CredWriteW`. Lazarus does not read existing Credential Manager secrets into
the UI.

## Platform

Primary OS: Windows 11 x64. Windows 10 is a best-effort target. Android and
Linux GUI remain future work and are not part of 0.1.0.

## Related documents

- Requirements: [SPECIFICATION.md](SPECIFICATION.md)
- Security policy: [docs/SECURITY.md](docs/SECURITY.md)
- Storage: [docs/STORAGE.md](docs/STORAGE.md)
- Synchronization: [docs/SYNC.md](docs/SYNC.md)
- UI requirements: [docs/UI.md](docs/UI.md)
