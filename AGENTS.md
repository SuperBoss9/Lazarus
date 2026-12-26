# AGENTS.md — Lazarus

## Permanent context

Lazarus is an original compact portable manager of remote connections and
Wake-on-LAN. Primary OS: Windows 11 x64 (Windows 10 best effort). Stack:
Rust + Slint, no Electron/WebView, no background service and no autostart.
Android is an architectural prospect, not a current deliverable.

Requirement sources: `SPECIFICATION.md`, `ARCHITECTURE.md`, `docs/SECURITY.md`,
`docs/UI.md`, `ROADMAP.md`. User documentation lives in `README.md`,
`README.ru.md` and `docs/`. If requirements conflict, stop and propose options.
Do not replace the selected stack without agreement.

## Work order

- First check Git, current files, status and tools. Do not destroy owner changes.
- Before implementation, write a short plan, estimate dependencies and test
  examples. Perform only the assigned stage.
- Do not present a fake implementation as a working integration. Mark unknown
  CLI/API as unverified; research or probe on an allowed system first.
- Do not connect to real devices, send WoL, change router settings or install
  system components without explicit agreement.
- Do not change versions or dependencies casually. Use current supported
  versions, check primary documentation, and commit `Cargo.lock` for the
  application. Minimize dependencies and check their licenses.
- When compiling or delivering a new version as part of a request, bump the
  patch number `z` in `x.y.z`.
- Do not download or run random install scripts. Do not use elevated
  privileges without agreement.
- Do not leave TODO in critical paths, hide errors, or replace checks with
  “should work”.
- After changes, report the stage, files, command results, manual checks,
  known defects and the next stage. Do not add a bulky status journal unless
  the owner asks.
- Do not git commit/push or create GitHub Releases without the owner's
  instruction.
- When publishing a GitHub Release, the release title must include the
  version, for example `Lazarus v0.1.5`. The Git tag is `vX.Y.Z`.

## Checks

When a Cargo project exists, after each stage run:

```text
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

When possible, start the Windows GUI on a real PC and check the stage
scenarios. A Linux cross-build is not a substitute for a Windows check. If a
command fails, report the actual reason. Do not change the PC global
configuration to work around errors.

## Security

- No real passwords, keys, tokens or infrastructure hosts in Git, fixtures,
  logs or AI prompts. Use RFC 5737 / `.example` addresses and synthetic data.
- Never log secrets, pass passwords on the command line, or export them
  automatically from Windows Credential Manager.
- Do not disable TLS/RDP/SSH host identity checks for convenience. Check the
  recipient before using saved credentials; a changed host must require
  explicit confirmation.
- Do not write custom cryptography. Use reviewed AES-256-GCM, Argon2id and the
  OS CSPRNG, see `docs/SECURITY.md`.
- Do not execute commands from changed syncable JSON automatically. Launch
  only on an explicit user action with checked structured arguments. Shared
  command templates must not interpolate secrets.
- Open configuration is not an open password store. Every vault copy is
  encrypted.
- Do not store a DPAPI cache, recovery key or Polza settings in a syncable
  folder.
- Do not sync `local/` between computers.

## GUI

Original Lazarus style, light/dark themes, compactness, cards and table, full
states and keyboard control. Do not copy a specific application. Real actions
are asynchronous and cancellable. No decorative buttons presented as working.
Demonstration data is marked explicitly.

## Stage report

Briefly: what was done, which files changed, what was checked and how, what
was not checked, and whether an owner decision is required. Do not start the
next stage automatically.
