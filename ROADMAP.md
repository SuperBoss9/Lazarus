# Lazarus — further development

Version 0.1.0 is the first complete Windows portable cycle. The items below
are possible later work. They are not promises and not part of 0.1.0.

## Practical acceptance

Complete the checklist in [MANUAL_ACCEPTANCE.md](MANUAL_ACCEPTANCE.md) on
owner-approved targets only. Live routers, relays and Wake-on-LAN packets
need a separate decision.

## Product gaps left open in 0.1.0

- Saved Lazarus passwords are not injected into `mstsc`.
- TailRemote native viewer and directed TwinDesk launch are unconfirmed.
- Network locality and route fields are stored and not used for routing.
- DPAPI cache and a recovery key are not implemented.
- Windows Terminal does not receive a saved SSH password.
- VNC and Custom adapters are not implemented.

## Quality and distribution

- Authenticode signing of `Lazarus.exe`.
- Byte-for-byte reproducible release builds.
- Close remaining Low UI/localization observations from the 0.1.0 cycle.
- Optional later platforms: Android and Linux GUI, after a separate decision.

## Rules

Do not change the selected stack without agreement. Do not start the next
item automatically. Do not treat a public release as implied by this list.
