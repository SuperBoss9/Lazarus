# RDP in Lazarus

Русский: [../RDP.md](../RDP.md).

RDP profiles launch `mstsc.exe` with a temporary file and no password.
You can create a profile manually, import Windows MRU history, or import a `.rdp` file.
Windows Credential Manager passwords are not read or displayed.

Authentication modes:

- Ask for a password: `mstsc` is started with `/prompt`.
- Saved Windows credentials: `mstsc` is started without `/prompt` so it can reuse
  an existing `TERMSRV/...` entry.
- Saved Lazarus password: the secret stays in the encrypted configuration.
  Lazarus does not inject it into mstsc. If matching Windows credentials already
  exist, the client starts without a forced `/prompt`. Otherwise mstsc asks.

The explicit action Save credentials to Windows writes a `CredWriteW`
`CRED_TYPE_DOMAIN_PASSWORD` copy. The preview shows the same `TERMSRV/...`
target and user name that `CredWriteW` will receive: `TERMSRV/host` for port
3389 and `TERMSRV/host:port` for any other port. Changing the address, port,
user or domain clears the confirmation. The write happens immediately and
remains even if the Lazarus draft is later cancelled or not saved. That copy
lives outside the Lazarus encrypted container. An existing entry is not
overwritten without the confirmation box. Lazarus does not delete credentials
it did not create.

Automatic maximum work area is resolved at launch. The RDP window opens
maximized on the monitor that holds Lazarus, and the session resolution matches
the client area of that window. `.rdp` export does not write this size. To cap
the resolution, clear this option and enter the width and height manually.

`mstsc` updates the resolution on the fly only in full screen. In a window the
session keeps its initial resolution even with dynamic resolution enabled.
Scale the image to fit the window (`smart sizing`) fits the whole image into a
smaller window instead of showing scroll bars.

Since the April 2026 Windows update, `mstsc` shows a security warning for an
unsigned `.rdp` file and asks again to confirm each requested redirection.
Lazarus writes the selected settings to the file and does not bypass that
warning. Redirections that the profile does not offer (WebAuthn, COM ports,
cameras, microphone and other devices) are explicitly disabled.

Server identity checks stay enabled. Export writes `.rdp` without secrets.
There is no embedded RDP client.
