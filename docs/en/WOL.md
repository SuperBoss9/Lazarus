# Wake-on-LAN

Русский: [../WOL.md](../WOL.md).

Wake runs only after an explicit action. Sending a packet does not prove the computer started.
Local UDP uses port 9. Keenetic/Netcraze and Linux relay use SSH.

A saved Lazarus password for those internal SSH operations is supplied through a
local askpass pipe and never placed on argv. The host key is checked in
`local/<machine>/ssh/known_hosts` before the password is sent. The first key needs an
explicit fingerprint confirmation. A changed key blocks the operation. OpenSSH
keys and the SSH agent remain available without a Lazarus password.

Network wake methods are tried in order. A method that cannot be sent is
followed immediately by the next one. While connecting, the overall timeout is
shared between the remaining methods, and the next method is tried when the
computer stays unavailable. The last method waits until the timeout ends. If
no command could be sent, Lazarus shows the error at once. The Wake action
stops after the first command that was sent.

The session log records the name, type, destination and result of each attempt.
