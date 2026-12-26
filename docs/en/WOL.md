# Wake-on-LAN

Русский: [../WOL.md](../WOL.md).

Wake runs only after an explicit action. Sending a packet does not prove the computer started.
Local UDP uses port 9. Keenetic/Netcraze and Linux relay use SSH.

A saved Lazarus password for those internal SSH operations is supplied through a
local askpass pipe and never placed on argv. The host key is checked in
`local/<machine>/ssh/known_hosts` before the password is sent. The first key needs an
explicit fingerprint confirmation. A changed key blocks the operation. OpenSSH
keys and the SSH agent remain available without a Lazarus password.
