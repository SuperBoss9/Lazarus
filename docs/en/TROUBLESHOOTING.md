# Troubleshooting

Русский: [../TROUBLESHOOTING.md](../TROUBLESHOOTING.md).

Check the client path, profile address, MAC and save indicator.
A failed profile probe does not prove the computer is powered off.
If ping works but Lazarus shows Unavailable, the check is TCP to the profile
port, not ICMP. RDP usually needs 3389, SSH needs 22. The profile name does not
change the protocol.
A computer has one status. Background checks use the default profile. A manual
check uses the profile that was started. If one port is open and another is
not, the card shows the last check.
A wrong master password is not treated as file corruption.
RDP still asks for a password unless Windows credentials already exist.
If RDP asks again about redirections, that is the Windows security warning for
unsigned `.rdp` files. Select the items you need in the Windows dialog.
Confirm the first SSH host-key fingerprint before a saved Lazarus password or
an internal Wake-on-LAN SSH operation. A changed key blocks the operation.
Interactive SSH without a saved password, PuTTY, PuTTY clones and MobaXterm
leave host-key confirmation to the client.
Locked encrypted storage does not expose saved secrets.
Field conflicts are resolved in the merge dialog. Without a common ancestor
Lazarus does not merge automatically.
A damaged sealed JSON envelope can still unlock from an authenticated `.bak`
or `history/*.enc` copy. The damaged original is kept, and Save stays closed
until the current file can be authenticated. The screen shows the recovery
source, revision identifier and revision date. A foreign `.enc` file is kept and
blocks Save until it is moved to `local/<machine>/quarantine/` after unlock. A repeated
file with the same name is stored under a unique quarantine name. A second
Lazarus instance does not roll back a live write.
Windows Terminal does not receive a saved SSH password. A refused conflict
resolution shows the reason and keeps the original revisions.
