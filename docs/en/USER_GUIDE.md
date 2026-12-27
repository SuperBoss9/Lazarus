# Lazarus user guide

Русский: [../USER_GUIDE.md](../USER_GUIDE.md).

## Start

Run `Lazarus.exe` from its own folder. The first start creates `config/` and
`local/` beside the EXE. A clean package does not include those folders.

The Lazarus folder may be synchronized with Syncthing. `config/` stores
networks, computers, profiles and revision history.

`local/` stores this computer's origin, client paths, the write lock,
temporary `.rdp` files, `known_hosts`, the session log and quarantine under
`local/<machine>/`. It is recommended not to sync this folder, so it does
not create extra traffic.

Save stays blocked until every sync conflict is resolved. After an encrypted
configuration is unlocked, Lazarus opens the conflict dialog when two
computers saved independent revisions. Each listed version shows the computer
name and the save date and time. The time is a hint: the conflict is decided
by revision history, not by the clock. If the dialog is postponed, Save or
Ctrl+S opens it again. Choosing a version, including the copy already open
on this computer, marks the working configuration as unsaved: the floppy
button lights, the footer shows unsaved changes, and closing Lazarus asks to
save. After a successful write those notices disappear. The saved footer
shows this computer's local date and time, the UTC offset, and the source
computer. Conflict version times stay in UTC. The session log uses the
computer clock and records a
configuration conflict, how it was resolved, and whether the configuration
was saved. If the data folder
is read-only, Save reports an error and unsaved changes stay marked.

## Main window

The left panel has a COMPUTERS group with All computers, Favorites and a Plus
button for a new computer. The NETWORKS group lists networks; each network
shows its computer count. Edit, duplicate and delete are in the overflow menu
next to that network. The overflow button sits under the Add network Plus.

The header shows the section name, computer count, search, sort and
cards/table. Network description and subnets appear only when they exist.
Reset appears only while search or a non-default sort is active.

Each profile is a separate button. The default profile is highlighted. Favorite,
details and the overflow menu stay on the right. Double-clicking the free area
of a card or row starts the default profile. The overflow menu floats and does
not move the other computers.

Save is the floppy icon at the bottom of the left panel. The save indicator
stays in the bottom bar of the window. Ctrl+S also saves. Unsaved changes
prompt on exit.

The bottom of the left panel holds Save, Settings, About, theme and language.

The details panel shows name, status, OS, network, addresses, MAC, notes and
Wake-on-LAN readiness. During a connection the status line is highlighted and
shows the computer name and current stage. The profile button reads Connecting.
Cancel wait is available on that line while the wait can still be stopped. The
button on the right of the status line opens the session log, where you can
copy all text, copy the selection, refresh the journal, or clear it. Opening
the log scrolls to the latest line. Auto-reload rereads the file. An
availability check writes the TCP result to the log. The log also records a
configuration conflict, the chosen resolution and configuration saves. Each
start records the Lazarus version and platform. Settings can turn session
logging off.

## Availability check

Lazarus does not ping. A successful ping only means ICMP replied and does not
make the computer Available.

The check is a TCP connection to the address and port of **one** profile:
- RDP and SSH: the profile address and port, usually 3389 for RDP and 22 for SSH;
- Web and browser TailRemote: host and port from the HTTP(S) URL;
- TwinDesk: status Unknown, no TCP check.

The profile name is ignored. If a profile is named SSH but the protocol is RDP,
Lazarus checks the RDP port.

A computer has one overall status, not a separate status per profile. Lazarus
does not check every connection method at once and does not mark Available
because at least one profile replied.

- Background checks use only the default profile.
- Manual check and connect use the profile that was started. If no specific
  profile button was used, the default profile is checked.

If one profile replies and another does not, the card keeps the result of the
last check. Unavailable means the selected profile did not accept TCP. This
does not prove the computer is powered off.

## Networks, computers and profiles

Apply updates the working copy. Only Save writes a revision.

The computer editor tabs are Main, Addresses and WoL, Accounts, and Connection
profiles. The network editor tabs are Main, Wake, and Additional. Switching tabs
does not apply the draft.

Accounts belong to a computer. One account can serve several profiles, and
creating an account is optional. Hints distinguish asking at connection, Windows
credentials, a Lazarus password, an SSH key or agent, and an external client's
own sign-in. Save credentials to Windows is an explicit action and creates an
extra copy outside the encrypted container. The preview shows the exact
`TERMSRV/...` target and user name. The Windows write happens immediately and
remains even if the draft is later cancelled.

An RDP profile can be created manually, imported from Windows history, or
imported from a `.rdp` file. Export writes `.rdp` without secrets.

## Configuration protection

Open mode does not store passwords. Encrypted mode seals the catalog with a
master password. A forgotten master password cannot be recovered. Do not
change the master password while other computers still have older files.

## Synchronization, backup and restore

Point Syncthing at the Lazarus folder and synchronize it. Exclude `local/`
so it does not create extra traffic: add `local` and `local/**` to Ignore
Patterns. If `local/` is still copied, Lazarus keeps each computer in its
own subfolder.

For a backup, close Lazarus and copy `config/` and, for the same PC, `local/`.
To restore, close the program, put the files back and start the EXE again.

## Settings

Settings sections are General, Storage and protection, Availability checks, and
External clients. Ordinary local settings use one Apply button. Master-password
and protection-mode changes keep their own confirmation. Automatic client search
never overwrites a saved path.

Automatic configuration save is set in General: off, immediately, or after 3, 5
or 15 minutes. The default is 5 minutes. Immediate mode changes editor buttons
to Apply and save. If you exit before a save, Lazarus still asks what to do.

If an SSH profile uses an account with a saved password, Lazarus passes it to
OpenSSH through a local askpass pipe. The password is not placed on the command
line. Lazarus checks the host key before that password is released.
Interactive SSH without a saved password, Windows Terminal, a PuTTY-compatible
client (PuTTY, KiTTY, RuTTY and other compatible clients) and MobaXterm leave
host-key confirmation to the client. For MobaXterm, Lazarus passes
`StrictHostKeyChecking=ask` so a local client setting cannot turn that check
off. A saved Lazarus password is not passed to those clients. Internal Keenetic/Netcraze and Linux relay
operations use a saved password only after the host key is trusted.

Details: [RDP.md](RDP.md), [WOL.md](WOL.md), [NETWORKS.md](NETWORKS.md),
[SYNC.md](SYNC.md), [CONFIGURATION.md](CONFIGURATION.md), [STORAGE.md](STORAGE.md),
[SECURITY.md](SECURITY.md), [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
