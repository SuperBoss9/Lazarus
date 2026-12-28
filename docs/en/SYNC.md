# Synchronization

Русский: [../SYNC.md](../SYNC.md).

Synchronize the Lazarus folder: `config/` holds networks, computers and
revision history. It is recommended not to sync `local/`, so it does not
create extra traffic: that folder holds this computer's origin, write lock,
quarantine and local paths. Exclude `local/` in the synchronizer. In
Syncthing: Folder → Edit → Ignore Patterns, then add `local` and `local/**`.
Each computer writes its own state under `local/<machine>/`. If `local/` is
still copied, those subfolders keep the files of different PCs from
overwriting each other. Each computer writes its own origin file. `config/history/` holds the
head and up to two ancestors per branch; unreachable revisions are deleted on
the next save. The history folder syncs with `config/` because causal revision
selection and history recovery need it; without it two branches can look
independent and produce a false conflict. Each save keeps a direct
`parent_ids` link to other computers' files that are already part of its
history, so pruning does not turn an old file from another computer into a
false conflict. If an older version already produced such a conflict, choose
the wanted version once and save.
Revision choice is causal. If two branches share an ancestor, Lazarus merges
objects by UUID. Independent additions, different objects, different fields and
identical edits merge automatically in the working copy. The result is written
only after Save or Ctrl+S.

A remaining field conflict shows the network, computer, object, field, values
and source computer names. Passwords are not displayed. You can pick a value,
keep both addresses, accept a deletion, postpone or cancel. Conflicting source
files stay until a successful save.

The saved revision lists both parents, so a resolved conflict should not return.
If no common ancestor exists, Lazarus does not merge automatically. The
version list shows the computer name and the save date and time. The time
helps compare the copies, but the user still chooses: the conflict is decided
by `parent_ids`, not by the clock. After a version is chosen, save the
configuration with the floppy button or Ctrl+S, even if the chosen copy was
already open. Until that write, the resolution is not stored on disk. After
an encrypted configuration is unlocked, this dialog opens on its own. A
postponed conflict opens again from Save or Ctrl+S.

Three or more independent heads are merged in sequence. Conflict-free steps
continue automatically. A chosen secret is kept when the next head is merged.
If one branch deleted a secret and another changed it, choosing the deleted
side removes the record. Syncthing cannot make several files one transaction:
if files arrive only in part, Lazarus keeps the original revisions and does
not save an unresolved merge.

If `config/` contains a foreign or unconfirmed `.enc` name, Lazarus does not
delete it and does not treat it as a revision. After unlock, the unconfirmed
files dialog opens. Save stays blocked until the user explicitly moves the
file to `local/<machine>/quarantine/`. Moving a file whose name is already in quarantine
keeps the earlier copy and stores the new file under a unique name. Moving
files aside does not reload the working catalog from disk and does not discard
unsaved edits. A foreign file alone is not reported as a newer revision from
another computer. A damaged sealed container still blocks writes. If only the
JSON envelope of the current file is damaged, unlock can succeed from an
authenticated `.bak` or history copy. The screen shows the recovery source,
revision identifier and revision date. The damaged original is kept, and the
recovered catalog is not written back automatically.

Changing the master password on several PCs through Syncthing is not one
transaction: there is no key epoch. Until a lagging computer receives the new
files and is unlocked with the current password, sealed files from the other
PC stay unreadable. Original revisions are kept. Do not rotate the master
password while other computers are behind, and keep a backup.
