# Lazarus storage format

Русский: [../STORAGE.md](../STORAGE.md).

The data root is the folder of `Lazarus.exe`, not the current working
directory. `LAZARUS_DATA_DIR` overrides the root in test builds only; a release
build always uses the folder of `Lazarus.exe`.

```text
Lazarus.exe
config/
  Lazarus-<name>-<origin8>.json     open mode, schema 1
  Lazarus-<name>-<origin8>.json.bak
  Lazarus-<name>-<origin8>.enc      encrypted mode
  Lazarus-<name>-<origin8>.enc.bak
  storage-mode.json               {"encrypted": true|false}
  history/
local/
  <machine>/
    settings.json                 origin and local client paths
    rdp-temp/                     temporary .rdp files without passwords
    session.log                   session log of this PC
```

Open JSON does not contain passwords. The `lazarus-sealed` container encrypts
the catalog and secrets with AES-256-GCM. The key is derived with Argon2id
(RFC 9106: 64 MiB, 3 passes, 4 lanes). A forgotten master password cannot be
recovered.

Each computer writes its own origin file. Revision choice is causal, not by
mtime. A Syncthing conflict file is not deleted automatically.

`config/history/` keeps the latest revisions: the head plus up to two of its
ancestors (at most three generations per branch). Unreachable revisions are
removed on the next save; there is no separate file-count threshold. The
revision graph is built from headers: a sealed container exposes its header
(`revision_id`, `parent_ids`, `origin_id`), so history is never decrypted as a
whole on every save. If the history is deleted by hand, a causal merge may not
find a common ancestor and will offer to pick a version. Saving and the
background change check run on a worker thread; `save_cancellable` can only be
cancelled before the first file write, after that the journal recovery path
applies. Unchanged local settings (`local/<machine>/settings.json`) are not rewritten.

`local/` stores this computer's origin, write lock, unfinished-write journal,
temporary `.rdp` files, `known_hosts` and quarantine under `local/<machine>/`.
The Lazarus folder may be synchronized. It is recommended not to sync
`local/`, so it does not create extra traffic: exclude it in the
synchronizer. If the folder is still copied, each computer keeps its own
subfolder so those files do not overwrite each other.

## Backup and restore

Copy the whole Lazarus folder, or at least `config/` and, for the same PC,
`local/`. Keep the copy outside the live Syncthing folder if you need a
frozen snapshot.

To restore, close Lazarus, replace `config/` from the backup, and start the
EXE again. If encryption is on, unlock with the master password that matches
those files. After a damaged sealed envelope Lazarus may unlock from an
authenticated `.bak` or `history/*.enc` copy. The damaged original is kept.
Save with catalog changes stays closed until the current file can be
authenticated.
