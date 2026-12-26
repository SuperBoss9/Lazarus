# Configuration

Русский: [../CONFIGURATION.md](../CONFIGURATION.md).

The Lazarus folder is synchronized. Shared files live in `config/`.
Machine-local settings live in `local/<machine>/`. `local/` holds this
computer's origin, write lock, temporary files, `known_hosts` and quarantine.
Exclude `local/` in the synchronizer so it does not create extra traffic.
If the folder is still copied, each computer keeps its own subfolder.
Revision history is stored in `config/history/` and is encrypted when the catalog is encrypted.
An interrupted write journal lives in `local/<machine>/` and does not contain plaintext secrets.
Unrecognized JSON is kept when encryption is enabled. Syncthing does not provide a
global transaction across computers.
