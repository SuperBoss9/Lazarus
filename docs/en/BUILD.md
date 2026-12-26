# Building Lazarus

Русский: [../BUILD.md](../BUILD.md).

You need Windows x64, Rust 1.100.1 from `rust-toolchain.toml`, MSVC and the
Windows SDK with `rc.exe`.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

To keep local build paths out of the EXE:

```powershell
$env:CARGO_INCREMENTAL = "0"
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/user --remap-path-prefix=$((Get-Location).Path)=/src"
cargo build --release --locked
```

The binary is `target\release\Lazarus.exe`.

Copy the EXE into its own folder. Do not keep a working catalog inside the
source checkout if `config/` and `local/` might be created there. Do not put
the Git repository inside a Syncthing folder used by Lazarus.

`Cargo.lock` is committed. Third-party licenses: `THIRD_PARTY_NOTICES.md` and
`docs/licenses/`.
