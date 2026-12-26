# Сборка Lazarus

English: [en/BUILD.md](en/BUILD.md).

Нужны Windows x64, Rust 1.100.1 из `rust-toolchain.toml`, MSVC и Windows SDK
с `rc.exe`.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

Чтобы в EXE не оставались локальные пути сборки:

```powershell
$env:CARGO_INCREMENTAL = "0"
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/user --remap-path-prefix=$((Get-Location).Path)=/src"
cargo build --release --locked
```

Готовый файл: `target\release\Lazarus.exe`.

Скопируйте EXE в отдельную папку. Не собирайте и не запускайте рабочую копию
из каталога исходников, если рядом могут появиться `config/` и `local/`.
Не кладите Git-репозиторий в синхронизируемую папку Lazarus.

`Cargo.lock` входит в репозиторий. Сторонние лицензии: `THIRD_PARTY_NOTICES.md`
и `docs/licenses/`.
