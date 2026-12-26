#[path = "src/repository_url.rs"]
mod repository_url;

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/repository_url.rs");
    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--git-path", "config"])
        .output()
        && output.status.success()
    {
        println!(
            "cargo:rerun-if-changed={}",
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    let repository = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|remote| repository_url::github_repository(remote.trim()))
        .unwrap_or_default();
    println!("cargo:rustc-env=LAZARUS_REPOSITORY={repository}");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
    let translations = prepare_translations();
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_default_translation_context(slint_build::DefaultTranslationContext::None)
        .with_bundled_translations(translations);
    slint_build::compile_with_config("ui/app-window.slint", config)
        .expect("Failed to compile the Lazarus user interface");
}

fn prepare_translations() -> PathBuf {
    println!("cargo:rerun-if-changed=ui/translations.tsv");
    let source = fs::read_to_string("ui/translations.tsv").expect("Read translation catalog");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let root = out.join("translations");
    let directory = root.join("ru/LC_MESSAGES");
    fs::create_dir_all(&directory).expect("Create bundled translation directory");
    let mut po = String::from(
        "msgid \"\"\nmsgstr \"\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\"Language: ru\\n\"\n\n",
    );
    let mut rust = String::from("pub const MESSAGES: &[(&str, &str)] = &[\n");
    let mut keys = std::collections::HashSet::new();
    for line in source
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (en, ru) = line
            .split_once('\t')
            .expect("English<TAB>Russian translation");
        assert!(
            !en.is_empty() && !ru.is_empty() && keys.insert(en),
            "Empty or duplicate translation"
        );
        let en = en.replace("\\n", "\n");
        let ru = ru.replace("\\n", "\n");
        po.push_str(&format!("msgid {en:?}\nmsgstr {ru:?}\n\n"));
        rust.push_str(&format!("({en:?}, {ru:?}),\n"));
    }
    rust.push_str("];\n");
    fs::write(directory.join("lazarus-app.po"), po).expect("Write bundled Russian translations");
    fs::write(out.join("messages.rs"), rust).expect("Write shared Rust translations");
    root
}

fn embed_windows_icon() {
    println!("cargo:rerun-if-changed=assets/lazarus.ico");
    println!("cargo:rerun-if-env-changed=WindowsSdkDir");
    println!("cargo:rerun-if-env-changed=WindowsSDKVersion");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let icon = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest"))
        .join("assets/lazarus.ico");
    let rc_file = out.join("lazarus.rc");
    let resource = out.join("lazarus.res");
    fs::write(
        &rc_file,
        format!(
            "1 ICON \"{}\"\n",
            icon.display().to_string().replace('\\', "/")
        ),
    )
    .expect("Write Windows icon resource source");

    // Use the installed Windows SDK, without changing PATH or adding a crate.
    let sdk = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var_os("ProgramFiles(x86)").expect("Windows Program Files"))
                .join("Windows Kits/10")
        });
    let mut compilers: Vec<_> = fs::read_dir(sdk.join("bin"))
        .expect("Installed Windows SDK bin directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("x64/rc.exe"))
        .filter(|path| path.is_file())
        .collect();
    compilers.sort();
    let compiler = compilers
        .last()
        .expect("Windows SDK x64 rc.exe is required");
    let status = Command::new(compiler)
        .arg("/nologo")
        .arg("/fo")
        .arg(&resource)
        .arg(&rc_file)
        .status()
        .expect("Run Windows resource compiler");
    assert!(status.success(), "Windows icon resource compilation failed");
    println!("cargo:rustc-link-arg-bin=Lazarus={}", resource.display());
}
