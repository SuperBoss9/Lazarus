//! Local session journal. Secrets are never written.
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const MAX_BYTES: usize = 256 * 1024;
const MAX_LINES: usize = 2_000;

pub struct SessionLog {
    path: PathBuf,
    enabled: bool,
    lines: Vec<String>,
}

impl SessionLog {
    pub fn open(local_dir: &Path, enabled: bool) -> Self {
        let path = local_dir.join("session.log");
        let mut log = Self {
            path,
            enabled,
            lines: Vec::new(),
        };
        if enabled {
            log.load();
            log.record_start();
        }
        log
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        let was_enabled = self.enabled;
        self.enabled = enabled;
        if enabled && self.lines.is_empty() {
            self.load();
        }
        if enabled && !was_enabled {
            self.record_start();
        }
    }

    pub fn record(&mut self, message: &str) {
        if !self.enabled {
            return;
        }
        let line = format!("{}  {}", timestamp(), sanitize(message));
        self.lines.push(line.clone());
        self.trim();
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
        self.rewrite_if_needed();
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn reload(&mut self) {
        if self.enabled {
            self.load();
        }
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        let _ = fs::remove_file(&self.path);
    }

    fn record_start(&mut self) {
        self.record(&format!(
            "Lazarus {} started on {}",
            env!("CARGO_PKG_VERSION"),
            platform_name()
        ));
    }

    fn load(&mut self) {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return;
        };
        self.lines = text
            .lines()
            .map(sanitize)
            .filter(|line| !line.is_empty())
            .collect();
        self.trim();
    }

    fn trim(&mut self) {
        if self.lines.len() > MAX_LINES {
            let extra = self.lines.len() - MAX_LINES;
            self.lines.drain(..extra);
        }
        while self.text().len() > MAX_BYTES && self.lines.len() > 1 {
            self.lines.remove(0);
        }
    }

    fn rewrite_if_needed(&self) {
        let Ok(meta) = fs::metadata(&self.path) else {
            return;
        };
        if meta.len() as usize <= MAX_BYTES {
            return;
        }
        let _ = fs::write(&self.path, format!("{}\n", self.text()));
    }
}

fn sanitize(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|ch| if ch == '\0' { ' ' } else { ch })
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("password=")
        || lower.contains("passwd=")
        || lower.contains("secret=")
        || lower.contains("token=")
    {
        return "[redacted]".into();
    }
    cleaned.replace(['\r', '\n'], " ")
}

fn platform_name() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

fn timestamp() -> String {
    #[cfg(windows)]
    {
        windows_local_timestamp()
    }
    #[cfg(not(windows))]
    {
        utc_timestamp()
    }
}

#[cfg(windows)]
fn windows_local_timestamp() -> String {
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(time: *mut SystemTime);
    }
    let mut time = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut time) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

#[cfg(not(windows))]
fn utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lazarus-log-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn records_when_enabled_and_skips_when_disabled() {
        let dir = temp_dir();
        let mut log = SessionLog::open(&dir, true);
        log.record("Connecting to atlas.example");
        assert!(log.text().contains("Connecting to atlas.example"));
        assert!(log.text().contains(&format!(
            "Lazarus {} started on {}",
            env!("CARGO_PKG_VERSION"),
            platform_name()
        )));
        log.set_enabled(false);
        log.record("Should not appear");
        assert!(!log.text().contains("Should not appear"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn redacts_secret_words_and_clears_the_file() {
        let dir = temp_dir();
        let mut log = SessionLog::open(&dir, true);
        log.record("password=hidden");
        assert!(log.text().contains("[redacted]"));
        assert!(!log.text().to_ascii_lowercase().contains("hidden"));
        log.clear();
        assert!(log.text().is_empty());
        assert!(!dir.join("session.log").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reload_reads_lines_written_after_open() {
        let dir = temp_dir();
        let mut writer = SessionLog::open(&dir, true);
        writer.record("First line");
        let mut reader = SessionLog::open(&dir, true);
        writer.record("Second line");
        reader.reload();
        assert!(reader.text().contains("Second line"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reloads_an_existing_journal() {
        let dir = temp_dir();
        {
            let mut log = SessionLog::open(&dir, true);
            log.record("Client started");
        }
        let log = SessionLog::open(&dir, true);
        assert!(log.text().contains("Client started"));
        assert!(log.text().contains(env!("CARGO_PKG_VERSION")));
        assert!(log.text().contains(std::env::consts::OS));
        assert!(log.text().contains(std::env::consts::ARCH));
        let _ = fs::remove_dir_all(dir);
    }
}
