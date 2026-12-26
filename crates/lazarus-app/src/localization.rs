//! Session-only UI language; a single catalog serves native Slint @tr and Rust views.
include!(concat!(env!("OUT_DIR"), "/messages.rs"));

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    English,
    Russian,
}

impl Language {
    pub fn from_ui_language(tag: &str) -> Self {
        if tag.eq_ignore_ascii_case("ru")
            || tag
                .get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ru-"))
        {
            Self::Russian
        } else {
            Self::English
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::English => Self::Russian,
            Self::Russian => Self::English,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::English => "EN",
            Self::Russian => "RU",
        }
    }

    pub fn tr(self, source: &'static str) -> &'static str {
        if self == Self::English {
            source
        } else {
            MESSAGES
                .iter()
                .find(|(en, _)| *en == source)
                .map_or(source, |(_, ru)| *ru)
        }
    }

    pub fn tr_text(self, source: &str) -> String {
        if self == Self::English {
            source.to_owned()
        } else {
            MESSAGES
                .iter()
                .find(|(en, _)| *en == source)
                .map_or_else(|| source.to_owned(), |(_, ru)| (*ru).to_owned())
        }
    }

    pub fn activate(self) -> Result<(), slint::PlatformError> {
        slint::select_bundled_translation(match self {
            Self::English => "en",
            Self::Russian => "ru",
        })
        .map_err(|_| {
            slint::PlatformError::Other(self.tr("Could not switch the interface language").into())
        })
    }
}

#[cfg(windows)]
pub fn detect() -> Language {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserPreferredUILanguages(
            flags: u32,
            count: *mut u32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
    }
    let mut count = 0;
    let mut size = 0;
    // SAFETY: MUI_LANGUAGE_NAME (8) requests ordered UI language names, not a
    // locale/region or keyboard layout. First query obtains the MULTI_SZ size.
    if unsafe { GetUserPreferredUILanguages(8, &mut count, std::ptr::null_mut(), &mut size) } == 0
        || size == 0
    {
        return Language::English;
    }
    let mut buffer = vec![0u16; size as usize];
    // SAFETY: writable buffer has exactly the requested capacity in UTF-16 units.
    if unsafe { GetUserPreferredUILanguages(8, &mut count, buffer.as_mut_ptr(), &mut size) } == 0 {
        return Language::English;
    }
    let first = buffer.split(|unit| *unit == 0).next().unwrap_or_default();
    Language::from_ui_language(&String::from_utf16_lossy(first))
}

#[cfg(not(windows))]
pub fn detect() -> Language {
    Language::English
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_russian_ui_language_selects_russian() {
        for tag in ["ru", "ru-RU", "ru-BY", "RU-ru"] {
            assert_eq!(Language::from_ui_language(tag), Language::Russian);
        }
        for tag in [
            "",
            "unknown",
            "en",
            "en-RU",
            "uk-UA",
            "russian",
            "ru_RU",
            " русский",
        ] {
            assert_eq!(Language::from_ui_language(tag), Language::English);
        }
    }

    #[test]
    fn catalog_is_complete_unique_and_bilingual() {
        let mut keys = std::collections::HashSet::new();
        for &(en, ru) in MESSAGES {
            assert!(!en.is_empty() && !ru.is_empty() && keys.insert(en));
            assert_eq!(Language::English.tr(en), en);
            assert_eq!(Language::Russian.tr(en), ru);
        }
        let ui = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let mut checked = 0;
        for entry in std::fs::read_dir(ui).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_none_or(|extension| extension != "slint")
            {
                continue;
            }
            checked += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            for source in text.split("@tr(\"").skip(1) {
                let key = source.split('"').next().unwrap().replace("\\n", "\n");
                assert!(keys.contains(key.as_str()), "Missing catalog entry: {key}");
            }
        }
        assert!(checked > 1);
        assert_eq!(Language::Russian.toggle().toggle(), Language::Russian);
        assert_eq!(Language::default(), Language::English);
    }
}
