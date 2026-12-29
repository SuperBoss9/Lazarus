//! Ordered progress events of a user-initiated operation.
use crate::{localization::Language, wol};
use lazarus_core::WakeMethod;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeLabel {
    pub name: String,
    pub kind: &'static str,
    pub destination: String,
}

impl WakeLabel {
    pub fn new(method: &WakeMethod, destination: String) -> Self {
        Self {
            name: method.name.clone(),
            kind: wol::method_kind(method),
            destination,
        }
    }

    fn describe(&self, language: Language) -> String {
        format!(
            "{} ({}, {})",
            self.name,
            language.tr(self.kind),
            self.destination
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Stage(&'static str),
    Sending(WakeLabel),
    Sent(WakeLabel),
    Failed {
        method: WakeLabel,
        error: String,
        detail: Option<String>,
    },
    Waiting(String),
    NextMethod(String),
}

impl Event {
    pub fn failed(method: WakeLabel, error: &wol::WakeError, secret: Option<&str>) -> Self {
        let scrub = |text: String| match secret {
            Some(secret) if !secret.is_empty() => text.replace(secret, "***"),
            _ => text,
        };
        Self::Failed {
            method,
            error: scrub(error.clone().message()),
            detail: error.hidden_detail().map(scrub),
        }
    }

    /// The stage and the wake method shown in the status line.
    pub fn stage(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Stage(stage) => Some((stage, "")),
            Self::Sending(method) => Some(("Sending Wake-on-LAN", &method.name)),
            Self::Waiting(name) => Some(("Waiting for readiness", name)),
            Self::Sent(_) | Self::Failed { .. } | Self::NextMethod(_) => None,
        }
    }

    pub fn log_line(&self, language: Language, target: &str) -> String {
        let body = match self {
            Self::Stage(stage) => language.tr(stage).to_owned(),
            Self::Sending(method) => format!(
                "{} · {}",
                language.tr("Sending Wake-on-LAN"),
                method.describe(language)
            ),
            Self::Sent(method) => format!(
                "{} · {}",
                language.tr("Wake command sent"),
                method.describe(language)
            ),
            Self::Failed {
                method,
                error,
                detail,
            } => {
                let mut reason = language.tr_text(error);
                if let Some(detail) = detail {
                    reason.push_str(&format!(" ({detail})"));
                }
                format!(
                    "{} · {} · {reason}",
                    language.tr("Wake method failed"),
                    method.describe(language)
                )
            }
            Self::Waiting(name) => format!("{} · {name}", language.tr("Waiting for readiness")),
            Self::NextMethod(name) => format!(
                "{name} · {}",
                language.tr("No reply yet, trying the next wake method")
            ),
        };
        format!("{target} · {body}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label() -> WakeLabel {
        WakeLabel {
            name: "Wake".into(),
            kind: "Keenetic / Netcraze",
            destination: "router.example:22".into(),
        }
    }

    #[test]
    fn wake_events_name_the_method_and_hide_secrets() {
        let line = Event::Sending(label()).log_line(Language::Russian, "node");
        assert!(line.contains("Отправка Wake-on-LAN"));
        assert!(line.contains("Wake (Keenetic / Netcraze, router.example:22)"));
        let error = wol::WakeError::Send("ssh command timed out hunter2".into());
        let line =
            Event::failed(label(), &error, Some("hunter2")).log_line(Language::English, "node");
        assert!(line.contains("ssh command timed out"));
        assert!(!line.contains("hunter2"));
    }
}
