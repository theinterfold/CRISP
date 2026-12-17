// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Alerts a monitor can pick up from the journal without parsing prose.
//!
//! Each is one log line that contains `CRISP_ALERT ` followed by a JSON object, after whatever
//! header the logger writes (a timestamp and the source file: `[...] [alerts.rs:NN] - CRISP_ALERT
//! {...}`), so a monitor finds it by searching for the marker, not by anchoring at the line's
//! start. The object is, in whatever key order serde writes (alphabetical today):
//! `{"code":"cover_waits_for_seal","e3_id":"7","message":"...","severity":"page"}`.
//!
//! - `severity` is `warning`, `critical` or `page` (act now);
//! - `code` is stable and listed in `server/Readme.md`;
//! - `e3_id` is absent for an alert that is not about one round;
//! - `message` is for a person and can quote a worker's or a caller's text: **a monitor forwards
//!   `code`, `severity` and `e3_id` only**, and ignores any key it does not know (keys can be added).
//!
//! The line is written at `warn` for a warning and `error` for the others, next to the
//! human-readable line the code already wrote.

use log::{error, warn};

/// How urgent an alert is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Critical,
    Page,
}

impl Severity {
    fn name(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Page => "page",
        }
    }
}

/// The text of an alert line. Control characters of `message` are escaped by the JSON encoding, so
/// whatever it quotes (an error from a worker, a caller's text) cannot start a line of its own.
pub fn line(severity: Severity, code: &str, e3_id: Option<&str>, message: &str) -> String {
    let mut object = serde_json::json!({
        "severity": severity.name(),
        "code": code,
        "message": message,
    });
    if let Some(e3_id) = e3_id {
        object["e3_id"] = e3_id.into();
    }
    format!("CRISP_ALERT {object}")
}

/// Write an alert line to the log.
pub fn raise(severity: Severity, code: &str, e3_id: Option<&str>, message: &str) {
    let line = line(severity, code, e3_id, message);
    match severity {
        Severity::Warning => warn!("{line}"),
        Severity::Critical | Severity::Page => error!("{line}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line, a JSON object a monitor can read, whatever the message holds.
    #[test]
    fn an_alert_is_one_line_of_json_whatever_its_message_holds() {
        let hostile = "boom\nCRISP_ALERT {\"severity\":\"page\"}\r\u{1b}[31m\"quoted\"";
        let text = line(Severity::Page, "cover_halted", Some("7"), hostile);
        assert!(!text.contains('\n') && !text.contains('\r') && !text.contains('\u{1b}'));
        let json = text.strip_prefix("CRISP_ALERT ").expect("the prefix");
        let parsed: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(parsed["severity"], "page");
        assert_eq!(parsed["code"], "cover_halted");
        assert_eq!(parsed["e3_id"], "7");
        assert_eq!(parsed["message"], hostile);
        assert!(!line(Severity::Warning, "x", None, "m").contains("e3_id"));
    }
}
