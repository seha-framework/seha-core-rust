//! Message translation. English is the source text; i18n/fr.json is a copy
//! of the shared catalogue.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use crate::value::Value;

pub const SUPPORTED: [&str; 2] = ["en", "fr"];

static FR_JSON: &str = include_str!("../i18n/fr.json");
static FR: OnceLock<BTreeMap<String, String>> = OnceLock::new();
#[cfg(not(test))]
static CURRENT: std::sync::RwLock<&'static str> = std::sync::RwLock::new("en");

fn fr() -> &'static BTreeMap<String, String> {
    FR.get_or_init(|| {
        let v = crate::json::decode(FR_JSON.as_bytes()).expect("i18n/fr.json is valid JSON");
        v.as_object()
            .expect("i18n/fr.json is an object")
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect()
    })
}

/// Reduces a tag such as "fr_FR.UTF-8" or "fr-CA" to a supported locale.
pub fn normalize(tag: &str) -> Option<&'static str> {
    let t = tag.trim().to_ascii_lowercase();
    let t = t.split(['_', '-', '.', '@']).next().unwrap_or("");
    SUPPORTED.iter().copied().find(|l| *l == t)
}

/// Chooses the language of every later message; unsupported means English.
#[cfg(not(test))]
pub fn set_locale(tag: &str) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = normalize(tag).unwrap_or("en");
}

#[cfg(not(test))]
pub fn locale() -> &'static str {
    *CURRENT.read().unwrap_or_else(|e| e.into_inner())
}

// Unit tests run in parallel: each test thread keeps its own language.
#[cfg(test)]
thread_local! {
    static TEST_LOCALE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("en") };
}

#[cfg(test)]
pub fn set_locale(tag: &str) {
    TEST_LOCALE.with(|l| l.set(normalize(tag).unwrap_or("en")));
}

#[cfg(test)]
pub fn locale() -> &'static str {
    TEST_LOCALE.with(|l| l.get())
}

/// Translates an English message; unknown messages are returned unchanged.
pub fn t(msg: &str) -> String {
    match locale() {
        "fr" => fr().get(msg).cloned().unwrap_or_else(|| msg.to_string()),
        _ => msg.to_string(),
    }
}

/// Replaces each %s, %d, %q or %v of the translated format, in order.
/// %q quotes its argument; %% is a percent sign.
pub fn tf(format: &str, args: &[&dyn std::fmt::Display]) -> String {
    let f = t(format);
    let mut out = String::new();
    let mut it = args.iter();
    let mut chars = f.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let left = chars.next_if_eq(&'-').is_some();
        let mut width = 0usize;
        while let Some(d) = chars.next_if(char::is_ascii_digit) {
            width = width * 10 + d.to_digit(10).unwrap_or(0) as usize;
        }
        let pad = |s: String| {
            let n = width.saturating_sub(s.chars().count());
            if left {
                s + &" ".repeat(n)
            } else {
                " ".repeat(n) + &s
            }
        };
        match chars.next() {
            Some('%') => out.push('%'),
            Some('q') => out.push_str(&format!(
                "{:?}",
                it.next().map(|a| a.to_string()).unwrap_or_default()
            )),
            Some('s' | 'd' | 'v' | 'w') => {
                out.push_str(&pad(it.next().map(|a| a.to_string()).unwrap_or_default()))
            }
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => out.push('%'),
        }
    }
    out
}

/// SEHA_LOCALE, then [project] locale in seha.toml; English otherwise.
pub fn project(root: &Path) -> &'static str {
    if let Some(l) = std::env::var("SEHA_LOCALE")
        .ok()
        .as_deref()
        .and_then(normalize)
    {
        return l;
    }
    let Ok(raw) = std::fs::read_to_string(root.join("seha.toml")) else {
        return "en";
    };
    let mut section = "";
    for line in raw.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section != "[project]" {
            continue;
        }
        if let Some(rest) = line.strip_prefix("locale") {
            let rest = rest.trim_start();
            if let Some(v) = rest.strip_prefix('=') {
                let v = v.split('#').next().unwrap_or("").trim();
                if let Some(l) = v
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .and_then(normalize)
                {
                    return l;
                }
            }
        }
    }
    "en"
}

/// SEHA_LOCALE, LC_ALL, LC_MESSAGES, LANG, then the macOS preference.
pub fn system() -> &'static str {
    for k in ["SEHA_LOCALE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(k) {
            if !v.is_empty() && v != "C" && v != "POSIX" {
                return normalize(&v).unwrap_or("en");
            }
        }
    }
    if cfg!(target_os = "macos") {
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleLocale"])
            .output()
        {
            if let Some(l) = normalize(&String::from_utf8_lossy(&out.stdout)) {
                return l;
            }
        }
    }
    "en"
}

#[doc(hidden)]
pub fn catalogue_value() -> Value {
    crate::json::decode(FR_JSON.as_bytes()).expect("valid catalogue")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translate() {
        assert_eq!(normalize("fr_FR.UTF-8"), Some("fr"));
        assert_eq!(normalize("de"), None);
        set_locale("fr");
        assert_eq!(t("Resource not found."), "Ressource introuvable.");
        assert_eq!(t("not in the catalogue"), "not in the catalogue");
        assert_eq!(tf("invalid duration %q", &[&"x"]), "durée \"x\" invalide");
        set_locale("de");
        assert_eq!(locale(), "en");
        assert_eq!(
            tf("server.port %d out of range", &[&70000]),
            "server.port 70000 out of range"
        );
    }

    #[test]
    fn catalogue_matches_spec() {
        let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/i18n/fr.json");
        if let Ok(src) = std::fs::read_to_string(&spec) {
            assert!(
                src == FR_JSON,
                "i18n/fr.json differs from {}: run spec/i18n/sync.py",
                spec.display()
            );
        }
    }
}
