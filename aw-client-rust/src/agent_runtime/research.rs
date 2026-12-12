//! Классификация после проверки редакции и согласия на сбор в вызывающем коде.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::sync::OnceLock;

// Точное совпадение с BROWSER_APPS из research_filter.py. Не расширяем
// область чтения заголовков по частичному совпадению имени процесса.
pub(super) fn browser(app: &str) -> bool {
    matches!(
        app.trim().to_lowercase().as_str(),
        "chrome"
            | "google chrome"
            | "google chrome canary"
            | "google-chrome"
            | "google-chrome-beta"
            | "google-chrome-unstable"
            | "chromium"
            | "chromium-browser"
            | "chromium.exe"
            | "brave browser"
            | "brave"
            | "brave-browser"
            | "arc"
            | "arc browser"
            | "firefox"
            | "firefox developer edition"
            | "firefox-esr"
            | "firefox nightly"
            | "zen"
            | "zen browser"
            | "librewolf"
            | "waterfox"
            | "floorp"
            | "safari"
            | "edge"
            | "microsoft edge"
            | "microsoft-edge"
            | "microsoft-edge-beta"
            | "microsoft-edge-dev"
            | "opera"
            | "vivaldi"
            | "vivaldi.exe"
            | "chrome.exe"
            | "brave.exe"
            | "firefox.exe"
            | "msedge.exe"
            | "opera.exe"
    )
}

// Только категории браузера из scripts/research_edition/export_sanitize.rs.
pub(super) const LABELS: &[&str] = &[
    "Sensitive / Excluded",
    "Music & Audio",
    "Video Streaming",
    "Games",
    "Travel & Mobility",
    "Search & Navigation",
    "News & Current Affairs",
    "Social Networking",
    "Messaging",
    "Email",
    "AI Chatbots & Assistants",
    "Work & Productivity",
    "Education & Learning",
    "Shopping - Goods",
    "Shopping - Groceries & Food",
    "Banking & Finance",
    "Public Services",
];

type Rule = (String, String);

fn parse_rules(json: &str) -> Option<Vec<Rule>> {
    let mut rules: Vec<Rule> = serde_json::from_str(json).ok()?;
    if rules.is_empty() {
        return None;
    }
    let mut seen = HashSet::new();
    for (pattern, label) in &rules {
        if pattern.trim().is_empty()
            || pattern.chars().any(char::is_control)
            || pattern.to_lowercase() != *pattern
            || !seen.insert(pattern.as_str())
            || !LABELS.contains(&label.as_str())
        {
            return None;
        }
    }
    // Стабильная сортировка сохраняет приоритет первого правила при равной
    // длине. Python len() считает символы Unicode, а не байты UTF-8.
    rules.sort_by_cached_key(|(pattern, _)| Reverse(pattern.chars().count()));
    Some(rules)
}

fn classify<'a>(rules: &'a [Rule], title: &str) -> &'a str {
    let normalized = title.to_lowercase();
    rules
        .iter()
        .find(|(pattern, _)| normalized.contains(pattern.as_str()))
        .map_or("excluded", |(_, label)| label.as_str())
}

pub(super) fn study_label(app: &str, title: &str) -> Option<&'static str> {
    if !browser(app) {
        return None;
    }
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        option_env!("AW_STUDY_TAXONOMY")
            .and_then(parse_rules)
            .unwrap_or_default()
    });
    Some(classify(rules, title))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_browsers_get_a_label() {
        for app in [" CHROME.EXE ", "msedge.exe", "Firefox.exe", "Brave.exe"] {
            assert!(browser(app));
            assert_eq!(study_label(app, ""), Some("excluded"));
        }
        for app in ["", "editor.exe", "mychrome.exe", r"C:\apps\chrome.exe"] {
            assert_eq!(study_label(app, "docs.google.com"), None);
        }
    }

    #[test]
    fn longest_unicode_match_wins_then_first_rule() {
        let rules = parse_rules(
            r#"[["google.com","Search & Navigation"],["docs.google.com","Work & Productivity"],
                ["åäö","Games"],["mail","Email"],["chat","Messaging"]]"#,
        )
        .unwrap();
        assert_eq!(classify(&rules, "DOCS.GOOGLE.COM"), "Work & Productivity");
        assert_eq!(classify(&rules, "ÅÄÖ"), "Games");
        assert_eq!(classify(&rules, "ÅÄÖ chat mail"), "Email");
        assert_eq!(classify(&rules, "https://private.invalid/"), "excluded");
        assert_eq!(classify(&[], "google.com"), "excluded");
    }

    #[test]
    fn invalid_taxonomy_is_rejected_as_a_whole() {
        for json in [
            "",
            "[]",
            r#"{"mail":"Email"}"#,
            r#"[["mail","Email",1]]"#,
            r#"[["mail","Email"],["","Games"]]"#,
            r#"[["mail","Email"],["mail","Games"]]"#,
            r#"[["mail","Email"],["chat","unapproved"]]"#,
        ] {
            assert!(parse_rules(json).is_none());
        }
    }

    #[test]
    fn embedded_taxonomy_or_safe_fallback() {
        let expected = if option_env!("AW_STUDY_TAXONOMY").is_some() {
            "Work & Productivity"
        } else {
            "excluded"
        };
        assert_eq!(study_label("chrome.exe", "docs.google.com"), Some(expected));
    }
}
