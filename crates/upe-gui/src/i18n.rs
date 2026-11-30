//! gettext setup. English msgids double as the `C` locale; translations live in
//! `po/<lang>.po` and are listed in `po/LINGUAS`.

use gettextrs::{LocaleCategory, bind_textdomain_codeset, bindtextdomain, setlocale, textdomain};

pub const DOMAIN: &str = "upe-gui";

fn locale_dir() -> &'static str {
    // Debug builds read the catalogs that build.rs compiled into OUT_DIR, so
    // `cargo run -p upe-gui` is translated without installing anything.
    if cfg!(debug_assertions) {
        env!("UPE_GUI_BUILD_LOCALEDIR")
    } else {
        option_env!("UPE_GUI_LOCALEDIR").unwrap_or("/usr/share/locale")
    }
}

pub fn init() {
    // SAFETY: called first thing in main, before any other thread starts.
    unsafe { setlocale(LocaleCategory::LcAll, "") };
    // A missing catalog falls back to the English msgids, so errors are not fatal.
    let _ = bindtextdomain(DOMAIN, locale_dir());
    let _ = bind_textdomain_codeset(DOMAIN, "UTF-8");
    let _ = textdomain(DOMAIN);
}

/// Translates a message. Extract with `xgettext -L Rust --keyword=tr --keyword=trn:1,2`.
pub fn tr(msgid: &str) -> String {
    gettextrs::gettext(msgid)
}

/// Translates a message with a plural form chosen by `count`.
pub fn trn(singular: &str, plural: &str, count: u64) -> String {
    gettextrs::ngettext(singular, plural, count.min(u32::MAX.into()) as u32)
}

/// Replaces `{name}` placeholders in a translated template.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .fold(template.to_owned(), |text, (name, value)| {
            text.replace(&format!("{{{name}}}"), value)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// Msgid literals passed to `tr(` and `trn(` across the crate sources.
    fn source_msgids() -> BTreeSet<String> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let mut ids = BTreeSet::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            // This file defines the helpers and mentions them in test strings.
            if path.ends_with("i18n.rs") {
                continue;
            }
            let text = std::fs::read_to_string(path).unwrap();
            for marker in ["tr(", "trn("] {
                let mut rest = text.as_str();
                while let Some(start) = rest.find(marker) {
                    let boundary = rest[..start]
                        .chars()
                        .next_back()
                        .is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'));
                    rest = &rest[start + marker.len()..];
                    if !boundary {
                        continue;
                    }
                    let mut args = rest;
                    let count = if marker == "trn(" { 2 } else { 1 };
                    for index in 0..count {
                        let trimmed = args.trim_start();
                        let Some(literal) = trimmed.strip_prefix('"') else {
                            break;
                        };
                        let (value, after) = rust_literal(literal);
                        // Plural entries are keyed by their singular msgid.
                        if index == 0 {
                            ids.insert(value);
                        }
                        args = after.trim_start().trim_start_matches(',');
                    }
                }
            }
        }
        ids
    }

    fn rust_literal(text: &str) -> (String, &str) {
        let mut value = String::new();
        let mut chars = text.char_indices();
        while let Some((index, ch)) = chars.next() {
            match ch {
                '"' => return (value, &text[index + 1..]),
                '\\' => match chars.next().map(|(_, ch)| ch) {
                    Some('n') => value.push('\n'),
                    Some(other) => value.push(other),
                    None => break,
                },
                ch => value.push(ch),
            }
        }
        (value, "")
    }

    /// msgid -> translated forms, ignoring the header entry.
    fn po_entries(lang: &str) -> BTreeMap<String, Vec<String>> {
        let path = format!("{}/po/{lang}.po", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).unwrap();
        let mut entries = BTreeMap::new();
        let mut current: Option<(String, Vec<String>)> = None;
        let mut field = String::new();
        let mut flush = |current: &mut Option<(String, Vec<String>)>| {
            if let Some((id, forms)) = current.take()
                && !id.is_empty()
            {
                entries.insert(id, forms);
            }
        };
        for line in text.lines().map(str::trim) {
            let quoted = |line: &str| {
                let start = line.find('"').unwrap();
                rust_literal(&line[start + 1..]).0
            };
            if line.starts_with("msgid ") {
                flush(&mut current);
                current = Some((quoted(line), Vec::new()));
                field = "id".into();
            } else if line.starts_with("msgid_plural ") {
                field = "plural".into();
            } else if line.starts_with("msgstr") {
                current.as_mut().unwrap().1.push(quoted(line));
                field = "str".into();
            } else if line.starts_with('"') {
                let value = quoted(line);
                let current = current.as_mut().unwrap();
                match field.as_str() {
                    "id" => current.0.push_str(&value),
                    "str" => current.1.last_mut().unwrap().push_str(&value),
                    _ => {}
                }
            }
        }
        flush(&mut current);
        entries
    }

    fn placeholders(text: &str) -> BTreeSet<&str> {
        text.match_indices('{')
            .filter_map(|(start, _)| {
                let end = text[start..].find('}')?;
                Some(&text[start..start + end + 1])
            })
            .collect()
    }

    #[test]
    fn every_source_message_has_a_simplified_chinese_translation() {
        let entries = po_entries("zh_CN");
        let ids = source_msgids();
        assert!(ids.len() > 20, "message extraction found too few ids");
        for id in &ids {
            let forms = entries
                .get(id)
                .unwrap_or_else(|| panic!("zh_CN.po lacks msgid {id:?}"));
            assert!(
                forms.iter().all(|form| !form.is_empty()),
                "zh_CN.po leaves {id:?} untranslated"
            );
            for form in forms {
                assert_eq!(
                    placeholders(id),
                    placeholders(form),
                    "placeholders differ for {id:?}"
                );
            }
        }
        for id in entries.keys() {
            assert!(
                ids.contains(id),
                "zh_CN.po has a stale msgid {id:?} (plural msgids are keyed by the singular)"
            );
        }
    }

    #[test]
    fn fill_replaces_named_placeholders() {
        assert_eq!(
            fill("{a} of {b}, {a}", &[("a", "1"), ("b", "2")]),
            "1 of 2, 1"
        );
    }
}
