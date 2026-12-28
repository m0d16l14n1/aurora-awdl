// SPDX-License-Identifier: GPL-2.0-only
//! The name other devices show for this computer, and the DNS label derived from it.
//!
//! The display name goes into the protocol's property lists as a string, so any printable Unicode
//! (commas, quotes, slashes, emoji, Cyrillic) is fine there; what must never reach it is control or
//! formatting characters, line breaks or an empty name. The DNS label (mDNS host name, the AWDL
//! ARPA label, the TLS certificate) is far stricter: ASCII letters, digits and hyphens, at most 63.

use unicode_general_category::{GeneralCategory as Cat, get_general_category};
use unicode_normalization::UnicodeNormalization;

use crate::{Error, Result};

pub const MAX_NAME_CHARS: usize = 63;

/// One line of text without control and formatting characters, which can hide or reorder it.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = true; // none at the start, and never two
    for ch in text.nfc() {
        // Kept although they are format characters: they hold emoji and some scripts together
        let joiner = matches!(ch, '\u{200d}' | '\u{200c}');
        let blank = matches!(ch, '\t' | '\n' | '\r' | '\u{b}' | '\u{c}');
        match get_general_category(ch) {
            _ if joiner => {}
            Cat::LineSeparator | Cat::ParagraphSeparator | Cat::SpaceSeparator => {
                if !space {
                    out.push(' ');
                }
                space = true;
                continue;
            }
            Cat::Control if blank => {
                if !space {
                    out.push(' ');
                }
                space = true;
                continue;
            }
            Cat::Control | Cat::Surrogate | Cat::PrivateUse | Cat::Unassigned | Cat::Format => continue,
            _ => {}
        }
        out.push(ch);
        space = false;
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// What another device calls itself or its files, fit to be shown: it can send anything.
pub fn shown(name: &str, fallback: &str, limit: usize) -> String {
    // Cut before cleaning too: a name may be megabytes long
    let cut = name.char_indices().nth(4 * limit).map_or(name, |(i, _)| &name[..i]);
    let text = printable(cut);
    if text.is_empty() {
        return fallback.to_string();
    }
    match text.char_indices().nth(limit) {
        None => text,
        Some(_) => {
            let head: String = text.chars().take(limit - 1).collect();
            format!("{}…", head.trim_end())
        }
    }
}

pub fn shown_name(name: &str) -> String {
    shown(name, "", MAX_NAME_CHARS)
}

/// The name as other devices will show it; an error if nothing usable is left.
pub fn clean_display_name(name: &str) -> Result<String> {
    let text = printable(name);
    if text.is_empty() {
        return Err(Error::bad("The name can’t be empty"));
    }
    if text.chars().count() > MAX_NAME_CHARS {
        return Err(Error::bad(format!("The name can be at most {MAX_NAME_CHARS} characters")));
    }
    Ok(text)
}

/// An ASCII host label for `name`: letters, digits and single hyphens, 1-63 long.
pub fn dns_label(name: &str) -> String {
    let mut label = String::new();
    for ch in name.nfkd().filter(char::is_ascii) {
        if ch.is_ascii_alphanumeric() {
            label.push(ch);
        } else if !label.is_empty() && !label.ends_with('-') {
            label.push('-');
        }
    }
    label.truncate(63);
    let label = label.trim_end_matches('-');
    if label.is_empty() { "aurora".into() } else { label.into() }
}

/// A name from another device as Windows can store it. There a backslash or a colon in a name leads to
/// another folder, drive or hidden stream, an ending dot or space is lost, and CON and its like are devices,
/// whatever ending they have.
pub fn windows_name(name: &str) -> String {
    let safe: String = name.chars().map(|c| if c < ' ' || r#"<>:"/\|?*"#.contains(c) { '_' } else { c }).collect();
    let safe = safe.trim_end_matches(['.', ' ']);
    let stem = safe.split('.').next().unwrap_or_default().trim_end().to_uppercase();
    let numbered = |s: &str| (s.starts_with("COM") || s.starts_with("LPT")) && s.chars().count() == 4 && s.ends_with(|c: char| c.is_numeric());
    if safe.is_empty() || matches!(&*stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered(&stem) {
        return format!("_{safe}");
    }
    safe.into()
}

#[cfg(test)]
mod tests {
    use super::windows_name;

    #[test]
    fn names_for_windows() {
        for name in ["Фото 1.jpg", ".hidden", "a.tar.gz", "console.txt", "COM", "COM10", "computer1", "it’s 😀"] {
            assert_eq!(windows_name(name), name);
        }
        for (name, safe) in [
            (r"..\..\x.exe", ".._.._x.exe"), (r"C:\x", "C__x"), ("C:x", "C_x"), ("a.txt:stream", "a.txt_stream"), ("a\nb\0", "a_b_"),
            ("a. . ", "a"), ("...", "_"), ("", "_"), ("con", "_con"), ("Nul.tar.gz", "_Nul.tar.gz"), ("aux .txt", "_aux .txt"),
            ("com1.jpg", "_com1.jpg"), ("LPT³", "_LPT³"), ("what?*.txt", "what__.txt"),
        ] {
            assert_eq!(windows_name(name), safe);
        }
    }
}
