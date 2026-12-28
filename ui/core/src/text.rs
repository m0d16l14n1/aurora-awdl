// SPDX-License-Identifier: GPL-2.0-only
//! Every sentence and number the window, the popup and the notifications show.

use serde_json::Value;

pub fn size(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        // 999.95 and up would round to "1000.0"
        if v < if unit == "B" { 1000.0 } else { 999.95 } || unit == "GB" {
            return if unit == "B" || v >= 100.0 { format!("{v:.0} {unit}") } else { format!("{v:.1} {unit}") };
        }
        v /= 1000.0;
    }
    unreachable!()
}

/// "2.1 of 80 MB": the unit once if both have it
pub fn part_of(done: u64, total: u64) -> String {
    let (a, b) = (size(done.min(total)), size(total));
    match (a.rsplit_once(' '), b.rsplit_once(' ')) {
        (Some((n, u)), Some((_, v))) if u == v => format!("{n} of {b}"),
        _ => format!("{a} of {b}"),
    }
}

/// Speed and time left of one transfer, from the byte counts the service reports.
#[derive(Default)]
pub struct RateMeter {
    points: std::collections::VecDeque<(f64, u64)>,
}

impl RateMeter {
    const WINDOW: f64 = 5.0; // seconds: AWDL delivers in bursts, a shorter window jumps around

    pub fn add(&mut self, now: f64, done: u64) {
        if self.points.back().is_some_and(|p| done < p.1) {
            self.points.clear(); // the sender started over
        }
        self.points.push_back((now, done));
        while self.points.len() > 2 && now - self.points[1].0 >= Self::WINDOW {
            self.points.pop_front();
        }
    }

    /// Bytes per second; 0 until there is a second's worth to go by
    pub fn rate(&self) -> f64 {
        match (self.points.front(), self.points.back()) {
            (Some(a), Some(b)) if b.0 - a.0 >= 1.0 => (b.1 - a.1) as f64 / (b.0 - a.0),
            _ => 0.0,
        }
    }

    /// "12.3 MB/s · 40 s left", or "" while the speed is not known
    pub fn text(&self, total: u64) -> String {
        let rate = self.rate();
        if rate < 1.0 {
            return String::new();
        }
        let mut out = format!("{}/s", size(rate as u64));
        let left = total.saturating_sub(self.points.back().map_or(0, |p| p.1)) as f64 / rate;
        if total > 0 && left >= 90.0 {
            out += &format!(" · {:.0} min left", left / 60.0);
        } else if total > 0 && left >= 1.0 {
            out += &format!(" · {left:.0} s left");
        }
        out
    }
}

/// One line without control characters and the ones that reorder or hide text: devices choose
/// their own names and file names, and the service's copy of this may be older than ours.
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let hidden = matches!(ch, '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{ad}');
        if ch.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !ch.is_control() && !hidden {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// By its type, which is the sender's word: "tool.exe" is none, whatever type it is said to have
fn is_photo(file: &Value) -> bool {
    let (kind, end) = (file["type"].as_str().unwrap_or(""), ending(file["name"].as_str().unwrap_or("")));
    ["public.jpeg", "public.png", "public.heic", "public.heif", "public.image"].iter().any(|p| kind.starts_with(p))
        && (end.is_empty() || PHOTO_ENDS.contains(&end.as_str()))
}

/// The files of a request: "a photo", "3 photos", "report.pdf", "2 items". There are `count`; of very many
/// `files` has only some, with one of each type and ending among them.
pub fn describe_files(files: &[Value], count: usize) -> String {
    match (count.max(files.len()), files) {
        (0, _) => "something".into(),
        (1, [one]) if is_photo(one) => "a photo".into(),
        (1, [one]) if one["type"] == "public.url" => "a link".into(),
        (1, _) => match plain(files.first().and_then(|f| f["name"].as_str()).unwrap_or("")) {
            name if name.is_empty() => "a file".into(),
            name => name,
        },
        (n, [_, ..]) if files.iter().all(is_photo) => format!("{n} photos"),
        (n, _) => format!("{n} items"),
    }
}

const PHOTO_ENDS: [&str; 9] = ["jpg", "jpeg", "png", "heic", "heif", "webp", "gif", "tif", "tiff"];
const VIDEO_ENDS: [&str; 5] = ["mov", "mp4", "m4v", "mkv", "webm"];

pub fn ending(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Which small picture stands for a file: photo, video, audio, archive, link, folder, file
pub fn file_kind(name: &str) -> &'static str {
    let end = ending(name);
    match end.as_str() {
        e if PHOTO_ENDS.contains(&e) => "photo",
        e if VIDEO_ENDS.contains(&e) => "video",
        "mp3" | "m4a" | "wav" | "flac" | "ogg" | "opus" | "aac" => "audio",
        "zip" | "gz" | "xz" | "zst" | "7z" | "tar" | "rar" => "archive",
        "webloc" | "url" => "link",
        _ => "file",
    }
}

/// File names, short: "photo.jpg", "3 photos", "4 items"
pub fn describe_names(names: &[String], count: usize) -> String {
    let count = count.max(names.len());
    match names {
        [] => "Nothing".into(),
        [one] if count == 1 => plain(one),
        all if all.iter().all(|n| file_kind(n) == "photo") => format!("{count} photos"),
        _ => format!("{count} items"),
    }
}

/// "MacBookAir10,1" and the like say little; the family is enough
pub fn model_name(model: &str, kind: &str) -> String {
    let low = model.to_ascii_lowercase();
    for (starts, name) in [
        ("iphone", "iPhone"),
        ("ipad", "iPad"),
        ("macbookair", "MacBook Air"),
        ("macbookpro", "MacBook Pro"),
        ("macbook", "MacBook"),
        ("macmini", "Mac mini"),
        ("macpro", "Mac Pro"),
        ("imac", "iMac"),
        ("mac", "Mac"),
        ("realitydevice", "Vision Pro"),
        ("watch", "Watch"),
    ] {
        if low.starts_with(starts) {
            return name.into();
        }
    }
    if !model.is_empty() {
        return plain(model);
    }
    match kind {
        "phone" => "iPhone",
        "tablet" => "iPad",
        "laptop" => "Laptop",
        _ => "Computer",
    }
    .into()
}

/// The D-Bus and Python names in front of an error's message are of no use to anybody
pub fn error(message: &str) -> String {
    let mut m = message.trim();
    if let Some(rest) = m.strip_prefix("GDBus.Error:") {
        m = rest.split_once(": ").map_or(rest, |p| p.1);
    }
    if m.is_empty() { "Something went wrong".into() } else { capital(m) }
}

pub fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or(String::new(), |first| first.to_uppercase().chain(c).collect())
}

/// Notification bodies: most desktops read tags in them and some show them as they are, so
/// escaping would be wrong on one of the two. Without a "<" there is no tag, and without "&" no entity.
pub fn body(text: &str) -> String {
    text.replace('<', "‹").replace('>', "›").replace('&', "＆")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sizes() {
        let cases = [(0, "0 B"), (999, "999 B"), (1000, "1.0 KB"), (12_340_000, "12.3 MB"), (999_960, "1.0 MB"),
                     (320_000_000, "320 MB"), (7_250_000_000, "7.2 GB"), (1_500_000_000_000, "1500 GB")];
        for (n, want) in cases {
            assert_eq!(size(n), want, "{n}");
        }
        assert_eq!(part_of(2_100_000, 80_000_000), "2.1 of 80.0 MB");
        assert_eq!(part_of(900_000, 80_000_000), "900 KB of 80.0 MB");
        assert_eq!(part_of(90, 80), "80 of 80 B");
    }

    #[test]
    fn speed() {
        let mut m = RateMeter::default();
        m.add(0.0, 0);
        m.add(0.5, 5_000_000);
        assert_eq!(m.text(100_000_000), "", "half a second is too little to say");
        m.add(1.0, 10_000_000);
        assert_eq!(m.text(100_000_000), "10.0 MB/s · 9 s left");
        assert_eq!(m.text(2_000_000_000), "10.0 MB/s · 3 min left");
        assert_eq!(m.text(0), "10.0 MB/s");
        for i in 1..=20 {
            m.add(1.0 + i as f64, 10_000_000); // it stands still
        }
        assert_eq!(m.text(100_000_000), "");
        m.add(30.0, 5); // the sender started over
        assert_eq!(m.rate(), 0.0);
    }

    #[test]
    fn files() {
        assert_eq!(describe_files(&[json!({"name": "a.heic", "type": "public.heic"})], 0), "a photo");
        let two = [json!({"name": "a.heic", "type": "public.heic"}), json!({"name": "b", "type": "public.jpeg"})];
        assert_eq!(describe_files(&two, 0), "2 photos");
        assert_eq!(describe_files(&two, 2000), "2000 photos");
        assert_eq!(describe_files(&[json!({"name": "x\u{202e}gpj.exe", "type": "public.data"})], 0), "xgpj.exe");
        assert_eq!(describe_files(&[json!({}), json!({})], 0), "2 items");
        assert_eq!(describe_files(&[json!({})], 0), "a file");
        // A type is easily said, and so is a number
        let not_one = json!({"name": "tool.exe", "type": "public.heic"});
        assert_eq!(describe_files(&[two[0].clone(), not_one.clone()], 300), "300 items");
        assert_eq!(describe_files(&[not_one], 0), "tool.exe");
        assert_eq!([0, 1, 5].map(|n| describe_files(&[], n)), ["something", "a file", "5 items"]);
        assert_eq!(describe_names(&["a.png".into(), "b.JPG".into()], 0), "2 photos");
        assert_eq!(describe_names(&["a.png".into(), "b.txt".into()], 0), "2 items");
    }

    #[test]
    fn names_and_errors() {
        assert_eq!(plain(" a\n\u{202e}b\u{7}  c "), "a b c");
        assert_eq!(plain("👩‍💻 Anna’s"), "👩‍💻 Anna’s");
        assert_eq!(model_name("iPhone17,2", "phone"), "iPhone");
        assert_eq!(model_name("MacBookAir", "laptop"), "MacBook Air");
        assert_eq!(model_name("", "tablet"), "iPad");
        assert_eq!(error("GDBus.Error:org.x.Failed: no such device"), "No such device");
        assert_eq!(error(""), "Something went wrong");
        assert_eq!(body("<b>&amp;"), "‹b›＆amp;");
    }
}
