// SPDX-License-Identifier: GPL-2.0-only
//! What a copied thing looks like on the clipboard: the types that programs ask for.

use std::ffi::{CStr, OsStr, OsString, c_char, c_int, c_void};
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::copy::{Content, Data, PNG};

pub const TEXT_MIMES: [&str; 5] = ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING"];
pub const URI_LIST: &str = "text/uri-list";
pub const GNOME_FILES: &str = "x-special/gnome-copied-files";
/// "1": the files are to be moved, not copied
pub const KDE_CUT: &str = "application/x-kde-cutselection";
/// Password managers mark what they copy with this type and the content "secret"
pub const SECRET_MIME: &str = "x-kde-passwordManagerHint";

/// An image file up to this size is also offered as a picture, for programs that do not take files
const MAX_IMAGE_FILE: u64 = 64_000_000;
/// A text file up to this size can also be pasted as its text
const MAX_TEXT_FILE: u64 = 1 << 20;

pub fn text_content(text: &str) -> Content {
    let data = Data::from(text);
    TEXT_MIMES.iter().map(|m| (m.to_string(), data.clone())).collect()
}

/// To be left alone by programs that keep a history of the clipboard
pub fn mark_secret(content: &mut Content) {
    content.insert(SECRET_MIME.into(), "secret".into());
}

// ---------------------------------------------------------------------------------------------------- files

pub fn file_uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~/".contains(b) { out.push((*b).into()) } else { out += &format!("%{b:02X}") }
    }
    out
}

/// The file behind a file: address, if it is one of this computer. The name need not be text.
pub fn path_of(uri: &[u8]) -> Option<PathBuf> {
    let (scheme, rest) = uri.split_at_checked(5)?;
    let rest = rest.split(|b| matches!(b, b'?' | b'#')).next().unwrap_or_default();
    let path = match rest.strip_prefix(b"//") {
        Some(rest) => {
            let (host, path) = rest.split_at(rest.iter().position(|b| *b == b'/')?);
            let ours = || fs::read_to_string("/proc/sys/kernel/hostname").is_ok_and(|name| name.trim().as_bytes() == host);
            (host.is_empty() || host == b"localhost" || ours()).then_some(path)?
        }
        None => rest,
    };
    if !scheme.eq_ignore_ascii_case(b"file:") || !path.starts_with(b"/") {
        return None;
    }
    let (mut out, mut rest) = (Vec::with_capacity(path.len()), path);
    while let [byte, after @ ..] = rest {
        let digit = |i: usize| after.get(i).and_then(|c| (*c as char).to_digit(16));
        let code = if *byte == b'%' { digit(0).zip(digit(1)) } else { None };
        out.push(code.map_or(*byte, |(a, b)| (a << 4 | b) as u8));
        rest = if code.is_some() { &after[2..] } else { after };
    }
    Some(OsString::from_vec(out).into())
}

/// The local files in a text/uri-list
pub fn paths_of(uri_list: &[u8]) -> Vec<PathBuf> {
    uri_list.split(|b| matches!(b, b'\r' | b'\n')).map(<[u8]>::trim_ascii).filter(|line| !line.starts_with(b"#")).filter_map(path_of).collect()
}

/// Files to paste in a file manager, and a single image also as a picture; with `text`, a single text file
/// also as its text. Folders are fine. What is not there is left out; nothing at all if none of them is, and
/// that is not to be put on the clipboard.
pub fn files_content(paths: &[PathBuf], picture: bool, text: bool) -> Content {
    let paths: Vec<PathBuf> = paths.iter().filter_map(|p| std::path::absolute(p).ok()).filter(|p| p.exists()).collect();
    if paths.is_empty() {
        return Content::new();
    }
    let uris: Vec<String> = paths.iter().map(|p| file_uri(p)).collect();
    let mut out = Content::from([
        (URI_LIST.into(), uris.iter().map(|u| format!("{u}\r\n")).collect::<String>().into()),
        (GNOME_FILES.into(), format!("copy\n{}", uris.join("\n")).into()),
    ]);
    let [path] = &paths[..] else { return out };
    let (mime, Ok(about)) = (mime_of(path), path.metadata()) else { return out };
    if !about.is_file() {
        return out;
    }
    if picture && mime.starts_with("image/") && about.len() <= MAX_IMAGE_FILE {
        let path = path.clone();
        out.extend(image_content(mime, Data::later(move || fs::read(&path))));
    } else if text && mime == "text/plain" && (1..=MAX_TEXT_FILE).contains(&about.len()) && let Ok(text) = fs::read_to_string(path) {
        out.extend(text_content(&text));
    }
    out
}

/// By the end of its name; empty if it is neither a picture nor plain text
fn mime_of(path: &Path) -> &'static str {
    match path.extension().and_then(OsStr::to_str).unwrap_or_default().to_ascii_lowercase().as_str() {
        "png" => PNG,
        "jpg" | "jpeg" | "jpe" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "svg" => "image/svg+xml",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "txt" => "text/plain",
        _ => "",
    }
}

/// A picture in its own type, and as PNG, which is made when a program asks for it
pub fn image_content(mime: &str, data: Data) -> Content {
    let mut out = Content::from([(mime.to_string(), data.clone())]);
    if mime != PNG {
        out.insert(PNG.into(), Data::later(move || to_png(&data.get()?)));
    }
    out
}

// -------------------------------------------------------------------------------------------------- pictures

type Object = *mut c_void;

/// What we need of gdk-pixbuf, which every GTK and most other desktops have. It is looked for when a
/// picture has to be converted, so nothing else here depends on it.
struct Pixbuf {
    new: unsafe extern "C" fn() -> Object,
    write: unsafe extern "C" fn(Object, *const u8, usize, Object) -> c_int,
    close: unsafe extern "C" fn(Object, Object) -> c_int,
    get: unsafe extern "C" fn(Object) -> Object,
    upright: unsafe extern "C" fn(Object) -> Object,
    save: unsafe extern "C" fn(Object, *mut *mut u8, *mut usize, *const c_char, Object, Object, Object) -> c_int,
    unref: unsafe extern "C" fn(Object),
    free: unsafe extern "C" fn(Object),
}

impl Pixbuf {
    fn get() -> Option<&'static Pixbuf> {
        static LOADED: OnceLock<Option<Pixbuf>> = OnceLock::new();
        LOADED.get_or_init(|| {
            // SAFETY: the names end with a zero, and the signatures are those of the library's headers. It is
            // never unloaded. A symbol is also looked for in what the library itself needs (glib).
            unsafe {
                let library = libc::dlopen(c"libgdk_pixbuf-2.0.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
                if library.is_null() {
                    return None;
                }
                let find = |name: &CStr| Some(libc::dlsym(library, name.as_ptr())).filter(|f| !f.is_null());
                use std::mem::transmute;
                Some(Pixbuf {
                    new: transmute::<Object, unsafe extern "C" fn() -> Object>(find(c"gdk_pixbuf_loader_new")?),
                    write: transmute::<Object, unsafe extern "C" fn(Object, *const u8, usize, Object) -> c_int>(find(c"gdk_pixbuf_loader_write")?),
                    close: transmute::<Object, unsafe extern "C" fn(Object, Object) -> c_int>(find(c"gdk_pixbuf_loader_close")?),
                    get: transmute::<Object, unsafe extern "C" fn(Object) -> Object>(find(c"gdk_pixbuf_loader_get_pixbuf")?),
                    upright: transmute::<Object, unsafe extern "C" fn(Object) -> Object>(find(c"gdk_pixbuf_apply_embedded_orientation")?),
                    save: transmute::<Object, unsafe extern "C" fn(Object, *mut *mut u8, *mut usize, *const c_char, Object, Object, Object) -> c_int>(
                        find(c"gdk_pixbuf_save_to_bufferv")?),
                    unref: transmute::<Object, unsafe extern "C" fn(Object)>(find(c"g_object_unref")?),
                    free: transmute::<Object, unsafe extern "C" fn(Object)>(find(c"g_free")?),
                })
            }
        }).as_ref()
    }
}

/// An error if the picture cannot be read
pub fn to_png(raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok(raw.into());
    }
    let bad = |why| io::Error::new(io::ErrorKind::InvalidData, why);
    let lib = Pixbuf::get().ok_or_else(|| bad("pictures cannot be converted without gdk-pixbuf"))?;
    let none = std::ptr::null_mut();
    // SAFETY: the loader is ours until the unref at the end, and its pixbuf lives as long as it does. The
    // one that is upright is a new reference. The buffer is glib's until g_free.
    unsafe {
        let loader = (lib.new)();
        let read = (lib.write)(loader, raw.as_ptr(), raw.len(), none) != 0;
        let read = (lib.close)(loader, none) != 0 && read;
        let picture = if read { (lib.get)(loader) } else { none };
        let mut out = Err(bad("not a picture"));
        if !picture.is_null() {
            let upright = (lib.upright)(picture);
            let (mut data, mut size) = (std::ptr::null_mut(), 0);
            let from = if upright.is_null() { picture } else { upright };
            out = if (lib.save)(from, &mut data, &mut size, c"png".as_ptr(), none, none, none) != 0 {
                let png = std::slice::from_raw_parts(data, size).to_vec();
                (lib.free)(data.cast());
                Ok(png)
            } else {
                Err(bad("it cannot be made into a PNG"))
            };
            if !upright.is_null() {
                (lib.unref)(upright);
            }
        }
        (lib.unref)(loader);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    #[test]
    fn files_there_and_back() {
        let dir = TempDir::new();
        // One name is not UTF-8
        let names = [&b"caf\xe9.txt"[..], "ü #?%.txt".as_bytes(), b"folder"];
        let paths: Vec<PathBuf> = names.iter().map(|n| dir.path().join(OsStr::from_bytes(n))).collect();
        fs::create_dir(&paths[2]).unwrap();
        paths[..2].iter().for_each(|p| fs::write(p, "x").unwrap());
        let list = |paths: &[PathBuf]| files_content(paths, true, true).get(URI_LIST).map(|d| d.get().unwrap());
        assert_eq!(paths_of(&list(&paths).unwrap()), paths);
        assert!(list(&paths).unwrap().starts_with(b"file:///") && list(&paths).unwrap().ends_with(b"/folder\r\n"));
        // A folder alone is something to paste; a file that is gone is not, and must not empty the clipboard
        assert_eq!(paths_of(&list(&paths[2..]).unwrap()), paths[2..]);
        assert!(files_content(&[dir.path().join("gone")], true, true).is_empty());
        assert!(files_content(&[], true, true).is_empty());
        let gnome = files_content(&paths[..1], true, false)[GNOME_FILES].get().unwrap();
        assert!(gnome.starts_with(b"copy\nfile:///") && gnome.ends_with(b"/caf%E9.txt"));
    }

    #[test]
    fn addresses() {
        let one = |uri: &str| paths_of(uri.as_bytes()).pop();
        for good in ["file:///a%20b", "FILE:///a%20b", "file://localhost/a%20b", "file:/a%20b", "# x\r\n file:///a%20b#x\n", "file:///a%20b?q"] {
            assert_eq!(one(good), Some("/a b".into()), "{good}");
        }
        for bad in ["", "file:", "file://", "file://other/a", "http:///a", "file:a", "/a", "é"] {
            assert_eq!(one(bad), None, "{bad}");
        }
        assert_eq!(one("file:///100%"), Some("/100%".into()));
    }

    #[test]
    fn one_file_as_what_is_in_it() {
        let dir = TempDir::new();
        let (text, picture) = (dir.path().join("a.TXT"), dir.path().join("b.png"));
        fs::write(&text, "héllo").unwrap();
        fs::write(&picture, b"\x89PNG\r\n\x1a\nrest").unwrap();
        let types = |path: &PathBuf, picture, text| files_content(std::slice::from_ref(path), picture, text).len();
        assert_eq!((types(&text, true, true), types(&text, true, false)), (7, 2));
        assert_eq!((types(&picture, true, true), types(&picture, false, true)), (3, 2));
        assert_eq!(files_content(&[picture], true, true)[PNG].get().unwrap().len(), 12);
        fs::write(&text, b"\xff").unwrap();
        assert_eq!(types(&text, true, true), 2);
    }

    #[test]
    fn pictures() {
        assert!(to_png(b"no picture").is_err());
        assert!(to_png(b"").is_err());
        if Pixbuf::get().is_none() {
            return;
        }
        // Two pixels, red and blue
        let mut bmp = b"BM\x3e\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0\x02\0\0\0\x01\0\0\0\x01\0\x18\0\0\0\0\0\x08\0\0\0".to_vec();
        bmp.extend([0; 16]);
        bmp.extend(b"\0\0\xff\xff\0\0\0\0");
        let content = image_content("image/bmp", bmp.into());
        assert!(content[PNG].get().unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
