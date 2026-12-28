// SPDX-License-Identifier: GPL-2.0-only
//! The first version of the service was written in Python. What it answered to some thousand questions about names,
//! archives, packets, frames and messages is in answers.jsonl, one `[what, question, answer]` per line: this one has
//! to say the same. Most of the questions were made at random, many of them damaged on purpose.

use std::fs::{self, File, FileTimes};
use std::io::Read;
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use awdl::archive::{self, Bundle, Extractor, Frames};
use awdl::ble::{self, AirPlayTarget, Frame, Handoff, NearbyInfo, Wake};
#[cfg(target_os = "linux")]
use awdl::bluez;
#[cfg(target_os = "linux")]
use awdl::clip::{copy, data, pair};
use awdl::companion::{crypto, opack::{self, Value as Opack}, pasteboard::Pasteboard};
use awdl::dns::{self, Service};
use awdl::h3;
use awdl::link::{self, mac_text};
use awdl::mdns::{Core, Todo};
use awdl::plist::{self, Plist};
use awdl::util::{TempDir, hex, unhex};
use awdl::{Error, Result, names, tlv, trust};
use serde_json::{Map, Value, json};

fn service(v: &Value) -> Service {
    let s = |key: &str| v[key].as_str().unwrap_or_default().to_string();
    Service {
        service_type: s("type"), instance: s("instance"), host: s("host"), port: v["port"].as_u64().unwrap_or(0) as u16,
        ipv6: s("ipv6").parse().unwrap(), ipv4: s("ipv4").parse().ok(),
        txt: v["txt"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.as_str().unwrap().into())).collect(),
        quic: v["quic"].as_array().map(|q| (q[0].as_str().unwrap().into(), q[1].as_u64().unwrap() as u16)),
    }
}

fn todo(t: Todo, at: Instant) -> Value {
    let age = |seen: Instant| assert_eq!(seen, at);
    json!({
        "source": t.source.map(|ip| ip.to_string()),
        "send": t.send.iter().map(|(p, to)| json!([hex(p), to.map(|a| (a.ip().to_string(), a.port()))])).collect::<Vec<_>>(),
        "gone": t.gone,
        "peers": t.peers.iter().map(|p| {
            age(p.last_seen);
            json!([p.instance_id, p.service_name, p.host_name, p.ipv6, p.port, p.flags, p.ifname])
        }).collect::<Vec<_>>(),
        "services": t.services.iter().map(|r| {
            age(r.last_seen);
            json!([r.service_type, r.instance, r.full_name, r.host_name, r.port, r.ipv6, r.ipv4, r.txt, r.ifname])
        }).collect::<Vec<_>>(),
    })
}

fn decoded(f: &Frame) -> Value {
    if let Some(w) = Wake::from(f) {
        json!(["wake", w.version, w.hashes.map(|h| hex(&h)), w.trailer])
    } else if let Some(t) = AirPlayTarget::from(f) {
        json!(["target", t.flags, t.seed, t.ipv4.to_string()])
    } else if let Some(h) = Handoff::from(f) {
        json!(["handoff", h.clipboard_ready, h.sequence, h.tag, hex(&h.encrypted)])
    } else if let Some(n) = NearbyInfo::from(f) {
        json!(["nearby", n.activity, n.status, n.data, hex(&n.tag)])
    } else {
        Value::Null
    }
}

/// JSON has no bytes and no other keys than text: every value says what it is
fn opack_json(v: &Opack) -> Value {
    match v {
        Opack::Null => Value::Null,
        Opack::Bool(b) => json!(["bool", b]),
        Opack::Int(n) => json!(["int", n]),
        Opack::Float(f) => json!(["float", format!("{:016x}", f.to_bits())]),
        Opack::Str(s) => json!(["str", s]),
        Opack::Data(d) => json!(["data", hex(d)]),
        Opack::Uuid(d) => json!(["uuid", hex(d)]),
        Opack::List(l) => json!(["list", l.iter().map(opack_json).collect::<Vec<_>>()]),
        Opack::Dict(d) => json!(["dict", d.iter().map(|(k, v)| json!([opack_json(k), opack_json(v)])).collect::<Vec<_>>()]),
    }
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn set_time(path: &Path, seconds: u64) {
    let file = if path.is_dir() { File::open(path) } else { File::options().write(true).open(path) };
    file.unwrap().set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(seconds))).unwrap();
}

/// All that is in a folder: its kind, and for files the contents and the date
fn tree(top: &Path, at: &Path, out: &mut Map<String, Value>) {
    for entry in fs::read_dir(at).unwrap() {
        let path = entry.unwrap().path();
        let name = path.strip_prefix(top).unwrap().to_str().unwrap().to_string();
        if path.is_dir() {
            out.insert(name, json!(["dir"]));
            tree(top, &path, out);
        } else {
            out.insert(name, json!(["file", hex(&fs::read(&path).unwrap()), seconds(path.metadata().unwrap().modified().unwrap())]));
        }
    }
}

/// What comes of an upload, however it is cut into pieces
fn unpacked(v: &Value) -> Result<Value> {
    let body = unhex(v["body"].as_str().unwrap()).unwrap();
    let mut answers = [1, 100, usize::MAX].map(|step| {
        let folder = TempDir::make().unwrap();
        for name in v["before"].as_array().unwrap() {
            let path = folder.path().join(name.as_str().unwrap());
            fs::write(&path, "was here").unwrap();
            set_time(&path, 1_500_000_000);
        }
        let wrappers = v["wrappers"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().into()).collect();
        let mut x = Extractor::new(folder.path(), v["encoding"].as_str().unwrap(), v["max"].as_u64().unwrap(), wrappers).unwrap();
        let mut run = || {
            for piece in body.chunks(step) {
                if x.feed(piece)? {
                    break;
                }
            }
            x.finish()
        };
        let top = folder.path().canonicalize().unwrap();
        let inside = |f: &PathBuf| f.strip_prefix(&top).or(f.strip_prefix(folder.path())).unwrap().to_str().unwrap().to_string();
        let (files, bytes) = match run() {
            Ok(files) => (json!(files.iter().map(inside).collect::<Vec<_>>()), x.extracted_bytes()),
            Err(_) => {
                x.abort();
                ("refused".into(), 0)
            }
        };
        let mut all = Map::new();
        tree(folder.path(), folder.path(), &mut all);
        json!({"files": files, "bytes": bytes, "tree": all})
    });
    assert!(answers[0] == answers[1] && answers[1] == answers[2], "it depends on the pieces: {answers:#?}");
    Ok(answers[0].take())
}

/// What goes out for some files and folders
fn packed(v: &Value) -> Result<Value> {
    let folder = TempDir::make()?;
    let made: Vec<(PathBuf, u64)> = v["made"].as_array().unwrap().iter().map(|m| (folder.path().join(m[0].as_str().unwrap()), m[1].as_u64().unwrap())).collect();
    for ((path, size), m) in made.iter().zip(v["made"].as_array().unwrap()) {
        if m[0].as_str().unwrap().ends_with('/') {
            fs::create_dir(path)?;
        } else {
            fs::write(path, (0..*size).map(|i| ((i * 7 + size) % 251) as u8).collect::<Vec<_>>())?;
        }
    }
    for (i, (path, _)) in made.iter().enumerate().rev() {
        set_time(path, 1_700_000_000 + i as u64);
    }
    let paths: Vec<PathBuf> = v["paths"].as_array().unwrap().iter().map(|p| folder.path().join(p.as_str().unwrap())).collect();
    let files = Bundle::from_paths(&paths)?;
    let (mut frames, mut archive) = (Frames::new(&files), Vec::new());
    while let Some((frame, n)) = frames.next_frame()? {
        assert_eq!(u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize, frame.len() - 4);
        assert_eq!(flate2::read::ZlibDecoder::new(&frame[4..]).read_to_end(&mut archive)?, n);
    }
    Ok(json!({"names": files.names(), "total": files.total(), "archive": hex(&archive)}))
}

fn call(op: &str, v: &Value) -> Result<Value> {
    let s = |key: &str| v[key].as_str().unwrap_or_default();
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    Ok(match op {
        "printable" => names::printable(s("text")).into(),
        "shown" => names::shown(s("text"), s("fallback"), v["limit"].as_u64().unwrap_or(63) as usize).into(),
        "clean_name" => names::clean_display_name(s("text"))?.into(),
        "dns_label" => names::dns_label(s("text")).into(),
        "device_key" => trust::device_key(s("sender_id"), s("cert"), s("name")).into(),
        // Read and written again
        "plist" => hex(&Plist::read(&unhex(s("data")).unwrap())?.to_binary()).into(),
        "qpack_encode" => {
            let all: Vec<(&str, &str)> = v["headers"].as_array().unwrap().iter().map(|h| (h[0].as_str().unwrap(), h[1].as_str().unwrap())).collect();
            hex(&h3::encode(&all)).into()
        }
        "qpack_decode" => json!(h3::decode(&unhex(s("data")).unwrap())?.0),
        "webloc" => String::from_utf8(plist::webloc(s("url"))?).unwrap().into(),
        "webloc_url" => plist::webloc_url(&unhex(s("data")).unwrap()).into(),
        "uti" => {
            let folder = TempDir::make()?;
            let file = folder.path().join(s("name"));
            std::fs::write(&file, "x")?;
            Bundle::from_paths(&[file])?.tops().next().unwrap().uti.into()
        }
        "packed" => packed(v)?,
        "unpacked" => unpacked(v)?,
        "wrappers" => {
            let mut dirs: Vec<String> = archive::ask_wrapper_dirs(&list("files")).into_iter().collect();
            dirs.sort();
            dirs.into()
        }
        "size_limit" => archive::ask_size_limit(&list("files")).into(),
        "dns_name" => hex(&dns::encode_name(s("name"))?).into(),
        "instance_label" => dns::instance_label(s("name")).into(),
        "escape" => json!([dns::escape_label(s("text")), dns::unescape_label(s("text"))]),
        "announcement" => hex(&service(&v["service"]).announcement(v["ttl"].as_u64().unwrap() as u32)?).into(),
        "query" => hex(&dns::query(s("name"), v["type"].as_u64().unwrap() as u16)?).into(),
        "dns_parse" => match dns::parse(&unhex(s("data")).unwrap()) {
            None => Value::Null,
            Some(p) => json!({"response": p.is_response, "questions": p.questions, "ptrs": p.ptrs, "srvs": p.srvs,
                              "txts": p.txts, "aaaas": p.aaaas, "as": p.a_records, "spelling": p.spelling}),
        },
        "contact_hash" => hex(&ble::contact_hash(s("text"))).into(),
        "wake" => {
            let ids = list("identifiers");
            hex(&Wake::new(&ids.iter().filter_map(Value::as_str).collect::<Vec<_>>()).advertisement()).into()
        }
        "target" => {
            let byte = |key: &str| v[key].as_u64().unwrap() as u8;
            hex(&AirPlayTarget { flags: byte("flags"), seed: byte("seed"), ipv4: s("ipv4").parse().unwrap() }.advertisement()).into()
        }
        "ble" => ble::advertised_frames(&unhex(s("data")).unwrap()).iter()
            .map(|f| json!([f.name(), hex(&f.body), decoded(f)])).collect(),
        #[cfg(target_os = "linux")]
        "heard" => bluez::advertisements(&unhex(s("packet")).unwrap()).into_iter().map(hex).collect(),
        // Packets with the time each comes at, as one responder sees them
        "mdns" => {
            let browse = list("browse");
            let browse: Vec<&str> = browse.iter().filter_map(Value::as_str).collect();
            let mut core = Core::new("lo", &browse, Duration::from_secs(15));
            let start = Instant::now();
            for ours in list("ours") {
                core.publish(service(&ours))?;
            }
            let mut out = Vec::new();
            for e in list("events") {
                let at = start + Duration::from_millis(e["at"].as_u64().unwrap());
                let from: SocketAddrV6 = e["from"].as_str().unwrap().parse().unwrap();
                let ticked = todo(core.tick(at), at);
                out.push(json!([ticked, todo(core.packet(&unhex(e["data"].as_str().unwrap()).unwrap(), from, at), at)]));
            }
            out.into()
        }
        "tlv_name" => json!([hex(&tlv::encode_name(s("name"))?), tlv::decode_name(&tlv::encode_name(s("name"))?)]),
        "tlv_read_name" => tlv::decode_name(&unhex(s("data")).unwrap()).into(),
        "tlvs" => hex(&tlv::share_services(s("instance"), s("host"), v["port"].as_u64().unwrap() as u16,
                                           v["flags"].as_u64().unwrap() as u32, v["quic"].as_str())?).into(),
        "tlv_peers" => {
            let at = Instant::now();
            todo(Todo { peers: tlv::peers(&link::parse_services(s("text")), "awdl0", at), ..Todo::default() }, at)["peers"].take()
        }
        "link_peers" => link::parse_peers(s("text")).into_iter().map(mac_text).collect(),
        "link_local" => {
            let ip = link::link_local(link::parse_mac(s("mac")).ok_or_else(|| Error::bad("not a MAC"))?);
            json!([ip, link::mac_of(ip).map(mac_text)])
        }
        "opack" => {
            let value = Opack::decode(&unhex(s("data")).unwrap())?;
            json!([opack_json(&value), hex(&value.encode())])
        }
        "tlv8" => {
            let items: Vec<(u8, Vec<u8>)> = list("items").iter().map(|i| (i[0].as_u64().unwrap() as u8, unhex(i[1].as_str().unwrap()).unwrap())).collect();
            hex(&opack::tlv8(&items.iter().map(|(t, d)| (*t, &d[..])).collect::<Vec<_>>())).into()
        }
        "tlv8_get" => opack::tlv8_get(&unhex(s("data")).unwrap(), v["tag"].as_u64().unwrap() as u8).map(|d| hex(&d)).into(),
        "derive" => hex(&crypto::derive(&unhex(s("secret")).unwrap(), &unhex(s("salt")).unwrap(), &unhex(s("info")).unwrap())).into(),
        "sign" => hex(&crypto::sign(&unhex(s("seed")).unwrap(), &unhex(s("data")).unwrap())?).into(),
        "pasteboard" => {
            let p = Pasteboard::read(&unhex(s("data")).unwrap())?;
            let kinds = |item: &Vec<awdl::companion::pasteboard::Kind>| item.iter().map(|k| {
                json!([k.uti, k.offset, k.size, k.preferred, k.file, hex(&k.uuid), p.part(item, &k.uti).map(hex)])
            }).collect::<Vec<_>>();
            json!([p.items.iter().map(kinds).collect::<Vec<_>>(), p.elsewhere, p.generation().map(|g| hex(&g))])
        }
        #[cfg(target_os = "linux")]
        "clip_code" => json!([pair::commitment(s("a")), pair::code_for(s("a"), s("b"), s("c"), s("d"))]),
        #[cfg(target_os = "linux")]
        "clip_name" => pair::clean_name(s("text")).into(),
        #[cfg(target_os = "linux")]
        "clip_cert" => pair::to_pem(&pair::check_cert(s("text"))?).into(),
        #[cfg(target_os = "linux")]
        "clip_paths" => json!([data::paths_of(s("text").as_bytes()), data::file_uri(Path::new(s("text")))]),
        #[cfg(target_os = "linux")]
        "clip_split" => copy::split_path(s("text")).into(),
        op => return Err(Error::bad(format!("no such question: {op}"))),
    })
}

/// In whatever order these are told
fn sorted(mut answer: Value) -> Value {
    for todo in answer.as_array_mut().into_iter().flatten().flat_map(|a| a.as_array_mut().unwrap()) {
        for key in ["gone", "peers", "services"] {
            todo[key].as_array_mut().unwrap().sort_by_key(Value::to_string);
        }
    }
    answer
}

#[test]
fn the_same_answers() {
    let mut asked = 0;
    for (number, line) in include_str!("answers.jsonl").lines().enumerate() {
        let entry: Value = serde_json::from_str(line).unwrap();
        let op = entry[0].as_str().unwrap();
        let mut got = match call(op, &entry[1]) {
            Ok(v) => json!({"ok": v}),
            Err(e) if e.to_string().starts_with("no such question") => continue, // not on this system
            Err(_) => json!({"no": true}),
        };
        let mut want = entry[2].clone();
        match op {
            "unpacked" => got = got["ok"].take(),
            "mdns" => (got, want) = (sorted(got["ok"].take()), sorted(want["ok"].take())),
            _ => {}
        }
        assert!(got == want, "line {}, {op}: {}\n said {got}\n not  {want}", number + 1, entry[1]);
        asked += 1;
    }
    assert!(asked > if cfg!(target_os = "linux") { 2600 } else { 2000 }, "{asked}");
}
