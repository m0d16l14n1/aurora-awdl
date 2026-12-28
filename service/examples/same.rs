// SPDX-License-Identifier: GPL-2.0-only
//! For the tests: one call per line of JSON on standard input, one answer per line. tests/test_same.py
//! asks this and the Python version the same things.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use std::net::SocketAddrV6;
use std::time::{Duration, Instant};

use awdl::archive::{self, Bundle, Extractor, Frames};
use awdl::ble::{self, AirPlayTarget, Frame, Handoff, NearbyInfo, Wake};
#[cfg(target_os = "linux")]
use awdl::bluez;
#[cfg(target_os = "linux")]
use awdl::clip::{copy, data, pair};
use awdl::companion::{crypto, identity::Identity, opack::{self, Value as Opack}, pasteboard::Pasteboard, session::Session};
use awdl::dns::{self, Service};
use awdl::h3;
use awdl::link::{self, mac_text};
use awdl::mdns::{Core, Todo};
use awdl::plist::{self, Plist};
use awdl::util::{hex, unhex};
use awdl::{Error, Result, names, tlv, trust};
use serde_json::{Value, json};

fn paths(v: &Value) -> Vec<PathBuf> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect()
}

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

fn call(v: &Value) -> Result<Value> {
    let s = |key: &str| v[key].as_str().unwrap_or_default();
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    Ok(match s("op") {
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
        "uti" => Bundle::from_paths(&[s("path")])?.tops().next().unwrap().uti.into(),
        "share_names" => Bundle::from_paths(&paths(&v["paths"]))?.names().into(),
        "total" => Bundle::from_paths(&paths(&v["paths"]))?.total().into(),
        "wrappers" => {
            let mut dirs: Vec<String> = archive::ask_wrapper_dirs(&list("files")).into_iter().collect();
            dirs.sort();
            dirs.into()
        }
        "size_limit" => archive::ask_size_limit(&list("files")).into(),
        "pack" => {
            let files = Bundle::from_paths(&paths(&v["paths"]))?;
            let mut frames = Frames::new(&files);
            let mut out = std::fs::File::create(s("to"))?;
            let mut raw = 0;
            while let Some((frame, n)) = frames.next_frame()? {
                out.write_all(frame)?;
                raw += n;
            }
            raw.into()
        }
        "unpack" => {
            let body = match v["body"].as_str() {
                Some(b) => unhex(b).ok_or_else(|| Error::bad("not hex"))?,
                None => std::fs::read(s("from"))?,
            };
            let wrappers = list("wrappers").iter().filter_map(|w| Some(w.as_str()?.to_string())).collect();
            let max = v["max"].as_u64().unwrap_or(archive::MAX_EXTRACT);
            let mut x = Extractor::new(Path::new(s("to")), s("encoding"), max, wrappers)?;
            let step = v["step"].as_u64().unwrap_or(1 << 20) as usize;
            let mut whole = false; // before the end of the body was known
            let mut run = || {
                for piece in body.chunks(step.max(1)) {
                    whole = x.feed(piece)?;
                    if whole {
                        break;
                    }
                }
                x.finish()
            };
            let files = run();
            match files {
                Ok(files) => json!({"files": files, "bytes": x.extracted_bytes(), "wire": x.wire_bytes, "whole": whole}),
                Err(e) => {
                    x.abort();
                    return Err(e);
                }
            }
        }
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
        "identity" => {
            let me = Identity::load(Path::new(s("path")))?;
            json!([hex(&me.seed), hex(&me.public), me.ids_id, me.device_id()])
        }
        "pasteboard" => {
            let p = Pasteboard::read(&unhex(s("data")).unwrap())?;
            let kinds = |item: &Vec<awdl::companion::pasteboard::Kind>| item.iter().map(|k| {
                json!([k.uti, k.offset, k.size, k.preferred, k.file, hex(&k.uuid), p.part(item, &k.uti).map(hex)])
            }).collect::<Vec<_>>();
            json!([p.items.iter().map(kinds).collect::<Vec<_>>(), p.elsewhere, p.generation().map(|g| hex(&g))])
        }
        "companion" => {
            let me = Identity { seed: vec![0x11; 32], public: vec![0xab; 32], ids_id: "IDS-TEST".into(), others: Vec::new() };
            let stop = Default::default();
            let port = v["port"].as_u64().unwrap() as u16;
            let run = || -> std::result::Result<Value, awdl::companion::session::Fault> {
                let mut session = Session::open(([127, 0, 0, 1], port).into(), &me, "here", &stop)?;
                let mut got = Vec::new();
                for _ in 0..v["times"].as_u64().unwrap() {
                    got.push(session.clipboard()?.map(|d| hex(&d)));
                }
                Ok(json!({"got": got, "name": session.peer_name}))
            };
            run().unwrap_or_else(|e| json!({"fault": e.to_string(), "refused": matches!(e, awdl::companion::session::Fault::Refused(_))}))
        }
        #[cfg(target_os = "linux")]
        "clip_code" => json!([pair::commitment(s("a")), pair::code_for(s("a"), s("b"), s("c"), s("d"))]),
        #[cfg(target_os = "linux")]
        "clip_name" => pair::clean_name(s("text")).into(),
        #[cfg(target_os = "linux")]
        "clip_cert" => pair::to_pem(&pair::check_cert(s("text"))?).into(),
        #[cfg(target_os = "linux")]
        "clip_devices" => {
            let known = pair::Devices::new(Path::new(s("path")));
            if v["add"].is_string() {
                known.add(&pair::check_cert(s("add"))?, s("name"), "mac")?;
            }
            known.all().into_iter().map(|d| json!([d.id, d.name, d.kind])).collect()
        }
        #[cfg(target_os = "linux")]
        "clip_paths" => json!([data::paths_of(s("text").as_bytes()), data::file_uri(Path::new(s("text")))]),
        #[cfg(target_os = "linux")]
        "clip_split" => copy::split_path(s("text")).into(),
        #[cfg(target_os = "linux")]
        "clip_list" => copy::list_inside(Path::new(s("path")))?.iter().map(copy::Item::to_json).collect(),
        "random" => hex(&awdl::util::random::<16>()).into(),
        op => return Err(Error::bad(format!("no such call: {op}"))),
    })
}

fn main() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines().map_while(std::result::Result::ok) {
        let answer = match serde_json::from_str(&line).map_err(|e| Error::bad(e.to_string())).and_then(|v| call(&v)) {
            Ok(v) => json!({"ok": v}),
            Err(e) => json!({"error": e.to_string()}),
        };
        let _ = writeln!(out, "{answer}");
        let _ = out.flush();
    }
}
