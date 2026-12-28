// SPDX-License-Identifier: GPL-2.0-only
//! What is announced on an interface: nearby INTERFACE [SECONDS [NAME]]. With a name, announces a made-up
//! AirPlay service under it as well.

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use awdl::dns::{self, Service};
use awdl::link::Link;
use awdl::mdns::{Core, Listener, Mdns, ServiceRecord, SharePeer};

struct Print(Instant);

impl Listener for Print {
    fn peer(&self, p: &SharePeer) {
        println!("{:7.3} device   {} port {} flags {:#x}", self.0.elapsed().as_secs_f32(), p.instance_id, p.port, p.flags);
    }
    fn peer_gone(&self, id: &str) {
        println!("{:7.3} gone     {id}", self.0.elapsed().as_secs_f32());
    }
    fn service(&self, s: &ServiceRecord) {
        println!("{:7.3} service  {:?} {} port {} v6 {} v4 {}", self.0.elapsed().as_secs_f32(), s.instance, s.service_type, s.port,
                 s.ipv6.is_some(), s.ipv4.is_some());
    }
    fn source(&self, _: Ipv6Addr) {
        println!("{:7.3} a sender not heard before", self.0.elapsed().as_secs_f32());
    }
}

impl log::Log for Print {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        println!("{:7.3} {}", self.0.elapsed().as_secs_f32(), r.args());
    }
    fn flush(&self) {}
}

fn main() -> awdl::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let start = Instant::now();
    let _ = log::set_boxed_logger(Box::new(Print(start)));
    log::set_max_level(log::LevelFilter::Debug);
    let browse = [dns::AIRPLAY_SERVICE, dns::RAOP_SERVICE, dns::COMPANION_SERVICE];
    let on = Link::new(&args[0]).find().ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?;
    let mdns = Mdns::start(Core::new(&args[0], &browse, Duration::from_secs(15)), on.index, Arc::new(Print(start)))?;
    if let Some(name) = args.get(2) {
        mdns.publish(Service {
            service_type: dns::AIRPLAY_SERVICE.into(), instance: dns::escape_label(&dns::instance_label(name)),
            host: "nearby-test.local.".into(), ipv6: "fe80::1234".parse().unwrap(), ipv4: None, port: 7999,
            txt: Default::default(), quic: None,
        })?;
    }
    for service in [dns::SHARE_SERVICE, dns::ASQUIC_SERVICE].iter().chain(&browse) {
        mdns.ask(service);
    }
    std::thread::sleep(Duration::from_secs(args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5)));
    println!("{} devices", mdns.peers().len());
    let stop = Instant::now();
    drop(mdns);
    println!("stopped in {:.1} ms", stop.elapsed().as_secs_f64() * 1000.0);
    Ok(())
}
