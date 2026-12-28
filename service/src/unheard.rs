// SPDX-License-Identifier: GPL-2.0-only
//! Do the devices nearby hear us? It happened that phones ignored us for 40 minutes while we heard them well,
//! and nothing on our side was wrong. But their questions tell: whoever asks who takes files names those it knows
//! already, and we were not among them.
//!
//! `Unheard` decides, without a clock of its own. The cures harm nobody: our services leave AWDL's own frames for a
//! while, and mDNS, connections and transfers go on. AWDL is not turned off and on for this. A phone at the edge
//! of the range does not hear us either, which looks the same from here; we would vanish for half a minute again
//! and again for its sake.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

/// Questions without us before it counts
const ENOUGH: u32 = 3;
/// What comes closer together than this is one question
const SAME: Duration = Duration::from_millis(500);
/// A first question cannot name us: that device may have been asleep. One of them has to come this soon after
/// another, which we have answered.
const SOON: Duration = Duration::from_secs(10);
/// Questions further apart have nothing to do with each other
const FORGET: Duration = Duration::from_secs(300);
/// After a short cure that did not help comes a long one. Later than this it is a new case.
const SAME_CASE: Duration = Duration::from_secs(600);
/// After a long one: until the next cure for the same device. It doubles each time, up to the second value.
const PAUSE: (Duration, Duration) = (Duration::from_secs(300), Duration::from_secs(3600));
/// Anyone can make up addresses
const MAX_ASKERS: usize = 256;

/// How long our services stay out of AWDL's frames
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cure {
    /// As long as at the start of a session
    Short,
    /// Until the driver has begun a new session without them, as it does after the next Wi-Fi scan. That is what
    /// turning AWDL off and on does, but nothing is interrupted.
    Long,
}

struct Asker {
    missed: u32,
    last: Instant,
    /// It asked again after we had answered
    answered: bool,
}

/// The last cure for the sake of a device
struct Case {
    cure: Cure,
    at: Instant,
    /// Long ones so far
    long: u32,
}

impl Case {
    /// From a long one until the next cure
    fn pause(&self) -> Duration {
        PAUSE.0.saturating_mul(1 << self.long.saturating_sub(1).min(16)).min(PAUSE.1)
    }
}

#[derive(Default)]
pub struct Unheard {
    askers: HashMap<Ipv6Addr, Asker>,
    /// Each device has its own. If they shared one, a device that hears us well would end the pauses of one at
    /// the edge of the range, and that one would keep the cure from a device that needs it.
    cases: HashMap<Ipv6Addr, Case>,
}

impl Unheard {
    /// This device knows others who take files, but not us.
    pub fn missed(&mut self, device: Ipv6Addr, now: Instant) -> Option<Cure> {
        if self.askers.len() >= MAX_ASKERS && !self.askers.contains_key(&device) {
            self.askers.clear();
        }
        let a = self.askers.entry(device).or_insert(Asker { missed: 0, last: now, answered: false });
        let since = now.saturating_duration_since(a.last);
        if since > FORGET {
            (a.missed, a.answered) = (0, false);
        } else if a.missed > 0 {
            if since < SAME {
                return None;
            }
            a.answered |= since <= SOON;
        }
        a.missed += 1;
        a.last = now;
        if a.missed < ENOUGH || !a.answered {
            return None;
        }
        self.askers.clear();
        if self.cases.len() >= MAX_ASKERS && !self.cases.contains_key(&device) {
            self.cases.clear();
        }
        let last = self.cases.get(&device).map(|c| (c, now.saturating_duration_since(c.at)));
        let cure = match last {
            Some((c, ago)) if c.cure == Cure::Long && ago < c.pause() => return None,
            Some((c, ago)) if c.cure == Cure::Short && ago < SAME_CASE => Cure::Long,
            _ => Cure::Short,
        };
        let long = last.map_or(0, |(c, _)| c.long) + u32::from(cure == Cure::Long);
        self.cases.insert(device, Case { cure, at: now, long });
        Some(cure)
    }

    /// This one hears us: it named us, or has connected. If there was a cure for its sake: how long ago.
    pub fn heard(&mut self, device: Ipv6Addr, now: Instant) -> Option<Duration> {
        self.askers.remove(&device);
        let case = self.cases.remove(&device)?;
        Some(now.saturating_duration_since(case.at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::SessionWatch;

    const PHONE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const OTHER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    /// What comes out of questions without us at these times, in seconds
    fn asked(u: &mut Unheard, start: Instant, times: &[f64]) -> Vec<Option<Cure>> {
        times.iter().map(|t| u.missed(PHONE, start + Duration::from_secs_f64(*t))).collect()
    }

    #[test]
    fn the_phone_that_did_not_hear_us() {
        // As it asked on 2026-12-28, a few minutes before AWDL was turned off and on by hand
        let mut u = Unheard::default();
        assert_eq!(asked(&mut u, Instant::now(), &[0.0, 31.461, 32.534]), [None, None, Some(Cure::Short)]);
    }

    #[test]
    fn a_phone_that_hears_us() {
        let (mut u, start) = (Unheard::default(), Instant::now());
        // It opens its list again and again. The first question never names us, the next one does.
        for t in (0..3000).step_by(30) {
            let at = start + Duration::from_secs(t);
            assert_eq!(u.missed(PHONE, at), None);
            u.heard(PHONE, at + Duration::from_secs(1));
        }
        // Only first ones: it may have slept each time. The same one twice is no second one.
        assert!(asked(&mut u, start, &[4000.0, 4030.0, 4060.0, 4060.1, 4090.0]).iter().all(Option::is_none));
        // Far apart
        assert!(asked(&mut u, start, &[5000.0, 5001.0, 5400.0, 5401.0]).iter().all(Option::is_none));
    }

    #[test]
    fn one_cure_after_the_other() {
        let (mut u, start) = (Unheard::default(), Instant::now());
        let at = |s: u64| start + Duration::from_secs(s);
        // A device that never hears us, for four hours
        let cures: Vec<(u64, Cure)> = (0..4 * 3600).step_by(2).filter_map(|t| Some((t, u.missed(PHONE, at(t))?))).collect();
        let long: Vec<u64> = cures.iter().filter(|c| c.1 == Cure::Long).map(|c| c.0).collect();
        assert_eq!(cures[0], (4, Cure::Short));
        assert_eq!(cures.len(), 2 * long.len());
        let pauses: Vec<u64> = long.windows(2).map(|w| (w[1] - w[0]) / 60).collect();
        assert_eq!(pauses[..4], [5, 10, 20, 40]);
        assert!(pauses[4..].iter().all(|p| *p == 60), "{pauses:?}");

        // Another one hears us: that changes nothing for this one
        let last = *long.last().unwrap();
        assert_eq!(u.heard(OTHER, at(last + 100)), None);
        assert!(asked(&mut u, at(last + 1800), &[0.0, 1.0, 2.0]).iter().all(Option::is_none));
        // And if another one does not hear us, it does not have to wait
        let other: Vec<_> = (0..3).map(|t| u.missed(OTHER, at(last + 1900 + t))).collect();
        assert_eq!(other, [None, None, Some(Cure::Short)]);
        assert_eq!(asked(&mut u, at(last + 3600), &[0.0, 1.0, 2.0])[2], Some(Cure::Short));
        // Then it does
        assert_eq!(u.heard(PHONE, at(last + 3610)), Some(Duration::from_secs(8)));
        assert_eq!(u.heard(PHONE, at(last + 3611)), None);
        assert_eq!(asked(&mut u, at(last + 3620), &[0.0, 1.0, 2.0])[2], Some(Cure::Short));
    }

    /// Four hours with one device that hears us well and one at the edge of the range that never does. Both ask
    /// every ten seconds, and there is a scan every five minutes.
    #[test]
    fn one_at_the_edge_and_one_that_hears_us() {
        let (start, s) = (Instant::now(), Duration::from_secs);
        let (mut u, mut w) = (Unheard::default(), SessionWatch::new(s(20), Some(0), s(0)));
        let (mut out, mut cures) = (0, 0);
        for t in 0..4 * 3600 {
            let now = start + s(t);
            w.look(Some(t / 303), s(0), now);
            if t % 10 == 0 {
                u.heard(OTHER, now);
            }
            if t % 10 == 5 && !w.is_out() && let Some(cure) = u.missed(PHONE, now) {
                cures += 1;
                w.cure(cure == Cure::Long, now);
            }
            out += u32::from(w.is_out());
        }
        // The scans alone make it 940 s
        assert!(out < 3600 && cures <= 14, "out for {out} s of 14400, {cures} cures");
    }

    #[test]
    fn made_up_addresses() {
        let (mut u, start) = (Unheard::default(), Instant::now());
        for i in 0..2000 {
            for t in 0..3 {
                u.missed(Ipv6Addr::from(i), start + Duration::from_secs(t));
            }
        }
        assert!(u.askers.len() <= MAX_ASKERS && u.cases.len() <= MAX_ASKERS);
    }
}
