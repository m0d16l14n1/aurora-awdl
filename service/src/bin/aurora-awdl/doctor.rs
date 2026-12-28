// SPDX-License-Identifier: GPL-2.0-only
//! Looks at everything AWDL needs and says what to do about what is missing. It changes nothing, sends
//! nothing and needs no rights; with them it sees more.

use awdl::link::Link;
use awdl_ui_core::client::{Client, Stop};
use serde_json::{Value, json};

use crate::share::word;
use crate::system;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Ok,
    Warn,
    Bad,
}

#[derive(Debug, PartialEq)]
pub struct Finding {
    pub state: State,
    pub what: String,
    /// What to do about it
    pub hint: String,
}

pub fn ok(what: impl Into<String>) -> Finding {
    Finding { state: State::Ok, what: what.into(), hint: String::new() }
}

pub fn warn(what: impl Into<String>, hint: impl Into<String>) -> Finding {
    Finding { state: State::Warn, what: what.into(), hint: hint.into() }
}

pub fn bad(what: impl Into<String>, hint: impl Into<String>) -> Finding {
    Finding { state: State::Bad, what: what.into(), hint: hint.into() }
}

fn interface(link: &Link) -> Vec<Finding> {
    let (name, now) = (link.name(), link.state());
    if now.index == 0 {
        let (why, hint) = link.why_not();
        return vec![if link.present() { ok("The Wi-Fi driver has AWDL") } else { bad(why, hint) }];
    }
    let mut out = vec![ok(format!("The interface {name} is there ({})", if now.up { "up" } else { "down" }))];
    if now.up && !now.carrier {
        out.push(bad(format!("{name} is up, but the Wi-Fi driver did not start AWDL on it"), system::DRIVER_HINT));
    }
    out
}

/// `state` is what the service says; `allowed` whether it takes orders from us
fn service(state: &Value, allowed: Result<(), String>) -> Vec<Finding> {
    let detail = |or: &str| Some(word(state, "detail")).filter(|d| !d.is_empty()).unwrap_or(or).to_string();
    let mut out = Vec::new();
    if state["enabled"] == true {
        out.push(ok(format!("AWDL is on, as “{}”", word(state, "name"))));
        if state["receiving"] != true {
            out.push(warn("Receiving is off: others do not see this computer", "Choose “Everyone for 10 Minutes” in the AWDL window or its icon’s menu"));
        }
    } else {
        out.push(match word(state, "status") {
            "error" => bad(detail("AWDL did not start"), system::LOG_HINT),
            "starting" => warn(detail("AWDL is starting"), ""),
            // Why there is none was said about the interface
            "unavailable" => ok("The AWDL service is running, and starts AWDL once there is an interface"),
            _ => warn("AWDL is turned off", "aurora-awdl on"),
        });
    }
    if let Err(why) = allowed {
        out.push(not_allowed(&why));
    }
    out
}

fn not_allowed(why: &str) -> Finding {
    bad(format!("This session may not use the service: {why}"), system::RIGHTS_HINT)
}

pub fn examine(link: &Link, client: Result<Client, Stop>) -> Vec<Finding> {
    let mut out = interface(link);
    match client {
        Ok(mut c) => {
            let allowed = match c.call("GetPeers", json!([])) {
                Err(Stop::Problem(why) | Stop::NotAllowed(why)) => Err(why),
                _ => Ok(()),
            };
            out.extend(service(&c.state, allowed));
        }
        Err(Stop::NotAllowed(_)) => out.push(not_allowed("it takes no orders from here")),
        Err(_) => out.push(system::no_service(link)),
    }
    out.extend(system::others(link));
    out
}

pub fn report(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        let mark = match f.state {
            State::Ok => "✓",
            State::Warn => "!",
            State::Bad => "✗",
        };
        out += &format!("{mark} {}\n", f.what);
        if f.state != State::Ok {
            f.hint.lines().for_each(|line| out += &format!("    {line}\n"));
        }
    }
    let what = match findings.iter().filter(|f| f.state == State::Bad).count() {
        0 => "Nothing is".into(),
        1 => "1 thing".into(),
        n => format!("{n} things"),
    };
    format!("{out}\n{what} in the way of AWDL.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_it_says() {
        assert_eq!(report(&[ok("Fine"), warn("Hm", "Do this\nand that"), bad("No", "")]),
                   "✓ Fine\n! Hm\n    Do this\n    and that\n✗ No\n\n1 thing in the way of AWDL.");
        assert_eq!(report(&[ok("Fine")]), "✓ Fine\n\nNothing is in the way of AWDL.");
        assert!(report(&[bad("a", ""), bad("b", "")]).ends_with("\n2 things in the way of AWDL."));
    }

    #[test]
    fn the_service() {
        let states = |state: Value, allowed| service(&state, allowed).iter().map(|f| f.state).collect::<Vec<_>>();
        assert_eq!(states(json!({"enabled": true, "name": "Air", "receiving": true}), Ok(())), [State::Ok]);
        assert_eq!(states(json!({"enabled": true, "name": "Air", "receiving": false}), Ok(())), [State::Ok, State::Warn]);
        assert_eq!(states(json!({"enabled": false, "status": "off"}), Ok(())), [State::Warn]);
        assert_eq!(states(json!({"enabled": false, "status": "starting"}), Err("no".into())), [State::Warn, State::Bad]);
        assert_eq!(states(json!({"enabled": false, "status": "unavailable", "detail": "No driver"}), Ok(())), [State::Ok]);
        let broken = service(&json!({"enabled": false, "status": "error", "detail": "No radio"}), Ok(()));
        assert_eq!((broken[0].state, &*broken[0].what), (State::Bad, "No radio"));
    }
}
