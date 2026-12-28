// SPDX-License-Identifier: GPL-2.0-only
//! On the bus, run by systemd.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::channel;

use awdl::bus::Bus;
use awdl::link::Link;
use awdl::service::Service;
use awdl::{Error, Result, logger, user};

const STATE_DIR: &str = "/var/lib/aurora-awdl";

pub const HELP: &str = "
      --session-bus      Take our name on the session bus (tests)
      --no-polkit        Do not ask polkit: only root and --allow-user may call
      --allow-user USER  This one may use AWDL without polkit being asked; can be given again
";

#[derive(Default)]
pub struct Setup {
    session: bool,
    no_polkit: bool,
    allowed: Vec<u32>,
}

impl Setup {
    /// Is it one of ours?
    pub fn take(&mut self, name: &str, value: &mut dyn FnMut() -> Result<String, String>) -> Result<bool, String> {
        match name {
            "--session-bus" => self.session = true,
            "--no-polkit" => self.no_polkit = true,
            "--allow-user" => {
                let user = value()?;
                self.allowed.push(user::uid(&user).ok_or(format!("There is no user {user}"))?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// We are also the child process that puts files into somebody's Downloads.
pub fn other_job(args: &[String]) -> Option<ExitCode> {
    (args.first()? == user::MOVE).then(|| match user::move_as_user(&args[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    })
}

/// The name in the settings of the desktop, else the one on the network
pub fn computer_name() -> String {
    let pretty = std::fs::read_to_string("/etc/machine-info").ok().and_then(|text| {
        let set = text.lines().find_map(|l| l.strip_prefix("PRETTY_HOSTNAME="))?.trim().trim_matches(['"', '\'']).to_string();
        (!set.is_empty()).then_some(set)
    });
    let host = || std::fs::read_to_string("/proc/sys/kernel/hostname").map(|h| h.trim().to_string()).unwrap_or_default();
    pretty.unwrap_or_else(host)
}

pub fn run(setup: super::Setup) -> ExitCode {
    logger::start(setup.verbose, None);
    match serve(setup) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn serve(setup: super::Setup) -> Result<()> {
    let (end, ended) = channel();
    let ask = end.clone();
    on_signal(move || drop(ask.send(Ok(()))))?;
    many_files();
    let bus = Bus::connect(setup.system.session)?;
    let dir = setup.state_dir.clone().unwrap_or_else(|| PathBuf::from(STATE_DIR));
    let service = Arc::new(Service::new(Link::new(&setup.interface), setup.options(), &dir, bus.tell())?);
    let lost = move || drop(end.send(Err(Error::bad("The bus is gone"))));
    bus.serve(service.clone(), !setup.system.no_polkit, setup.system.allowed, lost)?;
    service.begin();
    let why = ended.recv().unwrap_or(Ok(()));
    service.engine.shutdown();
    why
}

/// Before there are other threads: each gets the mask of the one that starts it.
fn on_signal(then: impl FnOnce() + Send + 'static) -> Result<()> {
    // SAFETY: the set is made by sigemptyset, and lives until after the calls
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    std::thread::Builder::new().name("awdl-signals".into()).spawn(move || {
        let mut signal = 0;
        // SAFETY: as above
        while unsafe { libc::sigwait(&set, &mut signal) } != 0 {}
        then();
    })?;
    Ok(())
}

/// Each file to send is open while it waits.
fn many_files() {
    // SAFETY: the pointers lead to an rlimit
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}
