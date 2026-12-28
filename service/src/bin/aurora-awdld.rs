// SPDX-License-Identifier: GPL-2.0-only
//! The background service: receives, sends and looks for devices, for whoever sits at this computer.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use awdl::engine::Options;
use awdl::link::INTERFACE;

#[cfg_attr(windows, path = "aurora-awdld/windows.rs")]
#[cfg_attr(target_os = "linux", path = "aurora-awdld/linux.rs")]
mod system;

const HELP: &str = "\
aurora-awdld: AWDL file sharing in the background

  -i, --interface NAME   The AWDL interface (awdl0)
      --name NAME        What others see (the name of this computer)
      --model MODEL      What kind of computer others see (MacBookAir)
      --port PORT        For HTTPS, and for HTTP/3 if that number is free (8770)
      --quic-port PORT   Another one for HTTP/3
      --no-quic          No HTTP/3
      --no-ble           No Bluetooth: others are not woken up, and do not wake us
      --no-neighbors     No permanent neighbour entries
      --quiet-start SEC  How long a new session has nothing in it at first (20)
      --state-dir DIR    Where settings, keys and files on their way are
  -v, --verbose          Say more in the log
  -V, --version          Which version this is
";

pub struct Setup {
    interface: String,
    name: Option<String>,
    model: String,
    port: u16,
    quic: bool,
    quic_port: u16,
    ble: bool,
    neighbors: bool,
    quiet_start: Duration,
    state_dir: Option<PathBuf>,
    verbose: bool,
    system: system::Setup,
}

impl Setup {
    /// None if only the help or the version was wanted
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Setup>, String> {
        let mut to = Setup {
            interface: INTERFACE.into(), name: None, model: "MacBookAir".into(), port: 8770, quic: true, quic_port: 0, ble: true, neighbors: true,
            quiet_start: Duration::from_secs(20), state_dir: None, verbose: false, system: Default::default(),
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let (name, given) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (&*arg, None),
            };
            let has_value = given.is_some();
            let mut value = || given.clone().or_else(|| args.next()).ok_or_else(|| format!("{name} needs a value"));
            let number = |text: String| text.parse::<u16>().map_err(|_| format!("{name}: {text} is no port"));
            match name {
                "-i" | "--interface" => to.interface = value()?,
                "--name" => to.name = Some(value()?),
                "--model" => to.model = value()?,
                "--port" => to.port = number(value()?)?,
                "--quic-port" => to.quic_port = number(value()?)?,
                "--quiet-start" => {
                    let text = value()?;
                    to.quiet_start = text.parse().ok().and_then(|s| Duration::try_from_secs_f64(s).ok()).ok_or(format!("{name}: {text} is no time"))?;
                }
                "--state-dir" => to.state_dir = Some(value()?.into()),
                "-h" | "--help" if !has_value => {
                    print!("{HELP}{}", system::HELP);
                    return Ok(None);
                }
                "-V" | "--version" if !has_value => {
                    println!("aurora-awdld {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                _ if to.system.take(name, &mut value)? => {}
                _ if has_value => return Err(format!("There is no option {name} that takes a value")),
                "-v" | "--verbose" => to.verbose = true,
                "--no-quic" => to.quic = false,
                "--no-ble" => to.ble = false,
                "--no-neighbors" => to.neighbors = false,
                _ => return Err(format!("There is no option {name}")),
            }
        }
        Ok(Some(to))
    }

    fn options(&self) -> Options {
        Options {
            name: self.name.clone().unwrap_or_else(system::computer_name), model: self.model.clone(), port: self.port, quic: self.quic,
            quic_port: self.quic_port, quiet_start: self.quiet_start, bluetooth: self.ble.then_some(0), neighbors: self.neighbors,
            staging: PathBuf::new(), certificate: None, known: None, deliver: None, room: None, times: Default::default(), // the service says where
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(done) = system::other_job(&args) {
        return done;
    }
    match Setup::parse(args) {
        Ok(Some(setup)) => {
            awdl::serve::give_memory_back();
            system::run(setup)
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aurora-awdld: {e}. --help says what there is.");
            ExitCode::from(2)
        }
    }
}
