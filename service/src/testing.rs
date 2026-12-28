// SPDX-License-Identifier: GPL-2.0-only
//! What several tests need.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use crate::program::on_path;
use crate::util::TempDir;

/// A bus of our own, that starts nothing by itself
pub struct Bus(Child, String, #[expect(dead_code, reason = "it is there for as long as the bus")] TempDir);

impl Bus {
    /// None: there is no dbus-daemon
    pub fn start() -> Option<Bus> {
        let folder = TempDir::new();
        let conf = folder.path().join("bus.conf");
        std::fs::write(&conf, format!(r#"<busconfig><type>session</type><listen>unix:dir={}</listen><policy context="default"><allow send_destination="*"
            eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>"#, folder.path().display())).unwrap();
        let mut child = Command::new(on_path("dbus-daemon")?).arg("--config-file").arg(conf).args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped()).spawn().unwrap();
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut address).unwrap();
        Some(Bus(child, address.trim().into(), folder))
    }

    pub fn address(&self) -> &str {
        &self.1
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
