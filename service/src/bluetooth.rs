// SPDX-License-Identifier: GPL-2.0-only
//! What the engine wants from Bluetooth: hear who is waking up, and wake others. On a thread of its own, for
//! an adapter that is busy takes seconds to answer.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use crate::Result;
use crate::ble::Nearby;
#[cfg(target_os = "linux")]
use crate::bluez as system;

#[cfg(windows)]
#[path = "bluetooth/windows.rs"]
mod system;

/// Ours among the advertisements that can run at the same time
const SLOT: u8 = 1;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Want {
    pub listen: bool,
    /// The advertisement to send over and over
    pub advertise: Option<Vec<u8>>,
}

/// Until it is dropped
pub struct Bluetooth {
    jobs: Option<Sender<Want>>,
    thread: Option<JoinHandle<()>>,
}

impl Bluetooth {
    pub fn start(adapter: u16, nearby: Arc<dyn Nearby>) -> Result<Self> {
        let (jobs, todo) = mpsc::channel();
        let thread = thread::Builder::new().name("awdl-ble".into()).spawn(move || run(adapter, &nearby, &todo))?;
        Ok(Bluetooth { jobs: Some(jobs), thread: Some(thread) })
    }

    /// From now on. What could not be done is tried again with the next call.
    pub fn want(&self, want: Want) {
        if let Some(jobs) = &self.jobs {
            let _ = jobs.send(want);
        }
    }
}

impl Drop for Bluetooth {
    fn drop(&mut self) {
        self.jobs = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(adapter: u16, nearby: &Arc<dyn Nearby>, todo: &Receiver<Want>) {
    let mut listener = None;
    let mut sender: Option<(Vec<u8>, system::Advertiser)> = None;
    while let Ok(want) = todo.recv() {
        let want = todo.try_iter().last().unwrap_or(want); // only the latest counts
        if !want.listen {
            listener = None;
        } else if listener.is_none() {
            listener = system::Listener::start(adapter, true, nearby.clone()).map_err(|e| log::debug!("Bluetooth: {e}")).ok();
        }
        if sender.as_ref().map(|(data, _)| data) != want.advertise.as_ref() {
            drop(sender.take()); // first: the slot is the same
            sender = want.advertise.and_then(|data| match system::Advertiser::start(adapter, SLOT, &data) {
                Ok(advertiser) => Some((data, advertiser)),
                Err(e) => {
                    log::debug!("Bluetooth: {e}");
                    None
                }
            });
        }
    }
}
