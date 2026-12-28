// SPDX-License-Identifier: GPL-2.0-only
//! What the engine wants from Bluetooth: hear who is waking up, and wake others. On a thread of its own, for
//! an adapter that is busy takes seconds to answer.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::Result;
use crate::ble::Nearby;
#[cfg(target_os = "linux")]
use crate::bluez as system;

#[cfg(windows)]
#[path = "bluetooth/windows.rs"]
mod system;

/// Ours among the advertisements that can run at the same time
const SLOT: u8 = 1;
/// How often to look if all of it still runs, and to try again what does not
const AGAIN: Duration = Duration::from_secs(5);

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
        let thread = thread::Builder::new().name("awdl-ble".into()).spawn(move || {
            let listen = || system::Listener::start(adapter, true, nearby.clone());
            run(&todo, AGAIN, listen, |data| system::Advertiser::start(adapter, SLOT, data));
        })?;
        Ok(Bluetooth { jobs: Some(jobs), thread: Some(thread) })
    }

    /// From now on. What cannot be done is tried again and again.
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

/// Something the radio does until this is dropped
trait Going: Sized {
    /// False: it ended by itself
    fn goes_on(&self) -> bool;
}

impl Going for system::Listener {
    fn goes_on(&self) -> bool {
        self.running()
    }
}

impl Going for system::Advertiser {
    fn goes_on(&self) -> bool {
        self.running()
    }
}

/// Said once, not with every try
fn started<T>(what: &str, result: Result<T>, failed: &mut bool) -> Option<T> {
    match result {
        Ok(it) => {
            *failed = false;
            Some(it)
        }
        Err(e) => {
            if !std::mem::replace(failed, true) {
                log::info!("Bluetooth, {what}: not possible now, I go on trying: {e}");
            }
            None
        }
    }
}

/// Keeps going what is wanted: an adapter can be busy or off at first, and restart later.
fn run<L: Going, A: Going>(todo: &Receiver<Want>, again: Duration, listen: impl Fn() -> Result<L>, advertise: impl Fn(&[u8]) -> Result<A>) {
    let (mut listener, mut sender) = (None::<L>, None::<(Vec<u8>, A)>);
    let (mut deaf, mut dumb) = (false, false);
    let mut want = Want::default();
    loop {
        let news = if want == Want::default() { todo.recv().map_err(|_| RecvTimeoutError::Disconnected) } else { todo.recv_timeout(again) };
        match news {
            Ok(new) => want = todo.try_iter().last().unwrap_or(new), // only the latest counts
            Err(RecvTimeoutError::Timeout) => {
                listener = listener.filter(L::goes_on);
                sender = sender.filter(|(_, a)| a.goes_on());
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if !want.listen {
            listener = None;
        } else if listener.is_none() {
            listener = started("listening", listen(), &mut deaf);
        }
        if sender.as_ref().map(|(data, _)| data) != want.advertise.as_ref() {
            drop(sender.take()); // first: the slot is the same
            sender = want.advertise.as_ref().and_then(|data| Some((data.clone(), started("advertising", advertise(data), &mut dumb)?)));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::Error;
    use crate::util::Lock;

    /// What the adapter does
    #[derive(Default)]
    struct Adapter {
        busy: bool,
        /// Goes up when it restarts, and what ran before is gone
        run: u32,
        on_air: Vec<Vec<u8>>,
        starts: usize,
    }

    struct Runs(Arc<Mutex<Adapter>>, u32, Vec<u8>);

    impl Going for Runs {
        fn goes_on(&self) -> bool {
            self.0.hold().run == self.1
        }
    }

    impl Drop for Runs {
        fn drop(&mut self) {
            self.0.hold().on_air.retain(|d| *d != self.2);
        }
    }

    fn start(adapter: &Arc<Mutex<Adapter>>, data: &[u8]) -> Result<Runs> {
        let mut a = adapter.hold();
        if a.busy {
            return Err(Error::bad("busy"));
        }
        a.starts += 1;
        a.on_air.push(data.into());
        Ok(Runs(adapter.clone(), a.run, data.into()))
    }

    #[test]
    fn it_keeps_going() {
        let adapter = Arc::<Mutex<Adapter>>::default();
        let on_air = |what: &[&[u8]]| {
            for _ in 0..1000 {
                let mut now = adapter.hold().on_air.clone();
                now.sort();
                if now == what {
                    return;
                }
                thread::sleep(Duration::from_millis(2));
            }
            panic!("{:?} instead of {what:?}", adapter.hold().on_air);
        };
        adapter.hold().busy = true;
        let (jobs, todo) = mpsc::channel();
        let (one, two) = (adapter.clone(), adapter.clone());
        let thread = thread::spawn(move || run(&todo, Duration::from_millis(5), || start(&one, b"ear"), |data| start(&two, data)));
        jobs.send(Want { listen: true, advertise: Some(b"wake".to_vec()) }).unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(adapter.hold().starts, 0);
        adapter.hold().busy = false;
        on_air(&[b"ear", b"wake"]);
        // It restarts
        {
            let mut a = adapter.hold();
            a.run += 1;
            a.on_air.clear();
        }
        on_air(&[b"ear", b"wake"]);
        // As long as all is well nothing is started again
        let starts = adapter.hold().starts;
        thread::sleep(Duration::from_millis(30));
        assert_eq!(adapter.hold().starts, starts);
        jobs.send(Want { listen: true, advertise: Some(b"other".to_vec()) }).unwrap();
        on_air(&[b"ear", b"other"]);
        jobs.send(Want::default()).unwrap();
        on_air(&[]);
        jobs.send(Want { listen: true, advertise: None }).unwrap();
        on_air(&[b"ear"]);
        drop(jobs);
        thread.join().unwrap();
        on_air(&[]);
    }
}
