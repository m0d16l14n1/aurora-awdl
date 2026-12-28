// SPDX-License-Identifier: GPL-2.0-only
//! Bluetooth on Windows. The system chooses the adapter. It stops both searching and advertising when Bluetooth
//! is switched off, and does not go on by itself when it is back; so somebody has to keep them going.

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus as Sending, BluetoothLEAdvertisementReceivedEventArgs,
    BluetoothLEAdvertisementWatcher, BluetoothLEManufacturerData,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter};

use crate::ble::{self, Ear, Nearby};
use crate::util::Lock;
use crate::{Error, Result};

const RETRY: Duration = Duration::from_secs(5);

type Done = windows::core::Result<()>;

fn told(e: windows::core::Error) -> Error {
    Error::bad(e.message())
}

/// Starts something, again whenever it has stopped by itself, and stops it when this is dropped
struct Going {
    /// True: end. False: it has stopped.
    news: Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl Going {
    /// `news` gets false when it has stopped
    fn new(what: &'static str, news: (Sender<bool>, mpsc::Receiver<bool>), start: impl Fn() -> Done + Send + 'static, stop: impl Fn() -> Done + Send + 'static) -> Result<Going> {
        let (news, heard) = news;
        let thread = thread::Builder::new().name("awdl-winble".into()).spawn(move || {
            let mut said = false;
            loop {
                match start() {
                    Ok(()) if heard.recv() == Ok(false) => {}
                    Ok(()) => break,
                    Err(e) => log::debug!("Bluetooth, {what}: {e}"),
                }
                if !said {
                    log::info!("Bluetooth, {what}: not possible now, I go on trying");
                    said = true;
                }
                match heard.recv_timeout(RETRY) {
                    Ok(false) | Err(RecvTimeoutError::Timeout) => {}
                    _ => return,
                }
            }
            if let Err(e) = stop() {
                log::debug!("Bluetooth, {what}: {e}");
            }
        })?;
        Ok(Going { news, thread: Some(thread) })
    }
}

impl Drop for Going {
    fn drop(&mut self) {
        let _ = self.news.send(true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct Listener(#[allow(dead_code, reason = "it listens until it is dropped")] Going);

impl Listener {
    pub fn start(_adapter: u16, _search: bool, nearby: Arc<dyn Nearby>) -> Result<Listener> {
        let watcher = BluetoothLEAdvertisementWatcher::new().map_err(told)?;
        let news = mpsc::channel();
        let ear = Mutex::new(Ear::new(nearby));
        watcher.Received(&TypedEventHandler::new(move |_, args: windows::core::Ref<BluetoothLEAdvertisementReceivedEventArgs>| {
            let frames = heard(args.ok()?)?;
            if !frames.is_empty() {
                ear.hold().heard(&frames);
            }
            Ok(())
        })).map_err(told)?;
        let stopped = news.0.clone();
        watcher.Stopped(&TypedEventHandler::new(move |_, _| {
            let _ = stopped.send(false);
            Ok(())
        })).map_err(told)?;
        let other = watcher.clone();
        Going::new("listening", news, move || watcher.Start(), move || other.Stop()).map(Listener)
    }

    /// `Going` sees to that
    pub fn running(&self) -> bool {
        true
    }
}

fn heard(args: &BluetoothLEAdvertisementReceivedEventArgs) -> windows::core::Result<Vec<ble::Frame>> {
    let mut frames = Vec::new();
    for part in args.Advertisement()?.GetManufacturerDataByCompanyId(ble::COMPANY)? {
        let data = part.Data()?;
        let mut bytes = vec![0; data.Length()? as usize];
        DataReader::FromBuffer(&data)?.ReadBytes(&mut bytes)?;
        frames.extend(ble::frames(&bytes));
    }
    Ok(frames)
}

pub struct Advertiser(#[allow(dead_code, reason = "it is sent until this is dropped")] Going);

impl Advertiser {
    /// Windows makes the advertisement itself, from the company number and what comes after it.
    pub fn start(_adapter: u16, _slot: u8, advertisement: &[u8]) -> Result<Advertiser> {
        let [_, _, _, _, data @ ..] = advertisement else { return Err(Error::bad("There is nothing to advertise")) };
        let publisher = (|| {
            let writer = DataWriter::new()?;
            writer.WriteBytes(data)?;
            let publisher = BluetoothLEAdvertisementPublisher::new()?;
            publisher.Advertisement()?.ManufacturerData()?.Append(&BluetoothLEManufacturerData::Create(ble::COMPANY, &writer.DetachBuffer()?)?)?;
            Ok(publisher)
        })().map_err(told)?;
        let news = mpsc::channel();
        let stopped = news.0.clone();
        publisher.StatusChanged(&TypedEventHandler::new(move |_, args: windows::core::Ref<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatusChangedEventArgs>| {
            if matches!(args.ok()?.Status()?, Sending::Stopped | Sending::Aborted) {
                let _ = stopped.send(false);
            }
            Ok(())
        })).map_err(told)?;
        let other = publisher.clone();
        Going::new("advertising", news, move || publisher.Start(), move || other.Stop()).map(Advertiser)
    }

    pub fn running(&self) -> bool {
        true
    }
}
