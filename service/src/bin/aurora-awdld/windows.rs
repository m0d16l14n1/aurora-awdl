// SPDX-License-Identifier: GPL-2.0-only
//! A Windows service. Started by hand it does the same in its window, until Ctrl+C.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};

use awdl::link::Link;
use awdl::pipe::{self, Pipe};
use awdl::service::Service;
use awdl::util::{Lock, wide};
use awdl::{Result, logger, user};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
use windows_sys::core::{BOOL, PWSTR};

const SERVICE: &str = "AuroraAwdl";

pub const HELP: &str = "
      --pipe NAME        Another name for the pipe programs talk to us through (tests)
";

#[derive(Default)]
pub struct Setup {
    pipe: Option<String>,
}

impl Setup {
    /// Is it one of ours?
    pub fn take(&mut self, name: &str, value: &mut dyn FnMut() -> Result<String, String>) -> Result<bool, String> {
        match name {
            "--pipe" => self.pipe = Some(value()?),
            _ => return Ok(false),
        }
        Ok(true)
    }
}

pub fn other_job(_: &[String]) -> Option<ExitCode> {
    None
}

/// The name on the network, as it was written: NetBIOS would have it short and in capitals
pub fn computer_name() -> String {
    let mut room = [0u16; 256];
    let mut len = room.len() as u32;
    // SAFETY: `len` is how much room there is, and how long the name is then
    let ok = unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, room.as_mut_ptr(), &mut len) };
    if ok == 0 { "Windows PC".into() } else { String::from_utf16_lossy(&room[..len as usize]) }
}

// What Windows calls has no arguments of ours
static SETUP: OnceLock<super::Setup> = OnceLock::new();
static END: Mutex<Option<Sender<()>>> = Mutex::new(None);

fn stop() {
    if let Some(end) = END.hold().as_ref() {
        let _ = end.send(());
    }
}

fn ending() -> Receiver<()> {
    let (end, ended) = channel();
    *END.hold() = Some(end);
    ended
}

pub fn run(setup: super::Setup) -> ExitCode {
    let _ = SETUP.set(setup);
    let mut name = wide(SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
    ];
    // SAFETY: the table ends with an empty entry, and lives until the service has stopped
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0 {
        return ExitCode::SUCCESS;
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
        eprintln!("aurora-awdld: {e}");
        return ExitCode::FAILURE;
    }
    // Not started as a service
    let ended = ending();
    // SAFETY: the function is there as long as we are
    unsafe { SetConsoleCtrlHandler(Some(ctrl_c), 1) };
    match serve(false, &ended, || {}) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

unsafe extern "system" fn ctrl_c(_: u32) -> BOOL {
    stop();
    1
}

fn serve(as_service: bool, ended: &Receiver<()>, ready: impl FnOnce()) -> Result<()> {
    let setup = SETUP.get().expect("run() has set it");
    let dir = setup.state_dir.clone().unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into())).join("Aurora AWDL")
    });
    let made = user::private_dir(&dir); // before the log, which is in there
    logger::start(setup.verbose, as_service.then(|| dir.join("service.log")).filter(|_| made.is_ok()).as_deref());
    made?;
    let pipe = Pipe::open(setup.system.pipe.as_deref().unwrap_or(pipe::NAME))?;
    let service = Arc::new(Service::new(Link::new(&setup.interface), setup.options(), &dir, pipe.tell())?);
    pipe.serve(service.clone())?;
    service.begin();
    log::info!("Ready");
    ready();
    let _ = ended.recv();
    service.engine.shutdown();
    log::info!("Stopped");
    Ok(())
}

// ------------------------------------------------------------------------------------------- the service manager

struct Status(SERVICE_STATUS_HANDLE);

impl Status {
    fn say(&self, state: u32, failed: bool) {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: if failed { ERROR_SERVICE_SPECIFIC_ERROR } else { NO_ERROR }, dwServiceSpecificExitCode: failed.into(),
            dwCheckPoint: 0, dwWaitHint: if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) { 20_000 } else { 0 },
        };
        // SAFETY: the handle is good as long as the process, and the status lives until after the call
        unsafe { SetServiceStatus(self.0, &status) };
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let ended = ending();
    // SAFETY: the name ends with a zero, and the function is there as long as we are
    let status = Status(unsafe { RegisterServiceCtrlHandlerExW(wide(SERVICE).as_ptr(), Some(control), null()) });
    if status.0.is_null() {
        return;
    }
    status.say(SERVICE_START_PENDING, false);
    let result = serve(true, &ended, || status.say(SERVICE_RUNNING, false));
    if let Err(e) = &result {
        log::error!("{e}");
    }
    status.say(SERVICE_STOPPED, result.is_err());
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
