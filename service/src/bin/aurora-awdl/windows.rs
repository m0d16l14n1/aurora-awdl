// SPDX-License-Identifier: GPL-2.0-only
//! The command on Windows.

use std::ffi::OsString;
use std::process::{Command, ExitCode, Stdio};
use std::ptr::null;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use awdl::link::Link;
use awdl::util::wide;
use awdl_ui_core::client::Teller;
use windows::Devices::Bluetooth::BluetoothAdapter;
use windows::Devices::Radios::RadioState;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};

use crate::doctor::{Finding, bad, ok, warn};

const SERVICE: &str = "AuroraAwdl";
/// Of the installer, ui/windows/service.ps1
const FIREWALL_RULES: [&str; 2] = ["AWDL file sharing (TCP)", "AWDL file sharing (UDP)"];

pub const HELP: &str = "";
pub const DRIVER_HINT: &str = "Turn AWDL off and on";
pub const LOG_HINT: &str = r"Its log: C:\ProgramData\Aurora AWDL\service.log";
pub const RIGHTS_HINT: &str = "Only the person at the screen may";

pub fn other_command(_args: &[OsString]) -> Option<ExitCode> {
    None
}

/// Ctrl-C ends what the client waits for. Again: ends us at once.
pub fn on_interrupt(tell: Teller) {
    static CLIENT: OnceLock<Teller> = OnceLock::new();
    static AGAIN: AtomicBool = AtomicBool::new(false);
    unsafe extern "system" fn pressed(what: u32) -> i32 {
        if !matches!(what, CTRL_C_EVENT | CTRL_BREAK_EVENT) || AGAIN.swap(true, Ordering::Relaxed) {
            return 0; // the system ends us
        }
        CLIENT.get().inspect(|c| c.interrupt());
        1
    }
    if CLIENT.set(tell).is_ok() {
        // SAFETY: the function stays; the system calls it on a thread of its own
        unsafe { SetConsoleCtrlHandler(Some(pressed), 1) };
    }
}

// -------------------------------------------------------------------------------------------- the doctor

/// The state of our service; none if it is not installed
fn service_state() -> Option<u32> {
    // SAFETY: the handles are closed, each after its last use
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Some(0);
        }
        let service = OpenServiceW(manager, wide(SERVICE).as_ptr(), SERVICE_QUERY_STATUS);
        let missing = service.is_null() && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        let mut now = SERVICE_STATUS::default();
        if !service.is_null() {
            QueryServiceStatus(service, &mut now);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        (!missing).then_some(now.dwCurrentState)
    }
}

pub fn no_service(_link: &Link) -> Finding {
    match service_state() {
        None => bad("The AWDL service is not installed", "Run the installer of AWDL again"),
        Some(SERVICE_RUNNING) => bad("The AWDL service is running, but does not answer", LOG_HINT),
        Some(_) => bad("The AWDL service is not running", format!("As an administrator: sc.exe start {SERVICE}\n{LOG_HINT}")),
    }
}

pub fn others(_link: &Link) -> Vec<Finding> {
    vec![bluetooth(), firewall()]
}

/// Bluetooth wakes devices nearby and hears when they look for us
fn bluetooth() -> Finding {
    let without = "devices nearby are not woken and may not show up";
    let Ok(adapter) = BluetoothAdapter::GetDefaultAsync().and_then(|a| a.join()) else {
        return bad(format!("No Bluetooth adapter: {without}"), "Settings > Bluetooth & devices");
    };
    match adapter.GetRadioAsync().and_then(|r| r.join()).and_then(|r| r.State()) {
        Ok(RadioState::On) => ok("Bluetooth is on"),
        Ok(_) => bad(format!("Bluetooth is off: {without}"), "Settings > Bluetooth & devices"),
        Err(_) => ok("Bluetooth is there"),
    }
}

/// Others connect to us, also when we send nothing: the firewall has to let them in.
fn firewall() -> Finding {
    // Its exit code says whether there is such a rule, in every language
    let has = |rule: &str| {
        let ask = Command::new("netsh.exe").args(["advfirewall", "firewall", "show", "rule", &format!("name={rule}")])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        ask.ok().map(|s| s.success())
    };
    match FIREWALL_RULES.map(has) {
        [Some(true), Some(true)] => ok("Windows’ firewall has the rules for AWDL"),
        [None, _] | [_, None] => warn("Windows’ firewall does not tell its rules", ""),
        _ => bad("Windows’ firewall has no rules for AWDL: nothing can arrive", "Run the installer of AWDL again"),
    }
}
