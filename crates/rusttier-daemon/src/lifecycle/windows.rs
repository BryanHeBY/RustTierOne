//! Integrate daemon startup and graceful shutdown with the Windows service manager.

use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Read};
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use clap::Parser;
use tokio::sync::oneshot;
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, HANDLE};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::DiscoveryOwner;
use crate::Options;

const SERVICE_NAME: &str = rusttier_management_client::service::WINDOWS_SERVICE_NAME;
const SERVICE_FAILURE_EVENT: u32 = 1001;

pub struct Startup(Option<ServiceStatusHandle>);

impl Startup {
    pub fn ready(&mut self) {
        if let Some(status) = self.0
            && let Err(error) = report(status, ServiceState::Running, ServiceExitCode::Win32(0))
        {
            eprintln!("rusttier-one could not report service readiness: {error}");
        }
    }
}

pub fn run_console(options: &Options, home: &Path) -> Result<(), Box<dyn Error>> {
    crate::process_runtime()?.block_on(async {
        let mut interrupt = tokio::signal::windows::ctrl_c()?;
        let mut console_break = tokio::signal::windows::ctrl_break()?;
        let stop = async {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = console_break.recv() => {},
            }
        };
        crate::run(options, home, &mut Startup(None), stop).await
    })
}

define_windows_service!(service_entry, service_main);

pub fn start_service() -> io::Result<()> {
    service_dispatcher::start(SERVICE_NAME, service_entry).map_err(io::Error::other)
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(error) = run_registered_service() {
        report_failure(error.as_ref());
    }
}

fn run_registered_service() -> Result<(), Box<dyn Error>> {
    let (request_stop, requested) = oneshot::channel();
    let mut request_stop = Some(request_stop);
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(request) = request_stop.take() {
                let _ = request.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    report(
        status,
        ServiceState::StartPending,
        ServiceExitCode::Win32(0),
    )?;

    let result = (|| {
        let options = Options::parse();
        let home = options.state_directory();
        let runtime = crate::process_runtime()?;
        let mut startup = Startup(Some(status));
        runtime.block_on(crate::run(&options, &home, &mut startup, async {
            let _ = requested.await;
            let _ = report(status, ServiceState::StopPending, ServiceExitCode::Win32(0));
        }))
    })();
    let exit = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(error) => {
            // Preserve the reason before SCM or the installer reacts to Stopped.
            report_failure(error.as_ref());
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    Ok(report(status, ServiceState::Stopped, exit)?)
}

fn report_failure(error: &dyn Error) {
    let message = format!("rusttier-one service failed: {error}");
    eprintln!("{message}");
    let sanitized: String = message
        .chars()
        .take(2048)
        .map(|character| {
            if character == '\0' {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect();
    let message: Vec<u16> = sanitized.encode_utf16().chain([0]).collect();
    let source: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    let strings = [message.as_ptr()];
    // SAFETY: Both UTF-16 inputs are NUL-terminated and remain live. The handle
    // is closed after the write, and the event has one insertion and no raw data.
    unsafe {
        let handle = RegisterEventSourceW(null(), source.as_ptr());
        if !handle.is_null() {
            ReportEventW(
                handle,
                EVENTLOG_ERROR_TYPE,
                0,
                SERVICE_FAILURE_EVENT,
                null_mut(),
                1,
                0,
                strings.as_ptr(),
                null(),
            );
            DeregisterEventSource(handle);
        }
    }
}

fn report(
    handle: ServiceStatusHandle,
    state: ServiceState,
    exit_code: ServiceExitCode,
) -> windows_service::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        },
        process_id: None,
    })
}

pub(super) fn discovery_owner(home: &Path, pid_file: &str) -> io::Result<DiscoveryOwner> {
    let file = match crate::credentials::open_nofollow(&home.join(pid_file)) {
        Ok(file) if file.metadata()?.is_file() => file,
        Ok(_) => return Ok(DiscoveryOwner::Stale),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(DiscoveryOwner::Stale),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(32).read_to_end(&mut bytes)?;
    let Some(pid) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&pid| pid != 0 && pid != std::process::id())
    else {
        return Ok(DiscoveryOwner::Stale);
    };
    // SAFETY: This opens a process handle with permission only to query information.
    let process: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Ok(
            if io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                DiscoveryOwner::Stale
            } else {
                DiscoveryOwner::Unknown(pid)
            },
        );
    }
    let mut image = vec![0u16; 32_768];
    let mut length = image.len() as u32;
    // SAFETY: The output buffer has the supplied length, and we own the process handle.
    let found = unsafe {
        let found = QueryFullProcessImageNameW(process, 0, image.as_mut_ptr(), &mut length);
        CloseHandle(process);
        found
    };
    if found == 0 {
        return Ok(DiscoveryOwner::Unknown(pid));
    }
    let path = OsString::from_wide(&image[..length as usize]);
    let is_node = Path::new(&path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name.starts_with("zerotier-one") || name.starts_with("rusttier-one")
        });
    // Windows does not expose the live process's configured state path through this handle.
    Ok(if is_node {
        DiscoveryOwner::Unknown(pid)
    } else {
        DiscoveryOwner::Stale
    })
}
