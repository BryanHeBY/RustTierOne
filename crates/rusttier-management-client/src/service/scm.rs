//! Manage the installed Windows service through the Service Control Manager.

use std::io;
use std::time::{Duration, Instant};

use windows_service::service::{Service, ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows_sys::Win32::System::Services::{ChangeServiceConfigW, SERVICE_NO_CHANGE};

use super::{Operation, StartupPolicy, Status, WINDOWS_SERVICE_NAME};

const WAIT: Duration = Duration::from_secs(30);

pub(super) fn operate(operation: Operation) -> io::Result<Status> {
    let access = ServiceAccess::QUERY_STATUS
        | match operation {
            Operation::Status => ServiceAccess::empty(),
            Operation::Start => ServiceAccess::START,
            Operation::Stop => ServiceAccess::STOP,
            Operation::Restart => ServiceAccess::START | ServiceAccess::STOP,
            Operation::Enable | Operation::Disable => {
                ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG
            }
        };
    let Some(service) = open(WINDOWS_SERVICE_NAME, access)? else {
        return match operation {
            Operation::Status | Operation::Stop => Ok(Status::NotInstalled),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the RustTierOne Windows service is not installed",
            )),
        };
    };
    match operation {
        Operation::Status => {}
        Operation::Start => start(&service)?,
        Operation::Stop => stop(&service)?,
        Operation::Restart => {
            stop(&service)?;
            start(&service)?;
        }
        Operation::Enable => configure_startup(&service, ServiceStartType::AutoStart)?,
        Operation::Disable => configure_startup(&service, ServiceStartType::OnDemand)?,
    }
    let state = current(&service)?;
    Ok(match state {
        ServiceState::Stopped => Status::Stopped,
        ServiceState::StartPending | ServiceState::ContinuePending => Status::Starting,
        ServiceState::StopPending => Status::Stopping,
        ServiceState::Running => Status::Running,
        ServiceState::Paused | ServiceState::PausePending => Status::Paused,
    })
}

pub(super) fn startup_policy() -> io::Result<StartupPolicy> {
    let Some(service) = open(WINDOWS_SERVICE_NAME, ServiceAccess::QUERY_CONFIG)? else {
        return Ok(StartupPolicy::NotInstalled);
    };
    configured_startup(&service)
}

fn configured_startup(service: &Service) -> io::Result<StartupPolicy> {
    Ok(
        match service.query_config().map_err(scm_error)?.start_type {
            ServiceStartType::AutoStart => StartupPolicy::Automatic,
            ServiceStartType::OnDemand => StartupPolicy::Manual,
            ServiceStartType::Disabled => StartupPolicy::Disabled,
            _ => StartupPolicy::Unknown,
        },
    )
}

fn configure_startup(service: &Service, mode: ServiceStartType) -> io::Result<()> {
    if !matches!(
        configured_startup(service)?,
        StartupPolicy::Automatic | StartupPolicy::Manual
    ) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the system service startup mode has been restricted by an administrator",
        ));
    }
    use std::ptr::{null, null_mut};
    // SAFETY: The service handle remains open. Null fields keep their current values.
    let success = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            mode as u32,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open a local service with the requested access, or return `None` if absent.
pub fn open(name: &str, access: ServiceAccess) -> io::Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(scm_error)?;
    match manager.open_service(name, access) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(error) => Err(scm_error(error)),
    }
}

fn current(service: &Service) -> io::Result<ServiceState> {
    service
        .query_status()
        .map(|status| status.current_state)
        .map_err(scm_error)
}

/// Start a service and wait for the SCM to report it running.
pub fn start(service: &Service) -> io::Result<()> {
    match current(service)? {
        ServiceState::Running => return Ok(()),
        ServiceState::StartPending => {}
        ServiceState::StopPending => {
            wait(service, ServiceState::Stopped)?;
            service.start::<&str>(&[]).map_err(scm_error)?;
        }
        _ => service.start::<&str>(&[]).map_err(scm_error)?,
    }
    wait(service, ServiceState::Running)
}

/// Stop a service and wait for the SCM to report it stopped.
pub fn stop(service: &Service) -> io::Result<()> {
    match current(service)? {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => {}
        _ => {
            service.stop().map_err(scm_error)?;
        }
    }
    wait(service, ServiceState::Stopped)
}

fn wait(service: &Service, target: ServiceState) -> io::Result<()> {
    let deadline = Instant::now() + WAIT;
    loop {
        let state = current(service)?;
        if state == target {
            return Ok(());
        }
        if target == ServiceState::Running && state == ServiceState::Stopped {
            return Err(io::Error::other("the service stopped while starting"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("expected {target:?}, last service state was {state:?}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn scm_error(error: windows_service::Error) -> io::Error {
    match error {
        windows_service::Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}
