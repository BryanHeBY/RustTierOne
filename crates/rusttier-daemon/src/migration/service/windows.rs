//! Control ZeroTier and RustTierOne through the Windows Service Control Manager.

use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use hyper::Method;
use rusttier_management_client::ManagementClient;
use serde_json::Value;
use windows_service::service::{Service, ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows_sys::Win32::System::Services::{ChangeServiceConfigW, SERVICE_NO_CHANGE};

const SOURCE: &str = "ZeroTierOneService";
const DESTINATION: &str = "RustTierOneService";
const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);

fn open(name: &str, access: ServiceAccess) -> Result<Option<Service>, Box<dyn Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(name, access) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    if let Some(service) = open(SOURCE, ServiceAccess::QUERY_STATUS)?
        && service.query_status()?.current_state != ServiceState::Stopped
    {
        return Ok(true);
    }
    Ok(crate::lifecycle::migration_source_in_use(source)?)
}

pub(crate) fn can_activate() -> Result<bool, Box<dyn Error>> {
    Ok(open(DESTINATION, ServiceAccess::QUERY_STATUS)?.is_some())
}

struct PreviousService {
    service: Service,
    was_running: bool,
}

impl PreviousService {
    fn open(name: &str, access: ServiceAccess) -> Result<Option<Self>, Box<dyn Error>> {
        let access =
            access | ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START;
        let Some(service) = open(name, access)? else {
            return Ok(None);
        };
        let state = service.query_status()?.current_state;
        if !matches!(state, ServiceState::Running | ServiceState::Stopped) {
            return Err(
                format!("{name} is transitioning; wait until it is running or stopped").into(),
            );
        }
        Ok(Some(Self {
            service,
            was_running: state == ServiceState::Running,
        }))
    }

    fn restore(&self) -> Result<(), Box<dyn Error>> {
        if self.was_running {
            start_service(&self.service)
        } else {
            stop_service(&self.service)
        }
    }
}

pub(crate) struct Switch {
    source: Option<(PreviousService, ServiceStartType)>,
    destination: Option<PreviousService>,
}

impl Switch {
    pub(crate) fn begin(activate: bool) -> Result<Self, Box<dyn Error>> {
        let mut result = Self {
            source: None,
            destination: None,
        };
        if !activate {
            return Ok(result);
        }
        result.destination = Some(
            PreviousService::open(DESTINATION, ServiceAccess::empty())?
                .ok_or("the RustTierOne Windows service is not installed")?,
        );
        if let Some(source) = PreviousService::open(
            SOURCE,
            ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG,
        )? {
            let startup = source.service.query_config()?.start_type;
            result.source = Some((source, startup));
        }
        if let Err(error) = result.stop_services() {
            result.restore().map_err(|restore| {
                io::Error::other(format!("{error}; restoring services failed: {restore}"))
            })?;
            return Err(error);
        }
        Ok(result)
    }

    fn stop_services(&self) -> Result<(), Box<dyn Error>> {
        if let Some((source, _)) = &self.source {
            set_startup(&source.service, ServiceStartType::Disabled)?;
            stop_service(&source.service)?;
        }
        self.stop_destination()
    }

    pub(crate) fn activate(&self, destination: &Path, address: &str) -> Result<(), Box<dyn Error>> {
        let Some(service) = &self.destination else {
            return Ok(());
        };
        start_service(&service.service)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let client = ManagementClient::from_credentials(
                Ipv4Addr::LOCALHOST.into(),
                destination,
                None,
                None,
            )?;
            let reply = client
                .request_success(client.request(Method::GET, "/status", None)?)
                .await?;
            let status: Value = serde_json::from_slice(&reply)?;
            if status["address"].as_str() == Some(address) {
                Ok(())
            } else {
                Err("the RustTierOne service did not start with the imported identity".into())
            }
        })
    }

    pub(crate) fn stop_destination(&self) -> Result<(), Box<dyn Error>> {
        if let Some(destination) = &self.destination {
            stop_service(&destination.service)?;
        }
        Ok(())
    }

    pub(crate) fn restore(&self) -> Result<(), Box<dyn Error>> {
        let restore_source = if let Some((source, startup)) = &self.source {
            set_startup(&source.service, *startup).and_then(|()| source.restore())
        } else {
            Ok(())
        };
        let restore_destination = self
            .destination
            .as_ref()
            .map_or(Ok(()), PreviousService::restore);
        restore_source.and(restore_destination)
    }
}

fn set_startup(service: &Service, startup: ServiceStartType) -> Result<(), Box<dyn Error>> {
    // SAFETY: The SCM handle is live. Null arguments and SERVICE_NO_CHANGE
    // leave every other service setting intact.
    let result = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            startup.to_raw(),
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

fn start_service(service: &Service) -> Result<(), Box<dyn Error>> {
    if service.query_status()?.current_state != ServiceState::Running {
        service.start::<&str>(&[])?;
        wait_for(service, ServiceState::Running)?;
    }
    Ok(())
}

fn stop_service(service: &Service) -> Result<(), Box<dyn Error>> {
    match service.query_status()?.current_state {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => {}
        _ => {
            service.stop()?;
        }
    }
    wait_for(service, ServiceState::Stopped)
}

fn wait_for(service: &Service, expected: ServiceState) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + SERVICE_TIMEOUT;
    loop {
        let state = service.query_status()?.current_state;
        if state == expected {
            return Ok(());
        }
        if Instant::now() >= deadline
            || (expected == ServiceState::Running && state == ServiceState::Stopped)
        {
            return Err(format!(
                "the Windows service did not reach {expected:?} (last state: {state:?})"
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
