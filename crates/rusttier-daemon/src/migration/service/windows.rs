//! Preserve and recover the SCM state around an online ZeroTier import.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use clap::Parser;
use hyper::Method;
use rusttier::{DirectoryStateStore, state_files::sync_directory};
use rusttier_management_client::ManagementClient;
use rusttier_management_client::service::scm::{
    open, start as start_service, stop as stop_service,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use windows_service::service::{Service, ServiceAccess, ServiceStartType, ServiceState};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::System::Services::{ChangeServiceConfigW, SERVICE_NO_CHANGE};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

use super::super::{destination_path, ensure_dir, transaction};
use crate::credentials::{open_nofollow, write_private};

const SOURCE: &str = "ZeroTierOneService";
const DESTINATION: &str = rusttier_management_client::service::WINDOWS_SERVICE_NAME;
const JOURNAL: &str = ".zerotier-service-import";
const VERIFY_ATTEMPTS: usize = 8;
const VERIFY_RETRY_DELAY: Duration = Duration::from_millis(250);
const VERIFY_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);

fn stage_error(stage: &str, error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{stage}: {error}"))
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
    let Some(service) = open(DESTINATION, ServiceAccess::QUERY_CONFIG)? else {
        return Ok(false);
    };
    Ok(can_start(service.query_config()?.start_type))
}

pub(crate) fn lock(home: &Path) -> io::Result<File> {
    ensure_dir(home)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(home.join(".zerotier-migration.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid migration lock file",
        ));
    }
    lock.try_lock()?;
    Ok(lock)
}

pub(crate) fn has_recovery(home: &Path) -> io::Result<bool> {
    home.join(JOURNAL).try_exists()
}

#[derive(Deserialize, Serialize)]
struct PreviousService {
    startup: u32,
    running: bool,
}

impl PreviousService {
    fn capture(name: &str, service: &Service) -> Result<Self, Box<dyn Error>> {
        let state = service.query_status()?.current_state;
        if !matches!(state, ServiceState::Running | ServiceState::Stopped) {
            return Err(
                format!("{name} is transitioning; wait until it is running or stopped").into(),
            );
        }
        Ok(Self {
            startup: service.query_config()?.start_type.to_raw(),
            running: state == ServiceState::Running,
        })
    }

    fn startup(&self) -> Result<ServiceStartType, Box<dyn Error>> {
        ServiceStartType::from_raw(self.startup)
            .map_err(|_| "invalid saved service startup mode".into())
    }

    fn restore(&self, service: &Service) -> Result<(), Box<dyn Error>> {
        let startup = self.startup()?;
        if self.running {
            if !can_start(startup) {
                // A service can be running when an administrator disables its next start.
                set_startup(service, ServiceStartType::OnDemand)?;
            } else {
                set_startup(service, startup)?;
            }
            let started = start_service(service);
            set_startup(service, startup)?;
            started?;
        } else {
            stop_service(service)?;
            set_startup(service, startup)?;
        }
        Ok(())
    }
}

fn can_start(startup: ServiceStartType) -> bool {
    matches!(
        startup,
        ServiceStartType::AutoStart | ServiceStartType::OnDemand
    )
}

#[derive(Deserialize, Serialize)]
struct Journal {
    source: Option<PreviousService>,
    destination: PreviousService,
    backup: String,
}

impl Journal {
    fn backup(&self, home: &Path) -> io::Result<PathBuf> {
        if !self.backup.starts_with("zerotier-backup-")
            || !self
                .backup
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid service recovery backup name",
            ));
        }
        Ok(home.join(&self.backup).join("state"))
    }

    fn read(home: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        open_nofollow(&home.join(JOURNAL))?
            .take(8193)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "service recovery journal is too large",
            ));
        }
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }
}

struct Services {
    source: Option<Service>,
    destination: Service,
}

impl Services {
    fn open(expect_source: bool) -> Result<Self, Box<dyn Error>> {
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::STOP
            | ServiceAccess::START;
        let destination =
            open(DESTINATION, access)?.ok_or("the RustTierOne Windows service is not installed")?;
        let source = open(SOURCE, access)?;
        if expect_source && source.is_none() {
            return Err("the ZeroTier service needed for import recovery is missing".into());
        }
        Ok(Self {
            source,
            destination,
        })
    }

    fn restore(&self, journal: &Journal) -> Result<(), Box<dyn Error>> {
        let destination = journal.destination.restore(&self.destination);
        let source = match (&journal.source, &self.source) {
            (Some(previous), Some(service)) => previous.restore(service),
            _ => Ok(()),
        };
        match (destination, source) {
            (Err(destination), Err(source)) => Err(io::Error::other(format!(
                "restoring RustTierOne failed: {destination}; restoring ZeroTier failed: {source}"
            ))
            .into()),
            (Err(error), _) | (_, Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    fn stop_destination(&self) -> Result<(), Box<dyn Error>> {
        set_startup(&self.destination, ServiceStartType::Disabled)?;
        Ok(stop_service(&self.destination)?)
    }
}

pub(crate) fn recover(home: &Path) -> Result<(), Box<dyn Error>> {
    if !has_recovery(home)? {
        return Ok(());
    }
    let journal = Journal::read(home)?;
    let backup = journal.backup(home)?;
    let services = Services::open(journal.source.is_some())?;
    check_destination(&services.destination, home)?;
    services.stop_destination()?;
    {
        let _store = DirectoryStateStore::open(home)?;
        transaction::recover(home)?;
        if backup.try_exists()? {
            transaction::rollback(home, &backup)?;
        }
    }
    services.restore(&journal)?;
    clear_journal(home)?;
    Ok(())
}

fn clear_journal(home: &Path) -> io::Result<()> {
    fs::remove_file(home.join(JOURNAL))?;
    sync_directory(home)
}

struct ActiveSwitch {
    home: PathBuf,
    services: Services,
    journal: Journal,
}

pub(crate) struct Switch(Option<ActiveSwitch>);

impl Switch {
    pub(crate) fn begin(
        activate: bool,
        home: &Path,
        backup: Option<&Path>,
    ) -> Result<Self, Box<dyn Error>> {
        if has_recovery(home)? {
            return Err(
                "a previous service switch is pending; retry the import to restore it".into(),
            );
        }
        if !activate {
            return Ok(Self(None));
        }
        let services = Services::open(false)?;
        check_destination(&services.destination, home)?;
        let destination = PreviousService::capture(DESTINATION, &services.destination)?;
        if !can_start(destination.startup()?) {
            return Err("the RustTierOne service must allow manual or automatic startup before activating an import".into());
        }
        let journal = Journal {
            source: services
                .source
                .as_ref()
                .map(|source| PreviousService::capture(SOURCE, source))
                .transpose()?,
            destination,
            backup: backup
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .ok_or("the service switch needs a reserved backup directory")?
                .to_owned(),
        };
        write_private(&home.join(JOURNAL), &serde_json::to_vec(&journal)?)?;
        let active = ActiveSwitch {
            services,
            journal,
            home: home.to_owned(),
        };
        let stop = || -> Result<(), Box<dyn Error>> {
            if let Some(source) = &active.services.source {
                set_startup(source, ServiceStartType::Disabled)
                    .map_err(|error| stage_error("disable the source ZeroTier service", error))?;
                stop_service(source)
                    .map_err(|error| stage_error("stop the source ZeroTier service", error))?;
            }
            active.services.stop_destination().map_err(|error| {
                stage_error("stop the destination RustTierOne service", error).into()
            })
        };
        if let Err(error) = stop() {
            active.restore().map_err(|restore| {
                io::Error::other(format!("{error}; restoring services failed: {restore}"))
            })?;
            return Err(error);
        }
        Ok(Self(Some(active)))
    }

    pub(crate) fn activate(&self, destination: &Path, address: &str) -> Result<(), Box<dyn Error>> {
        let Some(active) = &self.0 else { return Ok(()) };
        // Demand start prevents booting the imported identity before it is verified.
        set_startup(&active.services.destination, ServiceStartType::OnDemand)
            .map_err(|error| stage_error("prepare the destination RustTierOne service", error))?;
        start_service(&active.services.destination)
            .map_err(|error| stage_error("start the destination RustTierOne service", error))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            // SCM can report Running before the management endpoint responds.
            // Retry readiness only; an actual identity mismatch is definitive.
            for attempt in 1..=VERIFY_ATTEMPTS {
                let attempt_result = tokio::time::timeout(VERIFY_ATTEMPT_TIMEOUT, async {
                    let client = ManagementClient::from_credentials(
                        Ipv4Addr::LOCALHOST.into(),
                        destination,
                        None,
                        None,
                    )?;
                    let reply = client
                        .request_success(client.request(Method::GET, "/status", None)?)
                        .await?;
                    Ok::<Value, Box<dyn Error>>(serde_json::from_slice(&reply)?)
                })
                .await;
                let reason = match attempt_result {
                    Ok(Ok(status)) => {
                        if status["address"].as_str() == Some(address) {
                            return Ok(());
                        }
                        return Err("verify the imported identity: the RustTierOne service returned a different node identity".into());
                    }
                    Ok(Err(error)) => error.to_string(),
                    Err(error) => error.to_string(),
                };
                if attempt == VERIFY_ATTEMPTS {
                    return Err(stage_error("wait for the destination management interface", reason).into());
                }
                tokio::time::sleep(VERIFY_RETRY_DELAY).await;
            }
            unreachable!("at least one verification attempt is configured")
        })
    }

    pub(crate) fn stop_destination(&self) -> Result<(), Box<dyn Error>> {
        self.0
            .as_ref()
            .map_or(Ok(()), |active| active.services.stop_destination())
    }

    pub(crate) fn restore(&self) -> Result<(), Box<dyn Error>> {
        self.0.as_ref().map_or(Ok(()), ActiveSwitch::restore)
    }

    pub(crate) fn commit(&self) -> Result<(), Box<dyn Error>> {
        if let Some(active) = &self.0 {
            set_startup(
                &active.services.destination,
                active.journal.destination.startup()?,
            )?;
            clear_journal(&active.home)?;
        }
        Ok(())
    }
}

impl ActiveSwitch {
    fn restore(&self) -> Result<(), Box<dyn Error>> {
        self.services.restore(&self.journal)?;
        clear_journal(&self.home)?;
        Ok(())
    }
}

fn check_destination(service: &Service, home: &Path) -> Result<(), Box<dyn Error>> {
    let config = service.query_config()?;
    let args = service_arguments(config.executable_path.as_os_str())?;
    let options = crate::Options::try_parse_from(args)?;
    let configured = options
        .state_dir
        .or(options.home)
        .unwrap_or_else(rusttier_management_client::windows_service_state_dir);
    if !options.service || !configured.is_absolute() || destination_path(&configured)? != home {
        return Err(
            "the installed RustTierOne service does not use the selected destination directory"
                .into(),
        );
    }
    Ok(())
}

fn service_arguments(command: &OsStr) -> io::Result<Vec<OsString>> {
    let command: Vec<_> = command.encode_wide().chain(Some(0)).collect();
    let mut count = 0;
    // SAFETY: The command is NUL terminated and count is writable.
    let arguments = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    if arguments.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The API returns count pointers to NUL-terminated strings in one LocalAlloc block.
    let result = unsafe {
        let arguments = std::slice::from_raw_parts(arguments, count as usize);
        arguments
            .iter()
            .map(|&argument| {
                let mut length = 0;
                while *argument.add(length) != 0 {
                    length += 1;
                }
                OsString::from_wide(std::slice::from_raw_parts(argument, length))
            })
            .collect()
    };
    // SAFETY: The returned array has been copied and must be released with LocalFree.
    unsafe { LocalFree(arguments.cast()) };
    Ok(result)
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
