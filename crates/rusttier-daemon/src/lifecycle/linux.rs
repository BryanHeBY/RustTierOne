//! Implement Linux process preparation, launcher readiness, and stock-process detection.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use super::DiscoveryOwner;
use crate::Options;

const READY: &str = "rusttier-one ready";
const STARTUP_ERROR: &str = "rusttier-one startup failed: ";

pub fn close_inherited_descriptors() {
    const FIRST_INHERITED: RawFd = libc::STDERR_FILENO + 1;
    // SAFETY: The executable calls this before starting threads or opening
    // application files. The descriptors above stderr belong to the launcher.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST_INHERITED as u32,
            u32::MAX,
            0u32,
        )
    } == 0
    {
        return;
    }

    // Older Linux kernels and syscall filters may require closing each descriptor.
    let open = fs::read_dir("/proc/self/fd").and_then(|entries| {
        let mut open = Vec::new();
        for entry in entries {
            if let Ok(fd) = entry?.file_name().to_string_lossy().parse::<RawFd>()
                && fd >= FIRST_INHERITED
            {
                open.push(fd);
            }
        }
        Ok(open)
    });
    let close = |fd| {
        // SAFETY: The application has yet to open any of these descriptors and
        // the directory iterator has already closed its own descriptor. close
        // returns EBADF for descriptors that are already closed.
        unsafe { libc::close(fd) };
    };
    if let Ok(open) = open {
        open.into_iter().for_each(close);
        return;
    }

    // SAFETY: sysconf reads the process limit and takes no pointer arguments.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = RawFd::try_from(limit)
        .ok()
        .filter(|&limit| limit > 0)
        .unwrap_or(1024);
    (FIRST_INHERITED..limit).for_each(close);
}

pub fn ignore_diagnostic_signals() -> io::Result<()> {
    for signal in [
        libc::SIGHUP,
        libc::SIGPIPE,
        libc::SIGIO,
        libc::SIGUSR1,
        libc::SIGUSR2,
    ] {
        // SAFETY: These are Linux signal numbers. SIG_IGN installs no callback.
        if unsafe { libc::signal(signal, libc::SIG_IGN) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn detach(options: &Options, home: &Path) -> io::Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--background-child")
        .arg("--state-dir")
        .arg(home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(port) = options.port {
        command.arg("--port").arg(port.to_string());
    }
    if let Some(address) = options.bind {
        command.arg("--bind").arg(address.to_string());
    }
    if let Some(user) = &options.user {
        command.arg("--user").arg(user);
    }
    if options.keep_user {
        command.arg("--keep-user");
    }
    if options.headless {
        command.arg("--headless");
    }
    if let Some(socket) = &options.management_socket {
        command.arg("--management-socket").arg(socket);
    }
    if let Some(group) = options.management_socket_group {
        command
            .arg("--management-socket-group")
            .arg(group.to_string());
    }
    for uid in &options.management_allow_peer_uids {
        command
            .arg("--management-allow-peer-uid")
            .arg(uid.to_string());
    }
    if let Some(context) = &options.management_allow_peer_selinux_context {
        command
            .arg("--management-allow-peer-selinux-context")
            .arg(context);
    }
    if let Some(table) = options.route_table {
        command.arg("--route-table").arg(table.to_string());
    }
    if let Some(priority) = options.route_rule_priority {
        command
            .arg("--route-rule-priority")
            .arg(priority.to_string());
    }
    if options.initialize_identity {
        command.arg("--initialize-identity");
    }
    // The child calls only an async-signal-safe syscall before exec.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = command.spawn()?;
    let mut output = BufReader::new(child.stdout.take().expect("launcher pipe"));
    let mut line = String::new();
    loop {
        line.clear();
        if output.read_line(&mut line)? == 0 {
            return Err(io::Error::other(format!(
                "background daemon exited before reporting readiness ({})",
                child.wait()?
            )));
        }
        let line = line.trim_end();
        if line == READY {
            return Ok(());
        }
        if let Some(error) = line.strip_prefix(STARTUP_ERROR) {
            let _ = child.wait();
            return Err(io::Error::other(error.to_owned()));
        }
    }
}

pub struct Startup {
    pending: bool,
    log: Option<File>,
}

impl Startup {
    pub fn new(background_child: bool) -> Self {
        Self {
            pending: background_child,
            log: None,
        }
    }

    pub fn attach_log(&mut self, home: &Path) -> io::Result<()> {
        if self.pending {
            let log = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(home.join("rusttierd.log"))?;
            if !log.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rusttierd.log must be a regular file",
                ));
            }
            redirect(&log, libc::STDERR_FILENO)?;
            self.log = Some(log);
        }
        Ok(())
    }

    pub fn ready(&mut self) {
        if let Some(log) = self.log.take() {
            self.report(READY);
            if let Err(error) = redirect(&log, libc::STDOUT_FILENO) {
                eprintln!("rusttier-one could not redirect background output: {error}");
            }
        }
    }

    pub fn failed(&mut self, error: &dyn std::error::Error) {
        if self.pending {
            self.report(&format!("{STARTUP_ERROR}{error}"));
        }
    }

    fn report(&mut self, line: &str) {
        self.pending = false;
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{line}").and_then(|_| stdout.flush());
    }
}

fn redirect(file: &File, target: libc::c_int) -> io::Result<()> {
    // Both targets are standard descriptors for this process.
    if unsafe { libc::dup2(file.as_raw_fd(), target) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn discovery_owner(home: &Path, pid_file: &str) -> io::Result<DiscoveryOwner> {
    let mut raw = Vec::new();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(home.join(pid_file))
    {
        Ok(file) if file.metadata()?.is_file() => file,
        Ok(_) => return Ok(DiscoveryOwner::Stale),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ELOOP) =>
        {
            return Ok(DiscoveryOwner::Stale);
        }
        Err(error) => return Err(error),
    };
    file.take(32).read_to_end(&mut raw)?;
    let Ok(raw) = std::str::from_utf8(&raw) else {
        return Ok(DiscoveryOwner::Stale);
    };
    let Ok(pid @ 1..=2147483647) = raw.trim().parse::<u32>() else {
        return Ok(DiscoveryOwner::Stale);
    };
    // Check existence even when procfs is hidden from this user.
    // SAFETY: The positive PID and signal 0 do not deliver a signal.
    if unsafe { libc::kill(pid as libc::pid_t, 0) } == -1
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        return Ok(DiscoveryOwner::Stale);
    }
    let process = Path::new("/proc").join(pid.to_string());
    let Ok(arguments) = fs::read(process.join("cmdline")) else {
        return Ok(DiscoveryOwner::Unknown(pid));
    };
    let mut arguments = arguments
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty());
    let Some(executable) = arguments.next() else {
        return Ok(DiscoveryOwner::Unknown(pid));
    };
    let stock = Path::new(OsStr::from_bytes(executable)).file_name()
        == Some(OsStr::new("zerotier-one"))
        || fs::read_link(process.join("exe"))
            .is_ok_and(|path| path.file_name() == Some(OsStr::new("zerotier-one")));
    let state_arg = arguments
        .rfind(|arg| !arg.starts_with(b"-"))
        .unwrap_or(b"/var/lib/zerotier-one");
    let state = Path::new(OsStr::from_bytes(state_arg));
    let absolute = if state.is_absolute() {
        state.to_owned()
    } else {
        process.join("cwd").join(state)
    };
    let home = fs::canonicalize(home)?;
    Ok(match fs::canonicalize(absolute) {
        Ok(state) if state == home => DiscoveryOwner::Active(pid),
        Ok(_) if stock => DiscoveryOwner::Stale,
        _ => DiscoveryOwner::Unknown(pid),
    })
}
