//! Manage daemonization, discovery files, signals, and on-disk recovery across sessions.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use rusttier::{DirectoryStateStore, Error as NodeError, RuntimeError, StateKey, StateStore};
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::{Options, credentials::write_private};

const PID_FILE: &str = "zerotier-one.pid";
const PORT_FILE: &str = "zerotier-one.port";
const READY: &str = "rusttier-one ready";
const STARTUP_ERROR: &str = "rusttier-one startup failed: ";
const PEER_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const PEER_CACHE_SCAN_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub fn startup_cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "startup cancelled")
}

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

pub async fn prune_old_peers(cache: &DirectoryStateStore) {
    let Some(cutoff) = SystemTime::now().checked_sub(PEER_CACHE_MAX_AGE) else {
        return;
    };
    let result = async {
        let cache = cache.try_clone()?;
        tokio::task::spawn_blocking(move || cache.prune_peer_cache(cutoff))
            .await
            .map_err(io::Error::other)?
    }
    .await;
    if let Err(error) = result {
        eprintln!("rusttier-one could not prune the peer cache: {error}");
    }
}

pub async fn maintain_peer_cache(cache: DirectoryStateStore, mut stop: oneshot::Receiver<()>) {
    let mut scan = interval_at(
        Instant::now() + PEER_CACHE_SCAN_INTERVAL,
        PEER_CACHE_SCAN_INTERVAL,
    );
    scan.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut stop => return,
            _ = scan.tick() => prune_old_peers(&cache).await,
        }
    }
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

pub fn is_identity_collision(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<RuntimeError>(),
        Some(RuntimeError::Node(NodeError::IdentityCollision))
    )
}

pub fn backup_colliding_identity(home: &Path, store: &mut impl StateStore) -> io::Result<()> {
    let secret = store
        .load(StateKey::IdentitySecret)?
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "colliding identity is missing"))?;
    write_private(&home.join("identity.secret.saved_after_collision"), &secret)?;
    // The secret decides the next node's identity. Delete it last, after the
    // backup is durable and the retired public identity has been removed.
    store.save(StateKey::IdentityPublic, None)?;
    store.save(StateKey::IdentitySecret, None)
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

pub struct RuntimeFiles<'a>(Option<&'a Path>);

impl<'a> RuntimeFiles<'a> {
    pub fn claim(home: &'a Path) -> io::Result<Self> {
        let owner = match stock_process(home)? {
            DiscoveryOwner::Stale => None,
            DiscoveryOwner::Active(pid) => Some(format!(
                "ZeroTier One process {pid} is using {}",
                home.display()
            )),
            DiscoveryOwner::Unknown(pid) => Some(format!(
                "cannot verify state directory ownership for live process {pid}; preserved discovery files in {}",
                home.display()
            )),
        };
        if let Some(owner) = owner {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, owner));
        }
        remove_discovery_files(home)?;
        Ok(Self(Some(home)))
    }

    pub fn publish(&self, port: u16) -> io::Result<()> {
        let home = self.0.expect("claimed runtime directory");
        write_private(
            &home.join(PID_FILE),
            std::process::id().to_string().as_bytes(),
        )?;
        write_private(&home.join(PORT_FILE), port.to_string().as_bytes())
    }

    pub fn remove(mut self) -> io::Result<()> {
        self.0.take().map_or(Ok(()), remove_discovery_files)
    }
}

impl Drop for RuntimeFiles<'_> {
    fn drop(&mut self) {
        if let Some(home) = self.0 {
            let _ = remove_discovery_files(home);
        }
    }
}

fn remove_discovery_files(home: &Path) -> io::Result<()> {
    let port = remove_if_exists(&home.join(PORT_FILE));
    let pid = remove_if_exists(&home.join(PID_FILE));
    port.and(pid)
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

enum DiscoveryOwner {
    Stale,
    Active(u32),
    Unknown(u32),
}

fn stock_process(home: &Path) -> io::Result<DiscoveryOwner> {
    let mut raw = Vec::new();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(home.join(PID_FILE))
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rusttier::{DirectoryStateStore, Node, NodeOptions};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn peer_cache_maintenance_repeats_each_hour() {
        let home = tempfile::tempdir().unwrap();
        let mut store = DirectoryStateStore::open(home.path()).unwrap();
        let key = StateKey::Peer(0x123456789a);
        let path = home.path().join("peers.d/123456789a.peer");
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(maintain_peer_cache(store.try_clone().unwrap(), shutdown));
        tokio::task::yield_now().await;

        for _ in 0..2 {
            store.save(key, Some(b"expired peer")).unwrap();
            File::open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - PEER_CACHE_MAX_AGE - Duration::from_secs(60))
                .unwrap();
            tokio::time::advance(PEER_CACHE_SCAN_INTERVAL - Duration::from_secs(2)).await;
            assert!(path.is_file());
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::timeout(Duration::from_secs(1), async {
                while path.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }

        stop.send(()).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn collision_rotation_preserves_the_old_secret_and_membership() {
        let home = tempfile::tempdir().unwrap();
        let mut store = DirectoryStateStore::open(home.path()).unwrap();
        let old = Node::new(store.try_clone().unwrap(), NodeOptions::default(), 1000).unwrap();
        let old_id = old.id();
        drop(old);
        let secret = store.load(StateKey::IdentitySecret).unwrap().unwrap();
        let public = store.load(StateKey::IdentityPublic).unwrap().unwrap();
        let membership = StateKey::Network(0x123456789a000001);
        store.save(membership, Some(b"cached config")).unwrap();
        let backup = home.path().join("identity.secret.saved_after_collision");

        fs::create_dir(&backup).unwrap();
        assert!(backup_colliding_identity(home.path(), &mut store).is_err());
        assert_eq!(
            store.load(StateKey::IdentitySecret).unwrap(),
            Some(secret.clone())
        );
        assert_eq!(store.load(StateKey::IdentityPublic).unwrap(), Some(public));
        fs::remove_dir(&backup).unwrap();

        backup_colliding_identity(home.path(), &mut store).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), secret);
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(store.load(StateKey::IdentitySecret).unwrap().is_none());
        assert!(store.load(StateKey::IdentityPublic).unwrap().is_none());
        assert!(DirectoryStateStore::open(home.path()).is_err());
        let new = Node::new(store.try_clone().unwrap(), NodeOptions::default(), 2000).unwrap();
        assert_ne!(new.id(), old_id);
        assert_eq!(store.load(membership).unwrap().unwrap(), b"cached config");
        assert_eq!(fs::read(&backup).unwrap(), secret);
    }
}
