//! Open Linux TAP devices and allocate compatible names and multiqueue handles.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use tun_rs::AsyncDevice;

pub(crate) fn open_tun() -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    options.open("/dev/net/tun").or_else(|primary| {
        options.open("/dev/tun").map_err(|legacy| {
            let kind = if primary.kind() == io::ErrorKind::NotFound {
                legacy.kind()
            } else {
                primary.kind()
            };
            io::Error::new(
                kind,
                format!("could not open /dev/net/tun ({primary}) or /dev/tun ({legacy})"),
            )
        })
    })
}

pub(super) fn legacy_name(path: &Path, network: u64) -> io::Result<Option<String>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(contents.rsplit(|byte| *byte == b'\n').find_map(|line| {
        let (id, name) = std::str::from_utf8(line)
            .ok()?
            .trim_end_matches('\r')
            .split_once('=')?;
        if id.len() != 16
            || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || u64::from_str_radix(id, 16).ok()? != network
            || !valid_name(name)
        {
            return None;
        }
        Some(name.to_owned())
    }))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && !matches!(name, "." | "..")
        && !name.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || matches!(character, '/' | ':' | '%' | '=')
        })
}

pub(super) fn create(
    network: u64,
    legacy: Option<&str>,
    multi_queue: bool,
) -> io::Result<(String, AsyncDevice)> {
    let candidates = legacy
        .map(str::to_owned)
        .into_iter()
        .chain((0..(1_u64 << 40)).map(|trial| canonical_name(network, trial)));
    for name in candidates {
        // The first queue must create a new interface even if a persistent TAP is idle.
        match open_queue(&name, multi_queue, true) {
            Ok(device) => return Ok((name, device)),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EBUSY | libc::EEXIST)) => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no ZeroTier TAP interface name is available",
    ))
}

fn canonical_name(network: u64, trial: u64) -> String {
    const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let value = (network ^ (network >> 24)).wrapping_add(trial);
    let mut name = String::with_capacity(10);
    name.push_str("zt");
    for digit in (0..8).rev() {
        name.push(char::from(BASE32[((value >> (digit * 5)) & 31) as usize]));
    }
    name
}

pub(super) fn attach_queue(name: &str, interface: u32) -> io::Result<AsyncDevice> {
    let queue = open_queue(name, true, false)?;
    if queue.if_index()? != interface {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the ZeroTier TAP interface changed while attaching a queue",
        ));
    }
    Ok(queue)
}

fn open_queue(name: &str, multi_queue: bool, exclusive: bool) -> io::Result<AsyncDevice> {
    let file = open_tun()?;
    // SAFETY: All-zero bytes form a valid ifreq. The name comes from the
    // validated legacy map or the fixed-length canonical name generator.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    let mut flags = libc::IFF_TAP | libc::IFF_NO_PI;
    if multi_queue {
        flags |= libc::IFF_MULTI_QUEUE;
    }
    if exclusive {
        flags |= libc::IFF_TUN_EXCL;
    }
    request.ifr_ifru.ifru_flags = flags as libc::c_short;
    // SAFETY: The descriptor is open and the kernel reads and writes this ifreq synchronously.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The owned descriptor is configured as a TAP with IFF_NO_PI and no VNET header.
    unsafe { AsyncDevice::from_fd(file.into_raw_fd()) }
}
