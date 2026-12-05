//! Own one Windows DNS Client resolution rule for each RustTier network.

use std::io;
use std::mem::size_of_val;
use std::ptr;

use rusttier::{ManagedDns, NodeId};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_CREATED_NEW_KEY, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::core::{PCWSTR, w};

const NRPT_PATH: &str =
    "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";

/// A local NRPT rule scoped to one RustTier node and network.
pub struct DnsRule {
    key: Vec<u16>,
    owner: Vec<u16>,
    applied: Option<Option<ManagedDns>>,
}

impl DnsRule {
    /// Use a stable key so a restarted daemon can replace or remove its previous rule.
    pub fn new(node: NodeId, network: u64) -> Self {
        let id = node.as_u64();
        let key = format!(
            "{NRPT_PATH}\\{{525449{:02x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
            id >> 32,
            (id >> 16) & 0xffff,
            id & 0xffff,
            network >> 48,
            network & 0xffff_ffff_ffff
        );
        Self {
            key: wide(&key),
            owner: wide(&format!("RustTierOne {id:010x}/{network:016x}")),
            applied: None,
        }
    }

    /// Apply a validated routing suffix or remove this node's rule when it is disabled.
    pub fn sync(&mut self, config: Option<&ManagedDns>) -> io::Result<()> {
        let wanted = config.and_then(ManagedDns::normalized_split_dns);
        if self.applied.as_ref() == Some(&wanted) {
            return Ok(());
        }
        match &wanted {
            Some(wanted) => self.write(wanted)?,
            None => self.remove()?,
        }
        self.applied = Some(wanted);
        Ok(())
    }

    fn write(&self, config: &ManagedDns) -> io::Result<()> {
        let mut key = ptr::null_mut();
        let mut disposition = 0;
        // SAFETY: The path is NUL terminated and the two output pointers are writable.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                self.key.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_READ | KEY_WRITE,
                ptr::null(),
                &mut key,
                &mut disposition,
            )
        })?;
        let key = Key(key);
        let is_new = disposition == REG_CREATED_NEW_KEY;
        if !is_new && !key.owned_by(&self.owner)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "existing DNS rule has a different owner",
            ));
        }
        let mut name = wide(&format!(".{}", config.domain));
        name.push(0);
        let servers = config
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        let result = (|| {
            // Remove the active namespace first so Windows cannot pair it with half-written servers.
            // SAFETY: The borrowed key and NUL-terminated value name are valid for the call.
            missing_ok(unsafe { RegDeleteValueW(key.0, w!("Name")) })?;
            key.set(w!("Comment"), REG_SZ, &self.owner)?;
            key.set(w!("DisplayName"), REG_SZ, &wide("RustTierOne"))?;
            key.set(w!("GenericDNSServers"), REG_SZ, &wide(&servers))?;
            key.set(w!("IPSECCARestriction"), REG_SZ, &[0u16])?;
            key.set(w!("ConfigOptions"), REG_DWORD, &[8u32])?;
            key.set(w!("Version"), REG_DWORD, &[2u32])?;
            key.set(w!("Name"), REG_MULTI_SZ, &name)
        })();
        drop(key);
        if result.is_err() && is_new {
            // SAFETY: The path is NUL terminated and names the key created above.
            let _ = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, self.key.as_ptr()) };
        }
        result
    }

    fn remove(&self) -> io::Result<()> {
        let mut key = ptr::null_mut();
        // SAFETY: The path and output key slot are valid.
        let result =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, self.key.as_ptr(), 0, KEY_READ, &mut key) };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(result)?;
        let key = Key(key);
        if key.owned_by(&self.owner)? {
            drop(key);
            // SAFETY: The NUL-terminated path names the inspected rule.
            missing_ok(unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, self.key.as_ptr()) })?;
        }
        Ok(())
    }
}

impl Drop for DnsRule {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            eprintln!("rusttier-one could not withdraw its Windows DNS rule: {error}");
        }
    }
}

struct Key(HKEY);

impl Key {
    fn owned_by(&self, owner: &[u16]) -> io::Result<bool> {
        let mut value = [0u16; 128];
        let mut size = size_of_val(&value) as u32;
        // SAFETY: The key is open, and the value buffer and its length are writable.
        let result = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                w!("Comment"),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        check(result)?;
        Ok(value.get(..size as usize / 2) == Some(owner))
    }

    fn set<T>(&self, name: PCWSTR, kind: u32, value: &[T]) -> io::Result<()> {
        // SAFETY: All names are static NUL-terminated strings. The slice remains valid for the call.
        check(unsafe {
            RegSetValueExW(
                self.0,
                name,
                0,
                kind,
                value.as_ptr().cast(),
                size_of_val(value) as u32,
            )
        })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: This wrapper uniquely owns the open key handle.
        unsafe { RegCloseKey(self.0) };
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn missing_ok(code: u32) -> io::Result<()> {
    if code == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        check(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::RRF_RT_REG_MULTI_SZ;

    #[test]
    #[ignore = "requires write access to the Windows DNS Client policy registry"]
    fn replaces_and_withdraws_a_managed_namespace() {
        let node = rusttier::Identity::generate(None).unwrap().address();
        let mut rule = DnsRule::new(node, 0x5254_4945_5254_4553);
        let mut config = ManagedDns {
            domain: "RustTier-First.invalid.".into(),
            servers: vec![
                "192.0.2.231".parse().unwrap(),
                "2001:db8::e7".parse().unwrap(),
            ],
        };
        rule.sync(Some(&config)).unwrap();
        assert_namespace(&rule, ".rusttier-first.invalid");
        config.domain = "rusttier-next.invalid".into();
        rule.sync(Some(&config)).unwrap();
        assert_namespace(&rule, ".rusttier-next.invalid");
        rule.sync(None).unwrap();
        let mut key = ptr::null_mut();
        // SAFETY: The rule path is NUL terminated and the key slot is valid.
        let result =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, rule.key.as_ptr(), 0, KEY_READ, &mut key) };
        if result == ERROR_SUCCESS {
            drop(Key(key));
        }
        assert_eq!(result, ERROR_FILE_NOT_FOUND);
    }

    fn assert_namespace(rule: &DnsRule, expected: &str) {
        let mut namespace = [0u16; 128];
        let mut size = size_of_val(&namespace) as u32;
        // SAFETY: All names are NUL terminated and the output buffer and length remain valid.
        check(unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                rule.key.as_ptr(),
                w!("Name"),
                RRF_RT_REG_MULTI_SZ,
                ptr::null_mut(),
                namespace.as_mut_ptr().cast(),
                &mut size,
            )
        })
        .unwrap();
        let expected = wide(expected);
        assert_eq!(&namespace[..expected.len()], expected.as_slice());
        assert_eq!(namespace[expected.len()], 0);
    }
}
