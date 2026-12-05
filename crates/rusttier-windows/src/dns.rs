//! Own one Windows DNS Client resolution rule for each RustTier network.

use std::io;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use rusttier::{ManagedDns, NodeId};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    ERROR_UNSUPPORTED_TYPE,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_CREATED_NEW_KEY, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::core::{PCWSTR, w};

const NRPT_PATH: &str =
    "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";

/// Scope Windows DNS rules to one daemon state directory across process restarts.
#[derive(Clone)]
pub struct DnsOwner(Arc<[u16]>);

impl DnsOwner {
    /// Identify the rules owned by the daemon holding this directory's state lock.
    pub fn for_state(home: &Path) -> io::Result<Self> {
        let home = home.canonicalize()?;
        Ok(Self(home.as_os_str().encode_wide().chain([0]).collect()))
    }

    /// Withdraw rules left by a previous process for this state directory.
    pub fn withdraw_previous_rules(&self) -> io::Result<()> {
        let path = wide(NRPT_PATH);
        let Some(parent) = Key::open(HKEY_LOCAL_MACHINE, path.as_ptr())? else {
            return Ok(());
        };
        let mut owned = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut length = name.len() as u32;
            // SAFETY: The key is open and the name buffer and length are writable.
            let result = unsafe {
                RegEnumKeyExW(
                    parent.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if result == ERROR_NO_MORE_ITEMS {
                break;
            }
            check(result)?;
            let name = String::from_utf16_lossy(&name[..length as usize]);
            if let Some(comment) = rule_comment(&name) {
                let name = wide(&name);
                if let Some(key) = Key::open(parent.0, name.as_ptr())?
                    && key.owned_by(&wide(&comment))?
                    && key.string_is(w!("RustTierState"), &self.0)? == Some(true)
                {
                    owned.push(name);
                }
            }
        }
        for name in owned {
            // SAFETY: Each NUL-terminated name identifies an inspected child key.
            missing_ok(unsafe { RegDeleteKeyW(parent.0, name.as_ptr()) })?;
        }
        Ok(())
    }

    /// Create a rule with this daemon's persistent ownership marker.
    pub fn rule(&self, node: NodeId, network: u64) -> DnsRule {
        let mut rule = DnsRule::new(node, network);
        rule.state = Some(self.clone());
        rule
    }
}

fn rule_comment(name: &str) -> Option<String> {
    let name = name.strip_prefix('{')?.strip_suffix('}')?;
    let compact: String = name.chars().filter(|&character| character != '-').collect();
    if compact.len() != 32 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let suffix = compact.strip_prefix("525449")?.to_ascii_lowercase();
    let (node, network) = suffix.split_at(10);
    Some(format!("RustTierOne {node}/{network}"))
}

/// A local NRPT rule scoped to one RustTier node and network.
pub struct DnsRule {
    key: Vec<u16>,
    owner: Vec<u16>,
    state: Option<DnsOwner>,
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
            state: None,
            applied: None,
        }
    }

    /// Apply a validated routing suffix or remove this node's rule when it is disabled.
    pub fn sync(&mut self, config: Option<&ManagedDns>) -> io::Result<()> {
        let wanted = config.and_then(ManagedDns::normalized_split_dns);
        if self.applied.as_ref() == Some(&wanted) {
            return Ok(());
        }
        // A failed write may have withdrawn the active namespace already.
        self.applied = None;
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
        if !is_new && (!key.owned_by(&self.owner)? || !self.scope_matches(&key)?) {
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
            if let Some(owner) = &self.state {
                key.set(w!("RustTierState"), REG_SZ, &owner.0)?;
            }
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
        let Some(key) = Key::open(HKEY_LOCAL_MACHINE, self.key.as_ptr())? else {
            return Ok(());
        };
        if key.owned_by(&self.owner)? && self.scope_matches(&key)? {
            drop(key);
            // SAFETY: The NUL-terminated path names the inspected rule.
            missing_ok(unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, self.key.as_ptr()) })?;
        }
        Ok(())
    }

    fn scope_matches(&self, key: &Key) -> io::Result<bool> {
        match &self.state {
            Some(owner) => Ok(key.string_is(w!("RustTierState"), &owner.0)? != Some(false)),
            None => Ok(key.string_is(w!("RustTierState"), &[0])?.is_none()),
        }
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
    fn open(parent: HKEY, path: PCWSTR) -> io::Result<Option<Self>> {
        let mut key = ptr::null_mut();
        // SAFETY: The borrowed parent key, path and output slot are valid.
        let result = unsafe { RegOpenKeyExW(parent, path, 0, KEY_READ, &mut key) };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(result)?;
        Ok(Some(Self(key)))
    }

    fn owned_by(&self, owner: &[u16]) -> io::Result<bool> {
        Ok(self.string_is(w!("Comment"), owner)? == Some(true))
    }

    fn string_is(&self, name: PCWSTR, expected: &[u16]) -> io::Result<Option<bool>> {
        let mut value = vec![0u16; expected.len()];
        let mut size = size_of_val(value.as_slice()) as u32;
        // SAFETY: The key is open, and the value buffer and its length are writable.
        let result = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                name,
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if matches!(result, ERROR_MORE_DATA | ERROR_UNSUPPORTED_TYPE) {
            return Ok(Some(false));
        }
        check(result)?;
        Ok(Some(value.get(..size as usize / 2) == Some(expected)))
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

    #[test]
    #[ignore = "requires write access to the Windows DNS Client policy registry"]
    fn reconciles_after_a_failed_update_and_retires_only_the_previous_daemon_rules() {
        let home = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let owner = DnsOwner::for_state(home.path()).unwrap();
        let other_owner = DnsOwner::for_state(other.path()).unwrap();
        let node = rusttier::Identity::generate(None).unwrap().address();
        let mut rule = owner.rule(node, 1);
        let mut unrelated = other_owner.rule(node, 2);
        let config = ManagedDns {
            domain: "rusttier-old.invalid".into(),
            servers: vec!["192.0.2.231".parse().unwrap()],
        };
        rule.sync(Some(&config)).unwrap();
        unrelated.sync(Some(&config)).unwrap();
        let key = Key::open(HKEY_LOCAL_MACHINE, rule.key.as_ptr())
            .unwrap()
            .unwrap();
        // Open a writable handle to model the previously active Name being withdrawn.
        let mut writable = ptr::null_mut();
        // SAFETY: The rule's path is NUL terminated and writable is an output slot.
        check(unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                rule.key.as_ptr(),
                0,
                KEY_WRITE,
                &mut writable,
            )
        })
        .unwrap();
        let writable = Key(writable);
        writable
            .set(w!("Comment"), REG_SZ, &wide("unrelated owner"))
            .unwrap();
        let mut next = config.clone();
        next.domain = "rusttier-new.invalid".into();
        assert!(rule.sync(Some(&next)).is_err());
        // SAFETY: The key is open and the value name is NUL terminated.
        check(unsafe { RegDeleteValueW(writable.0, w!("Name")) }).unwrap();
        writable.set(w!("Comment"), REG_SZ, &rule.owner).unwrap();
        drop(writable);
        drop(key);
        rule.sync(Some(&config)).unwrap();
        assert_namespace(&rule, ".rusttier-old.invalid");
        owner.withdraw_previous_rules().unwrap();
        assert!(
            Key::open(HKEY_LOCAL_MACHINE, rule.key.as_ptr())
                .unwrap()
                .is_none()
        );
        assert_namespace(&unrelated, ".rusttier-old.invalid");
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
