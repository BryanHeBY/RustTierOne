//! Manage native node identities, including parsing, signing, and secure serialization.

use std::ffi::{CString, c_void};
use std::ptr::{self, NonNull};
use std::slice;
use std::str::FromStr;

use rusttier_sys as ffi;

use crate::{Error, NodeId};

/// A public or private ZeroTier identity in the linked core's native format.
pub struct Identity(NonNull<ffi::ZT_RustTier_Identity>);

// SAFETY: The owned key and address have no association with a node or a native thread.
unsafe impl Send for Identity {}

impl Identity {
    /// Generate a new identity, optionally with a hexadecimal address prefix.
    /// Searching for a particular prefix can block for a long time.
    pub fn generate(prefix: Option<&str>) -> Result<Self, Error> {
        let (prefix, bits) = match prefix {
            None => (0, 0),
            Some(value)
                if (1..=10).contains(&value.len())
                    && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                (
                    u64::from_str_radix(value, 16).map_err(|_| bad_parameter())?,
                    (value.len() * 4) as u8,
                )
            }
            Some(_) => return Err(bad_parameter()),
        };
        let mut identity = ptr::null_mut();
        // SAFETY: The output points to writable storage. The core returns an owned identity.
        let result = unsafe { ffi::ZT_RustTier_generateIdentity(prefix, bits, &mut identity) };
        Self::from_result(identity, result)
    }

    /// Return the ZeroTier address derived from the public key.
    pub fn address(&self) -> NodeId {
        // SAFETY: The identity remains valid throughout the call.
        NodeId(unsafe { ffi::ZT_RustTier_identityAddress(self.0.as_ptr()) })
    }

    /// Check whether this identity contains private key material.
    pub fn has_private_key(&self) -> bool {
        // SAFETY: The identity remains valid throughout the call.
        unsafe { ffi::ZT_RustTier_identityHasPrivate(self.0.as_ptr()) }
    }

    /// Check that the public key derives the address and matches any included private key.
    pub fn validate(&self) -> Result<bool, Error> {
        // SAFETY: The identity remains valid throughout the call.
        let result = unsafe { ffi::ZT_RustTier_validateIdentity(self.0.as_ptr()) };
        check(result)
    }

    /// Serialize the address and public key in the native text format.
    pub fn public_string(&self) -> Result<String, Error> {
        self.serialize(false)
    }

    /// Export the identity including its secret key.
    pub fn secret_string(&self) -> Result<String, Error> {
        self.serialize(true)
    }

    /// Sign application bytes using the identity's private key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        collect_output(|user, visitor| {
            // SAFETY: The message and identity live for the call. The visitor copies the signature.
            unsafe {
                ffi::ZT_RustTier_signWithIdentity(
                    self.0.as_ptr(),
                    message.as_ptr().cast(),
                    message.len(),
                    user,
                    visitor,
                )
            }
        })
    }

    /// Verify an application signature using the identity's public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, Error> {
        // SAFETY: Both slices and the identity are valid throughout the call.
        let result = unsafe {
            ffi::ZT_RustTier_verifyIdentitySignature(
                self.0.as_ptr(),
                message.as_ptr().cast(),
                message.len(),
                signature.as_ptr().cast(),
                signature.len(),
            )
        };
        check(result)
    }

    fn from_result(
        identity: *mut ffi::ZT_RustTier_Identity,
        result: ffi::ZT_ResultCode,
    ) -> Result<Self, Error> {
        if result != ffi::ZT_RESULT_OK {
            return Err(Error::Core(result));
        }
        NonNull::new(identity).map(Self).ok_or(Error::QueryFailed)
    }

    fn serialize(&self, include_private: bool) -> Result<String, Error> {
        let bytes = collect_output(|user, visitor| {
            // SAFETY: The identity lives for the call. The visitor copies the borrowed string.
            unsafe {
                ffi::ZT_RustTier_serializeIdentity(self.0.as_ptr(), include_private, user, visitor)
            }
        })?;
        String::from_utf8(bytes).map_err(|_| Error::QueryFailed)
    }
}

impl FromStr for Identity {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = CString::new(value.trim()).map_err(|_| bad_parameter())?;
        let mut identity = ptr::null_mut();
        // SAFETY: The core parses the NUL-terminated string and returns a separate owned identity.
        let result = unsafe { ffi::ZT_RustTier_parseIdentity(value.as_ptr(), &mut identity) };
        Self::from_result(identity, result)
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        // SAFETY: This handle is unique and has not been freed.
        unsafe { ffi::ZT_RustTier_deleteIdentity(self.0.as_ptr()) };
    }
}

fn check(result: ffi::ZT_ResultCode) -> Result<bool, Error> {
    match result {
        ffi::ZT_RESULT_OK => Ok(true),
        ffi::ZT_RESULT_OK_IGNORED => Ok(false),
        _ => Err(Error::Core(result)),
    }
}

fn bad_parameter() -> Error {
    Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER)
}

pub(crate) fn collect_output(
    call: impl FnOnce(*mut c_void, ffi::ZT_RustTier_BytesFunction) -> ffi::ZT_ResultCode,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    let result = call(ptr::from_mut(&mut output).cast(), Some(copy_bytes));
    if result == ffi::ZT_RESULT_OK {
        Ok(output)
    } else {
        Err(Error::Core(result))
    }
}

unsafe extern "C" fn copy_bytes(user: *mut c_void, data: *const u8, length: usize) {
    // SAFETY: collect_output supplies the vector and the core calls the visitor synchronously.
    unsafe { &mut *user.cast::<Vec<u8>>() }
        .extend_from_slice(unsafe { slice::from_raw_parts(data, length) });
}
