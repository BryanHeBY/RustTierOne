use std::ffi::{c_int, c_uint, c_void};
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;

use rusttier_sys as ffi;

use crate::{StateKey, StateStore};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NodeId(u64);

impl NodeId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:010x}", self.0)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NodeOptions {
    pub encrypted_hello: bool,
    pub low_bandwidth_mode: bool,
}

#[derive(Debug)]
pub enum Error {
    Core(ffi::ZT_ResultCode),
    NullNode,
    State(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(code) => write!(formatter, "ZeroTier core returned {code}"),
            Self::NullNode => formatter.write_str("ZeroTier core returned no node"),
            Self::State(error) => write!(formatter, "ZeroTier state callback failed: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            _ => None,
        }
    }
}

/// Owns one native node. All calls and callbacks stay on its owner thread.
pub struct Node<S: StateStore> {
    raw: NonNull<ffi::ZT_Node>,
    _callbacks: Box<StateCallbacks<S>>,
}

impl<S: StateStore> Node<S> {
    /// Start the core with the host's current time in Unix milliseconds.
    /// Loading an existing identity or creating a new one can block.
    pub fn new(store: S, options: NodeOptions, now_ms: i64) -> Result<Self, Error> {
        let mut state = Box::new(StateCallbacks { store, error: None });
        let callbacks = ffi::ZT_Node_Callbacks {
            version: 0,
            statePutFunction: Some(state_put::<S>),
            stateGetFunction: Some(state_get::<S>),
            wirePacketSendFunction: Some(wire_unavailable),
            virtualNetworkFrameFunction: Some(discard_frame),
            virtualNetworkConfigFunction: Some(port_unavailable),
            eventCallback: Some(discard_event),
            pathCheckFunction: None,
            pathLookupFunction: None,
        };
        let config = ffi::ZT_Node_Config {
            enableEncryptedHello: c_int::from(options.encrypted_hello),
            lowBandwidthMode: c_int::from(options.low_bandwidth_mode),
        };
        let mut raw = ptr::null_mut();
        // SAFETY: The native constructor copies config and callbacks. The
        // boxed user data stays at the same address until the node is deleted.
        let result = unsafe {
            ffi::ZT_Node_new(
                &mut raw,
                &config,
                ptr::from_mut(state.as_mut()).cast(),
                ptr::null_mut(),
                &callbacks,
                now_ms,
            )
        };

        let raw = NonNull::new(raw);
        if state.error.is_some() || result != ffi::ZT_RESULT_OK {
            if let Some(raw) = raw {
                // SAFETY: The constructor returned an owned node and its user
                // data is still valid. No other calls are in progress.
                unsafe { ffi::ZT_Node_delete(raw.as_ptr()) };
            }
            // Deletion can call the store. Preserve its failed state until
            // those callbacks have returned.
            return Err(state.error.take().map_or(Error::Core(result), Error::State));
        }
        Ok(Self {
            raw: raw.ok_or(Error::NullNode)?,
            _callbacks: state,
        })
    }

    pub fn id(&self) -> NodeId {
        // SAFETY: The node remains live and this call does not retain a pointer.
        NodeId(unsafe { ffi::ZT_Node_address(self.raw.as_ptr()) })
    }
}

impl<S: StateStore> Drop for Node<S> {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner. Callbacks stay live through deletion.
        unsafe { ffi::ZT_Node_delete(self.raw.as_ptr()) };
    }
}

struct StateCallbacks<S> {
    store: S,
    error: Option<io::Error>,
}

impl<S: StateStore> StateCallbacks<S> {
    /// Run a storage callback and remember the first failure for the caller.
    /// A failed identity load must not lead to replacing the stored identity.
    fn run<T>(&mut self, operation: impl FnOnce(&mut S) -> io::Result<T>) -> Option<T> {
        if self.error.is_some() {
            return None;
        }
        match catch_unwind(AssertUnwindSafe(|| operation(&mut self.store))) {
            Ok(Ok(value)) => Some(value),
            Ok(Err(error)) => {
                self.error = Some(error);
                None
            }
            Err(_) => {
                self.error = Some(io::Error::other("state store panicked"));
                None
            }
        }
    }
}

unsafe extern "C" fn state_get<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    output: *mut c_void,
    capacity: c_uint,
) -> c_int {
    // SAFETY: The ABI supplies a live user context and two object IDs. The
    // caller serializes node operations and callbacks.
    let (state, id) = unsafe { (&mut *user.cast::<StateCallbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return -1;
    };
    state
        .run(|store| {
            let Some(bytes) = store.load(key)? else {
                return Ok(-1);
            };
            let size = c_int::try_from(bytes.len()).map_err(io::Error::other)?;
            if bytes.len() > capacity as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("saved {key:?} exceeds the native buffer"),
                ));
            }
            if !bytes.is_empty() {
                // SAFETY: The callback's output has capacity bytes. The
                // Vec is separately owned by the host for this invocation.
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), output.cast::<u8>(), bytes.len())
                };
            }
            Ok(size)
        })
        .unwrap_or(-1)
}

unsafe extern "C" fn state_put<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    input: *const c_void,
    len: c_int,
) {
    // SAFETY: The callback ABI has the same user context and ID lifetime as
    // state_get. Any input buffer is live for this call.
    let (state, id) = unsafe { (&mut *user.cast::<StateCallbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return;
    };
    state.run(|store| {
        let value = match len {
            -1 => None,
            0 => Some(&[][..]),
            1.. => {
                // SAFETY: The native caller provides len readable bytes.
                Some(unsafe { slice::from_raw_parts(input.cast::<u8>(), len as usize) })
            }
            _ => return Err(io::Error::other("invalid native state length")),
        };
        store.save(key, value)
    });
}

unsafe extern "C" fn wire_unavailable(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: i64,
    _: *const ffi::sockaddr_storage,
    _: *const c_void,
    _: c_uint,
    _: c_uint,
) -> c_int {
    -1
}

unsafe extern "C" fn port_unavailable(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: u64,
    _: *mut *mut c_void,
    _: ffi::ZT_VirtualNetworkConfigOperation,
    _: *const ffi::ZT_VirtualNetworkConfig,
) -> c_int {
    -1
}

unsafe extern "C" fn discard_frame(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: u64,
    _: *mut *mut c_void,
    _: u64,
    _: u64,
    _: c_uint,
    _: c_uint,
    _: *const c_void,
    _: c_uint,
) {
}

unsafe extern "C" fn discard_event(
    _: *mut ffi::ZT_Node,
    _: *mut c_void,
    _: *mut c_void,
    _: ffi::ZT_Event,
    _: *const c_void,
) {
}
