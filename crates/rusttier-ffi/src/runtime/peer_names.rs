//! Expose runtime naming preferences and learned peer names to C hosts.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::types::{INVALID_ARGUMENT, RtBytes, RtResult};

use super::{RtBuffer, RtRuntime, buffer, query, runtime_status, with_runtime};

unsafe fn name(bytes: RtBytes) -> Result<Option<String>, RtResult> {
    // SAFETY: The caller keeps the supplied span readable until the call returns.
    let bytes = unsafe { bytes.packet()? };
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > 128 {
        return Err(INVALID_ARGUMENT);
    }
    Ok(Some(
        std::str::from_utf8(bytes)
            .map_err(|_| INVALID_ARGUMENT)?
            .to_owned(),
    ))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_setDisplayName(
    runtime: *const RtRuntime,
    value: RtBytes,
) -> RtResult {
    // SAFETY: The caller keeps the runtime and input span live.
    unsafe {
        with_runtime(runtime, |host| {
            host.executor
                .block_on(host.node.set_display_name(name(value)?))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_setPeerAlias(
    runtime: *const RtRuntime,
    peer: u64,
    value: RtBytes,
) -> RtResult {
    // SAFETY: The caller keeps the runtime and input span live.
    unsafe {
        with_runtime(runtime, |host| {
            host.executor
                .block_on(host.node.set_peer_alias(peer, name(value)?))
                .map_err(runtime_status)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_peerNameSettings(
    runtime: *const RtRuntime,
    out: *mut *mut RtBuffer,
) -> RtResult {
    // SAFETY: The caller supplies a live runtime and writable output slot.
    unsafe {
        query(out, || {
            let host = runtime.as_ref().ok_or(INVALID_ARGUMENT)?;
            let settings = host
                .executor
                .block_on(host.node.peer_name_settings())
                .map_err(runtime_status)?;
            let aliases: BTreeMap<_, _> = settings
                .aliases()
                .iter()
                .map(|(id, name)| (format!("{id:010x}"), name))
                .collect();
            buffer(
                json!({"schema": 1, "displayName": settings.display_name(), "peerAliases": aliases}),
            )
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn RT_Runtime_peerDisplayNames(
    runtime: *const RtRuntime,
    out: *mut *mut RtBuffer,
) -> RtResult {
    // SAFETY: The caller supplies a live runtime and writable output slot.
    unsafe {
        query(out, || {
            let host = runtime.as_ref().ok_or(INVALID_ARGUMENT)?;
            let names = host
                .executor
                .block_on(async {
                    let peers = host.node.peers().await?;
                    host.node
                        .peer_display_names(peers.into_iter().map(|peer| peer.id).collect())
                        .await
                })
                .map_err(runtime_status)?;
            let peers: Vec<Value> = names
                .into_iter()
                .map(|(id, name)| {
                    let source = match name.source {
                        rusttier::PeerNameSource::LocalAlias => "localAlias",
                        rusttier::PeerNameSource::PeerReported => "peerReported",
                    };
                    json!({"id": format!("{id:010x}"), "displayName": name.name, "source": source})
                })
                .collect();
            buffer(json!({"schema": 1, "peers": peers}))
        })
    }
}
