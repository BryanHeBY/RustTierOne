//! An independent UDP measurement owns one authenticated direct path. A peer's
//! membership credential alone cannot tell us which local socket reaches it.
use std::{future::Future, net::SocketAddr, time::Duration};

use futures_util::{StreamExt, stream};
use rusttier::{
    MoonEndpoint, MoonSpeedTestTarget, MoonTransport, NodeHandle, PeerMeasurementMode,
    PeerMeasurementObserver, PeerSpeedTestError as Error, PeerSpeedTestOptions,
    ResolvedMoonEndpoint,
};
use rusttier_management_client::peer_speed_test::{
    MoonMeasurementDiagnostics as Diagnostics, MoonMeasurementPath as Path,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};

use super::{ATTEMPT, MoonProbe, PARALLEL, speed_test_addresses, verified_speed_address};
use crate::wire::{MoonUdpBinding, connect_moon_tcp};

pub(crate) struct MoonTest {
    pub target: (u64, u64, MoonEndpoint),
    pub requested_address: Option<SocketAddr>,
    pub network_id: u64,
    pub options: PeerSpeedTestOptions,
}

enum PathToMeasure {
    Udp(ResolvedMoonEndpoint),
    Tcp(MoonSpeedTestTarget, TcpStream),
}

impl MoonProbe {
    pub(crate) async fn speed_test(
        &self,
        node: &NodeHandle,
        test: MoonTest,
        progress: Option<tokio::sync::mpsc::Sender<rusttier::PeerSpeedTestProgress>>,
    ) -> Result<rusttier::MoonSpeedTestResult, Error> {
        let limits = test.options.validate()?;
        let network = test.network_id;
        self.with_measurement_path(node, test, &mut Diagnostics::default(), |path| async move {
            match path {
                PathToMeasure::Udp(endpoint) => {
                    node.moon_speed_test_with_progress(endpoint, network, limits, progress)
                        .await
                }
                PathToMeasure::Tcp(target, stream) => {
                    self.streams
                        .speed_test_moon_path_with_progress(
                            node,
                            target,
                            Some(stream),
                            limits,
                            progress,
                        )
                        .await
                }
            }
        })
        .await
    }

    pub(crate) async fn measurement(
        &self,
        node: &NodeHandle,
        test: MoonTest,
        mode: PeerMeasurementMode,
        observer: PeerMeasurementObserver,
        diagnostics: &mut Diagnostics,
    ) -> Result<rusttier::MoonMeasurementResult, Error> {
        let network = test.network_id;
        let root = test.target.1;
        let udp = test.target.2.transport() == MoonTransport::Udp;
        diagnostics.stage = "validate".into();
        let limits = test
            .options
            .validate_measurement()
            .inspect_err(|error| finish(diagnostics, Some(error)))?;
        let result = self
            .with_measurement_path(node, test, diagnostics, |path| async move {
                match path {
                    PathToMeasure::Udp(endpoint) => {
                        node.moon_measurement_with_observer(
                            endpoint, network, limits, mode, observer,
                        )
                        .await
                    }
                    PathToMeasure::Tcp(target, stream) => {
                        self.streams
                            .measurement_moon_path_with_observer(
                                node,
                                target,
                                Some(stream),
                                limits,
                                mode,
                                observer,
                            )
                            .await
                    }
                }
            })
            .await;
        finish(diagnostics, result.as_ref().err());
        // Silence on this exact path does not establish lack of support. Only
        // an explicit authenticated negative capability is conclusive. This
        // separate control query never starts a second transfer.
        if udp
            && diagnostics.reason == "handshake-timeout"
            && matches!(
                timeout(ATTEMPT, node.peer_speed_test_support(root, network)).await,
                Ok(Ok(rusttier::PeerSpeedTestSupport::Confirmed {
                    moon_endpoint: false
                }))
            )
        {
            diagnostics.reason = "unsupported".into();
        }
        result
    }

    async fn with_measurement_path<T, F>(
        &self,
        node: &NodeHandle,
        test: MoonTest,
        diagnostics: &mut Diagnostics,
        measure: impl FnOnce(PathToMeasure) -> F,
    ) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let slot = self.capacity.try_acquire().map_err(|_| Error::Busy)?;
        let MoonTest {
            target: (world, root, endpoint),
            requested_address,
            network_id,
            ..
        } = test;
        diagnostics.stage = "resolve".into();
        let addresses = timeout(ATTEMPT, endpoint.resolve())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Unavailable)?;
        let addresses = speed_test_addresses(addresses, requested_address)?;
        diagnostics.stage = "verify-endpoint".into();
        let choice = (root, endpoint);
        let definition = || async {
            Ok::<_, Error>(
                node.moons()
                    .await?
                    .iter()
                    .find(|moon| moon.id == world && self.has_candidate(moon, &choice))
                    .map(|moon| moon.timestamp),
            )
        };
        let revision = definition().await?.ok_or(Error::Unavailable)?;
        let changed = async {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if definition().await? != Some(revision) {
                    return Err(Error::Unavailable);
                }
            }
        };

        if choice.1.transport() == MoonTransport::Udp {
            // Include route enumeration and all liveness checks in one
            // budget, even if the OS is slow to return its routing table.
            let deadline = Instant::now() + ATTEMPT * 2;
            let (path, binding) = timeout_at(
                deadline,
                self.authenticate_udp(node, world, root, &addresses, deadline, diagnostics),
            )
            .await
            .unwrap_or_else(|_| {
                diagnostics.reason = if diagnostics.attempted_count == 0 {
                    "no-direct-path"
                } else {
                    "path-authentication-failed"
                }
                .into();
                Err(Error::Unavailable)
            })?;
            if definition().await? != Some(revision) {
                diagnostics.reason = "path-changed".into();
                return Err(Error::Unavailable);
            }
            diagnostics.stage = "handshake".into();
            // Dropping this one SDK future cancels the negotiated session. A
            // later attempt must authenticate again and starts with fresh stats.
            tokio::select! {
                biased;
                () = binding.lost(&self.transport) => {},
                result = changed => {
                    diagnostics.reason = "path-changed".into();
                    return result;
                },
                result = measure(PathToMeasure::Udp(path)) => {
                    if binding.is_usable(&self.transport).await && definition().await? == Some(revision) {
                        return result;
                    }
                },
            }
            diagnostics.reason = "path-changed".into();
            return Err(Error::Unavailable);
        }

        // TCP still uses a dedicated stream and the existing parallel hostname checks.
        let peers = node.peer_speed_test_networks(vec![root]).await?;
        let peer_verified = peers
            .get(&root)
            .is_some_and(|networks| networks.contains(&network_id));
        let (address, _slot) = if let [address] = addresses.as_slice()
            && peer_verified
        {
            (*address, slot)
        } else {
            drop(slot);
            let deadline = Instant::now() + ATTEMPT;
            let probes = stream::iter(addresses)
                .map(|address| self.attempt(node, world, root, choice.1.clone(), address, deadline))
                .buffer_unordered(PARALLEL);
            let address = verified_speed_address(probes).await?;
            (
                address,
                self.capacity.try_acquire().map_err(|_| Error::Busy)?,
            )
        };
        let (stream, binding) = timeout(ATTEMPT, connect_moon_tcp(address, &self.underlay))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Unavailable)?;
        let check_path = async {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let current = self.underlay.bindings().ok();
                if !binding.is_usable(&self.underlay, address, current.as_ref()) {
                    return Err(Error::Unavailable);
                }
            }
        };
        let target = MoonSpeedTestTarget {
            world,
            root,
            address,
            network_id,
        };
        tokio::select! {
            biased;
            result = changed => result,
            result = check_path => result,
            result = measure(PathToMeasure::Tcp(target, stream)) => result,
        }
    }

    async fn authenticate_udp(
        &self,
        node: &NodeHandle,
        world: u64,
        root: u64,
        addresses: &[SocketAddr],
        deadline: Instant,
        diagnostics: &mut Diagnostics,
    ) -> Result<(ResolvedMoonEndpoint, MoonUdpBinding), Error> {
        let bindings = self.transport.moon_udp_candidates(root, addresses).await;
        diagnostics.candidate_count = bindings.len();
        let mut invalidated = false;
        let mut candidates = bindings.into_iter().take(PARALLEL);
        while let Some(binding) = candidates.next() {
            let Some(path) =
                ResolvedMoonEndpoint::udp_on_socket(world, root, binding.remote, binding.socket_id)
            else {
                continue;
            };
            if !binding.is_usable(&self.transport).await {
                invalidated = true;
                continue;
            }
            let Some(end) = probe_deadline(Instant::now(), deadline, candidates.len()) else {
                break;
            };
            diagnostics.attempted_count += 1;
            diagnostics.attempted_path = Some(Path {
                local: binding.local,
                remote: binding.remote,
                socket_id: binding.socket_id,
                interface: (!binding.interface.is_empty()).then(|| binding.interface.clone()),
            });
            // Each probe uses a new ticket bound to this root, remote and socket.
            // A delayed response from a previous attempt cannot qualify this pair.
            tokio::select! {
                biased;
                () = binding.lost(&self.transport) => invalidated = true,
                reply = timeout_at(end, node.probe_moon_path(path)) => match reply {
                    Ok(Ok(_)) if binding.is_usable(&self.transport).await => {
                        diagnostics.selected_path.clone_from(&diagnostics.attempted_path);
                        return Ok((path, binding));
                    }
                    Ok(Err(rusttier::MoonDiagnosticError::Runtime(error))) => return Err(error.into()),
                    Ok(Ok(_)) => invalidated = true,
                    _ => {}
                }
            }
        }
        diagnostics.reason = if invalidated {
            "path-changed"
        } else if diagnostics.attempted_count == 0 {
            "no-direct-path"
        } else {
            "path-authentication-failed"
        }
        .into();
        Err(Error::Unavailable)
    }
}

fn probe_deadline(now: Instant, deadline: Instant, remaining: usize) -> Option<Instant> {
    let budget = deadline.checked_duration_since(now)?;
    if budget.is_zero() {
        return None;
    }
    let share = budget / (remaining as u32 + 1);
    Some(now + share.min(ATTEMPT))
}

fn finish(diagnostics: &mut Diagnostics, error: Option<&Error>) {
    if !diagnostics.reason.is_empty() {
        return;
    }
    diagnostics.reason = match error {
        None => {
            diagnostics.stage = "complete".into();
            "complete"
        }
        Some(Error::Unauthorized) => "unauthorized",
        Some(Error::Busy) => "busy",
        Some(Error::InvalidOptions) => "invalid-options",
        Some(Error::Cancelled) => "cancelled",
        Some(_) if diagnostics.stage == "resolve" => "resolve-failed",
        Some(Error::MeasurementUnconfirmed) => "handshake-timeout",
        Some(Error::Timeout) => {
            diagnostics.stage = "transfer".into();
            "transfer-failed"
        }
        Some(Error::Unavailable) if diagnostics.selected_path.is_some() => "handshake-unconfirmed",
        Some(_) => "unavailable",
    }
    .into();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_probes_leave_time_for_fallback_but_never_extend_the_deadline() {
        let mut now = Instant::now();
        let deadline = now + ATTEMPT * 2;
        for remaining in (0..PARALLEL).rev() {
            let end = probe_deadline(now, deadline, remaining).unwrap();
            assert_eq!(end - now, Duration::from_millis(750));
            now = end;
        }
        assert!(probe_deadline(now, deadline, 0).is_none());
        assert_eq!(
            probe_deadline(now, now + ATTEMPT * 2, 0),
            Some(now + ATTEMPT)
        );
    }

    #[test]
    fn distinguish_handshake_loss_from_transfer_and_path_failure() {
        let mut diagnostics = Diagnostics {
            stage: "handshake".into(),
            ..Diagnostics::default()
        };
        finish(&mut diagnostics, Some(&Error::MeasurementUnconfirmed));
        assert_eq!(diagnostics.reason, "handshake-timeout");
        diagnostics.reason.clear();
        finish(&mut diagnostics, Some(&Error::Timeout));
        assert_eq!(diagnostics.reason, "transfer-failed");
        diagnostics.reason = "path-changed".into();
        finish(&mut diagnostics, Some(&Error::Unavailable));
        assert_eq!(diagnostics.reason, "path-changed");
    }
}
