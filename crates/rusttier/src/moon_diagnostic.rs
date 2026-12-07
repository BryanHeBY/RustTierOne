//! Run a one-shot Moon probe on a host-selected UDP address or TCP stream.

use std::{error::Error, fmt, io, net::SocketAddr};

use tokio::net::TcpStream;

use crate::{MoonTcpStreams, NodeHandle, ResolvedMoonEndpoint, RuntimeError};

/// A Moon probe could not be started or completed.
#[derive(Debug)]
pub enum MoonDiagnosticError {
    /// The supplied TCP connection or Moon stream framing failed.
    Transport(io::Error),
    /// The node could not probe the requested root and physical path.
    Unavailable,
    /// The runtime failed while sending the probe or reading its result.
    Runtime(RuntimeError),
}

impl fmt::Display for MoonDiagnosticError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(formatter),
            Self::Unavailable => formatter.write_str("Moon probe unavailable on the selected path"),
            Self::Runtime(error) => error.fmt(formatter),
        }
    }
}

impl Error for MoonDiagnosticError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Unavailable => None,
            Self::Runtime(error) => Some(error),
        }
    }
}

impl From<io::Error> for MoonDiagnosticError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl MoonTcpStreams {
    /// Measure an authenticated round trip to the given Moon endpoint.
    ///
    /// A TCP connection must already be connected to the requested address and use
    /// the host's underlay policy. Pass `None` to probe UDP. The caller controls
    /// the deadline by canceling this future. Any temporary TCP stream is closed
    /// when the probe finishes or is canceled.
    pub async fn probe_moon_path(
        &self,
        node: &NodeHandle,
        world: u64,
        root: u64,
        address: SocketAddr,
        tcp: Option<TcpStream>,
    ) -> Result<u64, MoonDiagnosticError> {
        let (path, _stream) = self
            .attach_diagnostic_path(world, root, address, tcp)
            .await?;
        node.probe_moon_path(path).await
    }

    /// Measure throughput on an exact UDP endpoint or a host-connected Moon TCP stream.
    ///
    /// The caller applies physical network and socket-protection policy before
    /// supplying a connected TCP stream. Pass `None` to use UDP. The temporary
    /// stream is closed when the test completes or its future is dropped.
    #[cfg(feature = "peer-speed-test")]
    pub async fn speed_test_moon_path(
        &self,
        node: &NodeHandle,
        target: crate::MoonSpeedTestTarget,
        tcp: Option<TcpStream>,
        options: crate::PeerSpeedTestOptions,
    ) -> Result<crate::MoonSpeedTestResult, crate::PeerSpeedTestError> {
        self.speed_test_moon_path_with_progress(node, target, tcp, options, None)
            .await
    }

    /// Measure the same exact path with optional best-effort local telemetry.
    #[cfg(feature = "peer-speed-test")]
    pub async fn speed_test_moon_path_with_progress(
        &self,
        node: &NodeHandle,
        target: crate::MoonSpeedTestTarget,
        tcp: Option<TcpStream>,
        options: crate::PeerSpeedTestOptions,
        progress: Option<tokio::sync::mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::MoonSpeedTestResult, crate::PeerSpeedTestError> {
        let options = options.validate()?;
        let (path, _stream) = self
            .attach_diagnostic_path(target.world, target.root, target.address, tcp)
            .await
            .map_err(RuntimeError::Io)?;
        node.moon_speed_test_with_progress(path, target.network_id, options, progress)
            .await
    }

    /// Measure on the exact physical route; one attached stream is held for the entire suite.
    #[cfg(feature = "peer-speed-test")]
    pub async fn measurement_moon_path(
        &self,
        node: &NodeHandle,
        target: crate::MoonSpeedTestTarget,
        tcp: Option<TcpStream>,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        progress: Option<tokio::sync::mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError> {
        self.measurement_moon_path_with_observer(
            node,
            target,
            tcp,
            options,
            mode,
            crate::PeerMeasurementObserver {
                progress,
                confirmed: None,
            },
        )
        .await
    }

    /// Measure on the exact route with a separately retained confirmed phase result.
    #[cfg(feature = "peer-speed-test")]
    pub async fn measurement_moon_path_with_observer(
        &self,
        node: &NodeHandle,
        target: crate::MoonSpeedTestTarget,
        tcp: Option<TcpStream>,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError> {
        let options = options.validate_measurement()?;
        let (path, _stream) = self
            .attach_diagnostic_path(target.world, target.root, target.address, tcp)
            .await
            .map_err(RuntimeError::Io)?;
        node.moon_measurement_with_observer(path, target.network_id, options, mode, observer)
            .await
    }

    /// Run independent authenticated operations over fresh TCP connections.
    ///
    /// The connector must apply the same host underlay and socket-protection
    /// policy for every call. All streams are pinned to the exact target
    /// address and Moon identity; dropping this future closes the active
    /// stream. In Both mode the local socket in the returned result identifies
    /// the control/latency stream, not either data stream.
    #[cfg(feature = "peer-speed-test")]
    pub async fn measurement_moon_tcp_with_connector<F, Fut>(
        &self,
        node: &NodeHandle,
        target: crate::MoonSpeedTestTarget,
        (options, mode): (crate::PeerSpeedTestOptions, crate::PeerMeasurementMode),
        observer: crate::PeerMeasurementObserver,
        mut connect: F,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError>
    where
        F: FnMut(SocketAddr) -> Fut,
        Fut: std::future::Future<Output = Result<TcpStream, crate::PeerSpeedTestError>>,
    {
        let options = options.validate_measurement()?;
        Self::measure_independent_moon_tcp(target, mode, observer, move |mode, progress| {
            let stream = connect(target.address);
            async move {
                let stream = stream.await?;
                self.measurement_moon_path(node, target, Some(stream), options, mode, progress)
                    .await
            }
        })
        .await
    }

    #[cfg(feature = "peer-speed-test")]
    async fn measure_independent_moon_tcp<F, Fut>(
        target: crate::MoonSpeedTestTarget,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
        mut phase: F,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError>
    where
        F: FnMut(crate::PeerMeasurementMode, crate::peer_speed_test::ProgressSender) -> Fut,
        Fut: std::future::Future<
                Output = Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError>,
            >,
    {
        use crate::{PeerMeasurementMode as Mode, PeerSpeedTestError as Error};
        let publish = |result: crate::MoonMeasurementResult| {
            if let Some(confirmed) = &observer.confirmed {
                confirmed.send_replace(Some(result.measurement));
            }
        };
        let checked = |result: crate::MoonMeasurementResult| {
            if result.endpoint.world == target.world
                && result.endpoint.root == target.root
                && same_moon_address(result.endpoint.address, target.address)
                && result.endpoint.stream_socket() == Some(result.local_socket)
                && result.measurement.peer_id == target.root
                && result.measurement.network_id == target.network_id
            {
                Ok(result)
            } else {
                Err(Error::Unavailable)
            }
        };
        if mode != Mode::Both {
            let result = checked(phase(mode, observer.progress.clone()).await?)?;
            publish(result);
            return Ok(result);
        }

        let mut summary = checked(phase(Mode::Ping, observer.progress.clone()).await?)?;
        publish(summary);
        let download = phase(Mode::Download, observer.progress.clone())
            .await
            .and_then(checked);
        if let Ok(download) = download {
            summary.measurement.download = download.measurement.download;
            publish(summary);
        } else if matches!(download, Err(Error::Unauthorized)) {
            // A revoked credential invalidates further operations.
            return Err(Error::Unauthorized);
        }

        // A stalled data connection does not own either the control socket or
        // the next data phase. Keep any verified result, but do not silently
        // report a full success for a partial measurement.
        let upload = phase(Mode::Upload, observer.progress.clone())
            .await
            .and_then(checked);
        if let Ok(upload) = upload {
            summary.measurement.upload = upload.measurement.upload;
            publish(summary);
        }
        download?;
        upload?;
        Ok(summary)
    }

    async fn attach_diagnostic_path(
        &self,
        world: u64,
        root: u64,
        address: SocketAddr,
        tcp: Option<TcpStream>,
    ) -> io::Result<(ResolvedMoonEndpoint, Option<ProbeStream<'_>>)> {
        let path = if let Some(tcp) = tcp {
            let remote = tcp.peer_addr()?;
            if !same_moon_address(remote, address) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "connected TCP peer differs from the requested Moon endpoint",
                ));
            }
            self.connect(tcp, world, root).await?
        } else {
            ResolvedMoonEndpoint::udp(world, root, address)
        };
        let stream = path.stream_socket().map(|id| ProbeStream(self, id));
        Ok((path, stream))
    }
}

impl NodeHandle {
    /// Measure an authenticated round trip to a resolved Moon path.
    ///
    /// An endpoint created with [ResolvedMoonEndpoint::udp_on_socket] binds
    /// the request and response to one UDP socket. The caller controls the
    /// deadline by canceling this future.
    pub async fn probe_moon_path(
        &self,
        path: ResolvedMoonEndpoint,
    ) -> Result<u64, MoonDiagnosticError> {
        let ticket = self
            .start_moon_diagnostic(path)
            .await
            .map_err(MoonDiagnosticError::Runtime)?
            .ok_or(MoonDiagnosticError::Unavailable)?;
        self.wait_for_moon_diagnostic(ticket)
            .await
            .map_err(MoonDiagnosticError::Runtime)
    }
}

pub(crate) fn same_moon_address(first: SocketAddr, second: SocketAddr) -> bool {
    let ip = first.ip().to_canonical();
    first.port() == second.port()
        && ip == second.ip().to_canonical()
        && (ip.is_ipv4() || scope(first) == scope(second))
}

fn scope(address: SocketAddr) -> u32 {
    match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => address.scope_id(),
    }
}

struct ProbeStream<'a>(&'a MoonTcpStreams, i64);

impl Drop for ProbeStream<'_> {
    fn drop(&mut self) {
        self.0.close(self.1);
    }
}

#[cfg(all(test, feature = "peer-speed-test"))]
mod independent_tests {
    use super::*;
    use crate::{
        MoonMeasurementResult, MoonSpeedTestTarget, PeerMeasurementMode as Mode,
        PeerMeasurementObserver, PeerMeasurementResult, PeerSpeedTestDirection,
        PeerSpeedTestError as Error, moon_tcp::FIRST_STREAM_SOCKET,
    };
    use std::{future::ready, time::Duration};

    fn target() -> MoonSpeedTestTarget {
        MoonSpeedTestTarget {
            world: 11,
            root: 12,
            address: "192.0.2.10:9993".parse().unwrap(),
            network_id: 13,
        }
    }

    fn result(target: MoonSpeedTestTarget, mode: Mode, offset: i64) -> MoonMeasurementResult {
        let socket = FIRST_STREAM_SOCKET + offset;
        let direction = PeerSpeedTestDirection {
            bytes_sent: 1_024,
            bytes_received: 1_024,
            duration: Duration::from_secs(1),
        };
        MoonMeasurementResult {
            endpoint: ResolvedMoonEndpoint::stream(
                target.world,
                target.root,
                target.address,
                socket,
            )
            .unwrap(),
            local_socket: socket,
            measurement: PeerMeasurementResult {
                peer_id: target.root,
                network_id: target.network_id,
                rtt: Duration::from_millis(10 + offset as u64),
                jitter: (mode == Mode::Ping).then_some(Duration::from_millis(2)),
                upload: (mode == Mode::Upload).then_some(direction),
                download: (mode == Mode::Download).then_some(direction),
            },
        }
    }

    #[tokio::test]
    async fn one_stalled_direction_cannot_discard_the_other_direction_or_ping() {
        let target = target();
        let (confirmed, snapshot) = tokio::sync::watch::channel(None);
        let mut operations = Vec::new();
        let summary = MoonTcpStreams::measure_independent_moon_tcp(
            target,
            Mode::Both,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
            |mode, _| {
                operations.push(mode);
                let value = match mode {
                    Mode::Ping => Ok(result(target, mode, 0)),
                    Mode::Download => Err(Error::Timeout),
                    Mode::Upload => {
                        assert!(snapshot.borrow().is_some_and(|r| r.jitter.is_some()));
                        Ok(result(target, mode, 2))
                    }
                    Mode::Both => unreachable!(),
                };
                ready(value)
            },
        )
        .await;
        assert!(matches!(summary, Err(Error::Timeout)));
        assert_eq!(operations, [Mode::Ping, Mode::Download, Mode::Upload]);
        let kept = snapshot.borrow().unwrap();
        assert_eq!(kept.rtt, Duration::from_millis(10));
        assert_eq!(kept.jitter, Some(Duration::from_millis(2)));
        assert!(kept.download.is_none());
        assert_eq!(kept.upload.unwrap().bytes_received, 1_024);
    }

    #[tokio::test]
    async fn publish_download_before_upload_and_keep_it_after_upload_failure() {
        let target = target();
        let (confirmed, snapshot) = tokio::sync::watch::channel(None);
        let summary = MoonTcpStreams::measure_independent_moon_tcp(
            target,
            Mode::Both,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
            |mode, _| {
                ready(match mode {
                    Mode::Ping => Ok(result(target, mode, 0)),
                    Mode::Download => Ok(result(target, mode, 1)),
                    Mode::Upload => {
                        let before = snapshot.borrow().unwrap();
                        assert_eq!(before.download.unwrap().bytes_received, 1_024);
                        assert!(before.upload.is_none());
                        // A foreign result is not trusted even after the selected root
                        // previously completed both Ping and Download.
                        Ok(result(
                            MoonSpeedTestTarget {
                                root: target.root + 1,
                                ..target
                            },
                            mode,
                            2,
                        ))
                    }
                    Mode::Both => unreachable!(),
                })
            },
        )
        .await;
        assert!(matches!(summary, Err(Error::Unavailable)));
        let kept = snapshot.borrow().unwrap();
        assert!(kept.download.is_some());
        assert!(kept.upload.is_none());
    }
}
