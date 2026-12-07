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
