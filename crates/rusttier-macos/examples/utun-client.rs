//! Run one RustTier network on a macOS utun interface in the foreground.

#[cfg(target_os = "macos")]
mod macos {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use clap::Parser;
    use rusttier::{
        DirectoryStateStore, NodeOptions, NodeRuntime, UdpTransport, watch_udp_endpoints,
    };
    use tokio::net::UdpSocket;

    #[derive(Parser)]
    #[command(about = "Run a ZeroTier network on a macOS utun interface")]
    struct Options {
        /// Directory holding this node's identity and network state.
        #[arg(long)]
        state_dir: PathBuf,
        /// The IPv4 or IPv6 address and UDP port for the physical transport.
        #[arg(long, default_value = "0.0.0.0:9993")]
        bind: SocketAddr,
        /// Accept globally scoped controller addresses and routes.
        #[arg(long)]
        allow_global: bool,
        /// The 16-digit hexadecimal network ID.
        network: String,
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let options = Options::parse();
        if options.network.len() != 16 {
            return Err("network ID must have 16 hexadecimal digits".into());
        }
        let network = u64::from_str_radix(&options.network, 16)?;
        let state = DirectoryStateStore::open(options.state_dir)?;
        let socket = UdpSocket::bind(options.bind).await?;
        let endpoint = socket.local_addr()?;
        let runtime =
            NodeRuntime::start(state, UdpTransport(socket), NodeOptions::default()).await?;
        let node = runtime.handle();
        let outcome = async {
            node.join(network).await?;
            println!(
                "Node {} requested membership in {network:016x}. Press Ctrl+C to stop.",
                node.id()
            );
            let port = node
                .ip_port_with_local_addresses(network, Vec::new())
                .await?;
            tokio::select! {
                result = watch_udp_endpoints(&node, endpoint) => result?,
                stopped = tokio::signal::ctrl_c() => stopped?,
                result = rusttier_macos::serve_tun(port, options.allow_global) => result?,
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .await;
        let shutdown = runtime.shutdown().await;
        outcome?;
        shutdown?;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    macos::run()
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("utun-client requires macOS");
    std::process::ExitCode::FAILURE
}
