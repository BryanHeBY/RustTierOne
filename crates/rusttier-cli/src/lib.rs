mod bond;
mod dump;

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::http::uri::PathAndQuery;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
struct Options {
    /// Print the pinned ZeroTier One version.
    #[arg(short = 'v', global = true)]
    upstream_version: bool,
    /// Directory containing the daemon's port and authentication files.
    #[arg(
        short = 'D',
        long,
        global = true,
        default_value = "/var/lib/rusttier-one"
    )]
    state_dir: PathBuf,
    /// Override the port published by the daemon.
    #[arg(short, long, global = true)]
    port: Option<NonZeroU16>,
    /// IPv4 or IPv6 address of the daemon's HTTP API.
    #[arg(short = 'H', long, global = true, default_value = "127.0.0.1")]
    host: IpAddr,
    /// Override the token from the state directory.
    #[arg(short = 'T', long, global = true)]
    token: Option<String>,
    /// Use ZeroTier One's JSON mode for commands that support it.
    #[arg(short = 'j', global = true)]
    upstream_json: bool,
    /// Print JSON, including typed properties, Moon state and diagnostics.
    #[arg(long, global = true)]
    json: bool,
    /// GET an absolute API path and write the response body unchanged.
    #[arg(value_name = "PATH", value_parser = api_path)]
    path: Option<PathAndQuery>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    #[command(skip)]
    ApiPath(PathAndQuery),
    /// Show the node address, protocol version, and connectivity.
    Info,
    /// Show the node address, protocol version, and connectivity.
    Status,
    /// Export a diagnostic report with node, network, peer and interface data.
    Dump {
        /// Destination file. Defaults to zerotier_dump.txt for text reports.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// List known peers in the legacy script-readable format.
    #[command(name = "listpeers")]
    ListPeers,
    /// Show peer links, send and receive ages, and TCP relay status.
    Peers,
    /// Show the JSON snapshot for a peer.
    Peer {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Inspect and manage multipath bonds.
    #[command(
        subcommand,
        after_help = "Also accepts bond <node-id> show and bond <node-id> rotate."
    )]
    Bond(BondCommand),
    /// List established bonds.
    #[command(name = "listbonds")]
    ListBonds,
    /// List joined virtual networks.
    #[command(name = "listnetworks", visible_alias = "networks")]
    ListNetworks,
    /// Show the JSON snapshot for a joined network.
    Network {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
    },
    /// Read a network property or an address selection (ip, ip4, ip6, ip6plane, ip6prefix).
    Get {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
        property: String,
    },
    /// Set allowManaged, allowGlobal, allowDefault, or allowDNS for a network.
    Set {
        #[arg(value_parser = hex_id::<16>)]
        id: String,
        #[arg(value_name = "PROPERTY[=VALUE]")]
        setting: NetworkSetting,
        #[arg(value_parser = parse_setting_value)]
        value: Option<bool>,
    },
    /// Request membership in a virtual network.
    Join {
        #[arg(default_value = "")]
        id: String,
    },
    /// Release membership in a virtual network.
    Leave {
        #[arg(default_value = "")]
        id: String,
    },
    /// List loaded Moon definitions and their stable endpoints.
    #[command(name = "listmoons", visible_alias = "moons")]
    ListMoons,
    /// Show the JSON definition for a Moon.
    Moon {
        #[arg(value_parser = moon_id)]
        id: String,
    },
    /// Load a cached Moon or request its definition from a seed.
    Orbit {
        #[arg(value_parser = moon_id)]
        id: String,
        #[arg(value_parser = hex_id::<10>)]
        seed: Option<String>,
    },
    /// Remove a Moon from this node.
    Deorbit {
        #[arg(value_parser = moon_id)]
        id: String,
    },
}

impl Command {
    fn legacy_name(&self) -> Option<&'static str> {
        match self {
            Self::Info => Some("info"),
            Self::Status => Some("status"),
            Self::ListPeers => Some("listpeers"),
            Self::Peers => Some("peers"),
            Self::ListNetworks => Some("listnetworks"),
            Self::Get { .. } => Some("get"),
            Self::ListMoons => Some("listmoons"),
            Self::Join { .. } => Some("join"),
            Self::Leave { .. } => Some("leave"),
            Self::Set { .. } => Some("set"),
            Self::Orbit { .. } => Some("orbit"),
            Self::Deorbit { .. } => Some("deorbit"),
            _ => None,
        }
    }
}

#[derive(Subcommand)]
enum BondCommand {
    /// List established bonds.
    List,
    /// Show the policy, path state, and link metrics for a peer.
    Show {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Switch an active-backup bond to the next available link.
    Rotate {
        #[arg(value_parser = hex_id::<10>)]
        id: String,
    },
    /// Set the wire MTU for bonded paths to an IP through a local interface.
    #[command(name = "setmtu")]
    SetMtu {
        #[arg(value_parser = clap::value_parser!(u32).range(..=999_999))]
        mtu: u32,
        #[arg(value_parser = interface_name)]
        interface: String,
        address: IpAddr,
    },
}

#[derive(Clone)]
struct NetworkSetting {
    property: &'static str,
    value: Option<bool>,
}

impl FromStr for NetworkSetting {
    type Err = &'static str;

    fn from_str(setting: &str) -> Result<Self, Self::Err> {
        let (property, value) = setting
            .split_once('=')
            .map_or((setting, None), |(property, value)| (property, Some(value)));
        let property = ["allowManaged", "allowGlobal", "allowDefault", "allowDNS"]
            .into_iter()
            .find(|&name| name == property)
            .ok_or("unknown network setting")?;
        let value = value.map(parse_setting_value).transpose()?;
        Ok(Self { property, value })
    }
}

impl NetworkSetting {
    fn resolve(&self, value: Option<bool>) -> Result<bool, &'static str> {
        match (self.value, value) {
            (Some(value), None) | (None, Some(value)) => Ok(value),
            (None, None) => Err("expected PROPERTY=VALUE or PROPERTY VALUE"),
            (Some(_), Some(_)) => Err("network setting value supplied twice"),
        }
    }
}

fn parse_setting_value(value: &str) -> Result<bool, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "t" => Ok(true),
        "0" | "false" | "f" => Ok(false),
        _ => Err("expected true, false, 1, or 0"),
    }
}

fn hex_id<const DIGITS: usize>(id: &str) -> Result<String, String> {
    if id.len() != DIGITS || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("expected a {DIGITS}-digit hexadecimal ID"));
    }
    Ok(id.to_ascii_lowercase())
}

fn moon_id(id: &str) -> Result<String, String> {
    if id.bytes().all(|byte| byte == b'0') {
        return Err("Moon ID must be nonzero".into());
    }
    match id.len() {
        10 => hex_id::<10>(id),
        16 => hex_id::<16>(id),
        _ => Err("expected a 10- or 16-digit hexadecimal Moon ID".into()),
    }
}

fn moon_path(id: &str) -> String {
    // The original management API takes a ten-digit ID, even though its
    // JSON snapshots and Moon filenames represent it with sixteen digits.
    let id = if id.len() == 16 && id.starts_with("000000") {
        &id[6..]
    } else {
        id
    };
    format!("/moon/{id}")
}

fn interface_name(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err("expected a physical interface name");
    }
    Ok(name.to_owned())
}

fn api_path(value: &str) -> Result<PathAndQuery, &'static str> {
    if !value.starts_with('/') || value.starts_with("//") || value.contains('#') {
        return Err("expected an API path beginning with a single slash, without a URL fragment");
    }
    value.parse().map_err(|_| "invalid API path or query")
}

/// Run the management CLI with an argument list that starts with the program name.
#[tokio::main(flavor = "current_thread")]
pub async fn run_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let mut args: Vec<_> = args.into_iter().collect();
    // Normalize the upstream peer-first syntax before parsing global options.
    if let Some((bond, _)) = args.windows(3).enumerate().skip(1).find(|(_, words)| {
        words[0] == "bond"
            && words[1].to_str().is_some_and(|id| hex_id::<10>(id).is_ok())
            && matches!(words[2].to_str(), Some("show" | "rotate"))
    }) {
        args.swap(bond + 1, bond + 2);
    }
    let options = Options::parse_from(args);
    if options.upstream_version {
        println!("{}", env!("RUSTTIER_UPSTREAM_VERSION"));
        return ExitCode::SUCCESS;
    }
    match run(options).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("rusttier-cli: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(options: Options) -> Result<ExitCode, Box<dyn Error>> {
    let mut command = match (options.command, options.path) {
        (Some(command), None) => command,
        (None, Some(path)) => Command::ApiPath(path),
        _ => return Err("expected one command or API path".into()),
    };
    if let Command::Join { id } | Command::Leave { id } = &mut command {
        let Ok(network) = hex_id::<16>(id) else {
            println!("invalid network id");
            return Ok(ExitCode::from(2));
        };
        *id = network;
    }
    let network_update = match &command {
        Command::Set { setting, value, .. } => Some((setting.property, setting.resolve(*value)?)),
        _ => None,
    };
    let (port, auth) =
        match connection_credentials(&options.state_dir, options.port, options.token.as_deref()) {
            Ok(credentials) => credentials,
            Err(error) => {
                eprintln!("rusttier-cli: {error}");
                return Ok(ExitCode::from(2));
            }
        };

    let address = SocketAddr::new(options.host, port.get());
    let client = Client::builder(TokioExecutor::new()).build_http();
    if let Command::Dump { output } = &command {
        return dump::export(
            &client,
            address,
            &auth,
            &options.state_dir,
            output.as_deref(),
            options.json,
        )
        .await;
    }

    let (method, endpoint) = match &command {
        Command::ApiPath(path) => (Method::GET, path.to_string()),
        Command::Info | Command::Status => (Method::GET, "/status".into()),
        Command::Dump { .. } => unreachable!(),
        Command::ListPeers | Command::Peers => (Method::GET, "/peer".into()),
        Command::Peer { id } => (Method::GET, format!("/peer/{id}")),
        Command::Bond(BondCommand::List) | Command::ListBonds => (Method::GET, "/peer".into()),
        Command::Bond(BondCommand::Show { id }) => (Method::GET, format!("/bond/show/{id}")),
        Command::Bond(BondCommand::Rotate { id }) => (Method::POST, format!("/bond/rotate/{id}")),
        Command::Bond(BondCommand::SetMtu {
            mtu,
            interface,
            address,
        }) => (
            Method::POST,
            format!("/bond/setmtu/{mtu}/{interface}/{address}"),
        ),
        Command::ListNetworks | Command::Get { .. } => (Method::GET, "/network".into()),
        Command::Network { id } => (Method::GET, format!("/network/{id}")),
        Command::Join { id } | Command::Set { id, .. } => (Method::POST, format!("/network/{id}")),
        Command::Leave { id } => (Method::DELETE, format!("/network/{id}")),
        Command::ListMoons => (Method::GET, "/moon".into()),
        Command::Moon { id } => (Method::GET, moon_path(id)),
        Command::Orbit { id, .. } => (Method::POST, moon_path(id)),
        Command::Deorbit { id } => (Method::DELETE, moon_path(id)),
    };
    let mut builder = Request::builder()
        .uri(format!("http://{address}{endpoint}"))
        .header("x-zt1-auth", auth);
    let payload = if method == Method::POST {
        builder = builder.header(CONTENT_TYPE, "application/json");
        match (network_update, &command) {
            (Some((property, value)), _) => Bytes::from(serde_json::to_vec(
                &serde_json::json!({ (property): value }),
            )?),
            (
                None,
                Command::Orbit {
                    seed: Some(seed), ..
                },
            ) => Bytes::from(serde_json::to_vec(&serde_json::json!({ "seed": seed }))?),
            _ => Bytes::from_static(b"{}"),
        }
    } else {
        Bytes::new()
    };
    let request = builder.method(method).body(Full::new(payload))?;
    let legacy_name = command.legacy_name();
    let response = match (&command, legacy_name) {
        (Command::ApiPath(path), _) => return raw_api(&client, request, path).await,
        (Command::Bond(_) | Command::ListBonds, _) | (_, Some(_)) => {
            let read_only = request.method() == Method::GET;
            let (status, body) = request_output(&client, request).await;
            if status != StatusCode::OK.as_u16() {
                let mut out = io::stdout().lock();
                if let Some(name) = legacy_name {
                    if status == 0 && read_only {
                        write_connection_failure(&mut out, &body)?;
                    } else {
                        write_status_failure(&mut out, name, status, &body)?;
                    }
                } else {
                    bond::print_failure(&mut out, &command, status, &body)?;
                }
                return Ok(ExitCode::FAILURE);
            }
            body
        }
        _ => {
            tokio::time::timeout(Duration::from_secs(10), response_bytes(&client, request))
                .await??
        }
    };
    let mut out = io::stdout().lock();
    let json = options.json || options.upstream_json;
    if matches!(command, Command::Set { .. })
        || (json
            && matches!(
                command,
                Command::Join { .. }
                    | Command::Leave { .. }
                    | Command::Deorbit { .. }
                    | Command::Bond(BondCommand::Rotate { .. })
            ))
    {
        out.write_all(&response)?;
        return Ok(ExitCode::SUCCESS);
    }
    let response = serde_json::from_slice(&response)?;
    match command {
        Command::Get { id, property } => {
            print_network_property(&mut out, &response, &id, &property, options.json)?;
        }
        Command::Orbit { .. } | Command::Bond(BondCommand::SetMtu { .. }) => {
            print_response(&mut out, command, options.json, &response)?;
        }
        _ => print_response(&mut out, command, json, &response)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn connection_credentials(
    state_dir: &Path,
    port: Option<NonZeroU16>,
    token: Option<&str>,
) -> Result<(NonZeroU16, HeaderValue), Box<dyn Error>> {
    let port = match port {
        Some(port) => port,
        None => {
            let path = state_dir.join("zerotier-one.port");
            let contents = fs::read_to_string(&path)
                .map_err(|error| format!("could not read {}: {error}", path.display()))?;
            contents
                .trim()
                .parse()
                .map_err(|_| format!("invalid port in {}", path.display()))?
        }
    };
    let mut auth = match token {
        Some(token) => {
            HeaderValue::from_str(token.trim()).map_err(|_| "invalid authentication token")?
        }
        None => discover_auth_token(state_dir)?,
    };
    if auth.is_empty() {
        return Err("missing authentication token".into());
    }
    auth.set_sensitive(true);
    Ok((port, auth))
}

fn discover_auth_token(state_dir: &Path) -> Result<HeaderValue, Box<dyn Error>> {
    let state_token = state_dir.join("authtoken.secret");
    if let Some(token) = read_auth_token(&state_token)? {
        return Ok(token);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let copied_token = PathBuf::from(home).join(".zeroTierOneAuthToken");
        if let Some(token) = read_auth_token(&copied_token)? {
            return Ok(token);
        }
    }
    Err(format!(
        "no readable authentication token in {} or ~/.zeroTierOneAuthToken",
        state_token.display()
    )
    .into())
}

fn read_auth_token(path: &Path) -> Result<Option<HeaderValue>, Box<dyn Error>> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(format!("could not read {}: {error}", path.display()).into()),
    };
    let contents =
        contents.trim_matches(|character: char| character.is_whitespace() || character == '\0');
    if contents.is_empty() {
        return Ok(None);
    }
    let token = HeaderValue::from_str(contents)
        .map_err(|_| format!("invalid authentication token in {}", path.display()))?;
    Ok(Some(token))
}

type HttpClient = Client<HttpConnector, Full<Bytes>>;

async fn raw_api(
    client: &HttpClient,
    request: Request<Full<Bytes>>,
    path: &PathAndQuery,
) -> Result<ExitCode, Box<dyn Error>> {
    let (status, body) = request_output(client, request).await;
    let mut out = io::stdout().lock();
    if status == StatusCode::OK.as_u16() {
        out.write_all(&body)?;
        return Ok(ExitCode::SUCCESS);
    }
    write_status_failure(&mut out, path.as_str(), status, &body)?;
    Ok(ExitCode::FAILURE)
}

fn write_status_failure(
    out: &mut impl Write,
    name: &str,
    status: u16,
    body: &[u8],
) -> io::Result<()> {
    write!(out, "{status} {name} ")?;
    out.write_all(body)?;
    writeln!(out)
}

fn write_connection_failure(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    out.write_all(b"Error connecting to the ZeroTier service: ")?;
    out.write_all(body)?;
    writeln!(
        out,
        "\n\nPlease check that the service is running and that TCP port 9993 can be contacted via 127.0.0.1."
    )
}

async fn request_output(client: &HttpClient, request: Request<Full<Bytes>>) -> (u16, Bytes) {
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        let response = client.request(request).await.map_err(|error| {
            if error.is_connect() {
                let refused = std::iter::successors(error.source(), |&cause| cause.source())
                    .filter_map(|cause| cause.downcast_ref::<io::Error>())
                    .any(|cause| cause.kind() == io::ErrorKind::ConnectionRefused);
                if refused {
                    "connection failed"
                } else {
                    "connection failed (2)"
                }
                .to_owned()
            } else {
                error.to_string()
            }
        })?;
        let status = response.status().as_u16();
        let body = read_body(response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<_, String>((status, body))
    })
    .await;
    match response {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => (0, Bytes::from(error)),
        Err(_) => (0, Bytes::from_static(b"timed out")),
    }
}

async fn response_bytes(
    client: &HttpClient,
    request: Request<Full<Bytes>>,
) -> Result<Bytes, Box<dyn Error>> {
    let response = client.request(request).await?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("daemon returned HTTP {status}").into());
    }
    read_body(response).await
}

async fn read_body(response: Response<hyper::body::Incoming>) -> Result<Bytes, Box<dyn Error>> {
    let body = Limited::new(response.into_body(), 16 * 1024 * 1024)
        .collect()
        .await
        .map_err(|error| format!("could not read daemon response: {error}"))?;
    Ok(body.to_bytes())
}

fn print_response(
    out: &mut impl Write,
    command: Command,
    json: bool,
    response: &Value,
) -> Result<(), Box<dyn Error>> {
    if matches!(command, Command::Orbit { .. }) && response.get("id").is_none() {
        return Err("Moon definition unavailable; provide a seed or install a .moon file".into());
    }
    if json
        || matches!(
            command,
            Command::Peer { .. }
                | Command::Network { .. }
                | Command::ListMoons
                | Command::Moon { .. }
        )
    {
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
        let mut serializer = serde_json::Serializer::with_formatter(&mut *out, formatter);
        serde::Serialize::serialize(response, &mut serializer)?;
        writeln!(out)?;
        return Ok(());
    }

    match command {
        Command::Info | Command::Status => {
            let connectivity = if response["tcpFallbackActive"].as_bool() == Some(true) {
                "TUNNELED"
            } else if response["online"].as_bool() == Some(true) {
                "ONLINE"
            } else {
                "OFFLINE"
            };
            writeln!(
                out,
                "200 info {} {} {connectivity}",
                field(&response["address"]),
                field(&response["version"])
            )?;
        }
        Command::ListPeers | Command::Peers => {
            print_peers(out, response, matches!(command, Command::Peers))?;
        }
        Command::Bond(BondCommand::List) | Command::ListBonds => {
            bond::print_list(out, response.as_array().ok_or("expected a peer list")?)?;
        }
        Command::Bond(BondCommand::Show { id }) => bond::print_details(out, &id, response)?,
        Command::Bond(BondCommand::Rotate { .. }) => writeln!(out, "200 rotate OK")?,
        Command::Bond(BondCommand::SetMtu { .. }) => writeln!(out, "200 setmtu OK")?,
        Command::ListNetworks => {
            writeln!(
                out,
                "200 listnetworks <nwid> <name> <mac> <status> <type> <dev> <ZT assigned ips>"
            )?;
            for network in response.as_array().ok_or("expected a network list")? {
                let addresses: Vec<_> = network["assignedAddresses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|address| address.is_string())
                    .map(field)
                    .collect();
                writeln!(
                    out,
                    "200 listnetworks {} {} {} {} {} {} {}",
                    field(&network["nwid"]),
                    field(&network["name"]),
                    field(&network["mac"]),
                    field(&network["status"]),
                    field(&network["type"]),
                    field(&network["portDeviceName"]),
                    if addresses.is_empty() {
                        "-".into()
                    } else {
                        addresses.join(",")
                    }
                )?;
                if network["ssoEnabled"].as_bool() == Some(true) {
                    if network["status"].as_str() == Some("AUTHENTICATION_REQUIRED") {
                        writeln!(
                            out,
                            "    AUTH EXPIRED, URL: {}",
                            field(&network["authenticationURL"])
                        )?;
                    } else if network["status"].as_str() == Some("OK") {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default();
                        if let Some(remaining) = network["authenticationExpiryTime"]
                            .as_u64()
                            .and_then(|expires| Duration::from_millis(expires).checked_sub(now))
                        {
                            writeln!(
                                out,
                                "    AUTH OK, expires in: {} seconds",
                                remaining.as_secs()
                            )?;
                        }
                    }
                }
            }
        }
        Command::Join { .. } => writeln!(out, "200 join OK")?,
        Command::Orbit { seed: Some(_), .. } => writeln!(out, "200 orbit OK")?,
        Command::Orbit { id, seed: None } => writeln!(out, "Orbiting Moon {id}")?,
        Command::Deorbit { .. } => writeln!(out, "200 deorbit OK")?,
        Command::Leave { .. } => writeln!(out, "200 leave OK")?,
        Command::ApiPath(_)
        | Command::Dump { .. }
        | Command::Peer { .. }
        | Command::Network { .. }
        | Command::Get { .. }
        | Command::Set { .. }
        | Command::ListMoons
        | Command::Moon { .. } => unreachable!(),
    }
    Ok(())
}

fn print_peers(out: &mut impl Write, response: &Value, pretty: bool) -> io::Result<()> {
    let peers = response
        .as_array()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected a peer list"))?;
    if pretty {
        writeln!(out, "200 peers")?;
        writeln!(
            out,
            "<ztaddr>   <ver>  <role> <lat> <link>   <lastTX> <lastRX> <path>"
        )?;
    } else {
        writeln!(
            out,
            "200 listpeers <ztaddr> <path> <latency> <version> <role>"
        )?;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i128;
    let age = |timestamp: &Value| match timestamp.as_u64() {
        Some(timestamp) if timestamp != 0 => now - i128::from(timestamp),
        _ => -1,
    };
    let mut any_tunneled = false;
    for peer in peers {
        let tunneled = peer["tunneled"].as_bool() == Some(true);
        any_tunneled |= tunneled;
        let path = peer["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|path| path["preferred"].as_bool() == Some(true))
            .map(|path| {
                (
                    field(&path["address"]),
                    age(&path["lastSend"]),
                    age(&path["lastReceive"]),
                )
            });
        let address = field(&peer["address"]);
        let role = field(&peer["role"]);
        let latency = peer["latency"].as_i64().unwrap_or_default();
        let major = peer["versionMajor"].as_i64().unwrap_or(-1);
        let version = if major >= 0 {
            let minor = peer["versionMinor"].as_i64().unwrap_or(-1);
            let revision = peer["versionRev"].as_i64().unwrap_or(-1);
            format!("{major}.{minor}.{revision}")
        } else {
            "-".into()
        };
        if pretty {
            write!(out, "{address} {version:<6} {role:<6} {latency:>5} ")?;
            match path {
                Some((endpoint, sent, received)) => {
                    let link = if tunneled { "RELAY " } else { "DIRECT   " };
                    writeln!(out, "{link}{sent:<8} {received:<8} {endpoint}")?;
                }
                None => writeln!(out, "RELAY")?,
            }
        } else {
            let path = path.map_or_else(
                || "-".into(),
                |(endpoint, sent, received)| format!("{endpoint};{sent};{received}"),
            );
            writeln!(
                out,
                "200 listpeers {address} {path} {latency} {version} {role}"
            )?;
        }
    }
    if pretty && any_tunneled {
        writeln!(
            out,
            "NOTE: Currently tunneling through a TCP relay. Ensure that UDP is not blocked."
        )?;
    }
    Ok(())
}

fn print_network_property(
    out: &mut impl Write,
    networks: &Value,
    id: &str,
    property: &str,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let network = networks
        .as_array()
        .ok_or("expected a network list")?
        .iter()
        .find(|network| network["id"].as_str() == Some(id));
    let Some(network) = network else {
        let message = "unknown network ID, check that you are a member of the network";
        if json {
            return Err(message.into());
        }
        // The original text command reports this diagnostic after a successful /network request.
        eprintln!("{message}");
        return Ok(());
    };
    if matches!(property, "ip" | "ip4" | "ip6" | "ip6plane" | "ip6prefix") {
        return print_addresses(out, network, property, json);
    }

    let value = network.get(property);
    if json {
        let value = value.ok_or_else(|| format!("unknown network property {property}"))?;
        serde_json::to_writer_pretty(&mut *out, value)?;
        writeln!(out)?;
    } else {
        match value {
            Some(Value::Bool(value)) => writeln!(out, "{}", u8::from(*value))?,
            Some(Value::Number(value)) => writeln!(out, "{value}")?,
            Some(Value::String(text)) if text.is_empty() => writeln!(out)?,
            Some(value @ Value::String(text)) if text != "-" => writeln!(out, "{}", field(value))?,
            _ => writeln!(out, "error, unknown property name")?,
        }
    }
    Ok(())
}

fn print_addresses(
    out: &mut impl Write,
    network: &Value,
    property: &str,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let assigned = network["assignedAddresses"]
        .as_array()
        .ok_or("expected a list of assigned addresses")?;
    let mut addresses = Vec::new();
    for entry in assigned.iter().filter_map(Value::as_str) {
        let address = entry.split_once('/').map_or(entry, |(address, _)| address);
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        match (property, ip) {
            ("ip", _) | ("ip4", IpAddr::V4(_)) | ("ip6", IpAddr::V6(_)) => {
                addresses.push(address);
            }
            ("ip6plane" | "ip6prefix", IpAddr::V6(ip)) if ip.octets()[0] == 0xfc => {
                // ZeroTier One's ip6prefix keeps the first 24 characters of
                // the assigned 6PLANE address as printed by the daemon.
                addresses.push(if property == "ip6prefix" {
                    &address[..address.len().min(24)]
                } else {
                    address
                });
            }
            _ => {}
        }
    }
    if json {
        serde_json::to_writer_pretty(&mut *out, &addresses)?;
        writeln!(out)?;
    } else {
        writeln!(out, "{}", addresses.join("\n"))?;
    }
    Ok(())
}

fn field(value: &Value) -> String {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or("-")
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_ids_and_rejects_invalid_path_segments() {
        let options =
            Options::try_parse_from(["rusttier-cli", "network", "123456789A000001", "-j"]).unwrap();
        assert!(options.upstream_json);
        assert!(
            matches!(options.command, Some(Command::Network { id }) if id == "123456789a000001")
        );
        assert!(Options::try_parse_from(["rusttier-cli", "network", "123456789/000001"]).is_err());
        assert!(Options::try_parse_from(["rusttier-cli", "-p", "0", "info"]).is_err());
    }

    #[test]
    fn parses_legacy_connection_switches_and_origin_form_paths() {
        let options = Options::try_parse_from([
            "rusttier-cli",
            "-H2001:db8::9",
            "-p9993",
            "-Tfixture",
            "/config?key=a%2Fb",
            "-j",
        ])
        .unwrap();
        assert_eq!(options.host, "2001:db8::9".parse::<IpAddr>().unwrap());
        assert_eq!(options.port.unwrap().get(), 9993);
        assert_eq!(options.token.as_deref(), Some("fixture"));
        assert_eq!(options.path.unwrap().as_str(), "/config?key=a%2Fb");
        assert!(options.command.is_none());
        assert!(options.upstream_json);
        for path in [
            "http://192.0.2.9/status",
            "//192.0.2.9/status",
            "/status#fragment",
            "/status admin",
        ] {
            assert!(Options::try_parse_from(["rusttier-cli", path]).is_err());
        }
    }

    #[test]
    fn discovers_a_token_with_legacy_boundary_padding() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        fs::write(&path, b" \0\ttest-token\r\n\0").unwrap();
        assert_eq!(read_auth_token(&path).unwrap().unwrap(), "test-token");

        fs::write(&path, b"test\0-token").unwrap();
        assert!(read_auth_token(&path).is_err());
    }

    #[test]
    fn preserves_network_data_in_json_and_sanitizes_terminal_rows() {
        let response = json!([{"nwid": "123456789a000001", "name": "test\u{1b}\nnetwork"}]);
        let mut out = Vec::new();
        print_response(&mut out, Command::ListNetworks, false, &response).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("test  network"));
        assert!(!text.contains('\u{1b}'));

        let mut out = Vec::new();
        print_response(&mut out, Command::ListNetworks, true, &response).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), response);
    }

    #[test]
    fn peer_table_distinguishes_relayed_paths_and_unavailable_ages() {
        let peers = json!([
            {"address": "123456789a", "role": "LEAF", "tunneled": true,
             "versionMajor": 1, "versionMinor": 16, "versionRev": 2, "latency": 12,
             "paths": [{"address": "192.0.2.1/9993", "preferred": false},
                       {"address": "2001:db8::1/9993", "preferred": true, "lastSend": 0}]},
            {"address": "123456789b", "role": "LEAF", "versionMajor": -1, "latency": -1}
        ]);
        let mut out = Vec::new();
        print_response(&mut out, Command::ListPeers, false, &peers).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("200 listpeers 123456789a 2001:db8::1/9993;-1;-1 12 1.16.2 LEAF\n"));
        assert!(text.contains("200 listpeers 123456789b - -1 - LEAF\n"));

        let mut out = Vec::new();
        print_response(&mut out, Command::Peers, false, &peers).unwrap();
        let text = String::from_utf8(out).unwrap();
        let mut rows = text.lines().skip(2).map(|row| row.split_whitespace());
        assert!(rows.next().unwrap().eq([
            "123456789a",
            "1.16.2",
            "LEAF",
            "12",
            "RELAY",
            "-1",
            "-1",
            "2001:db8::1/9993"
        ]));
        assert!(
            rows.next()
                .unwrap()
                .eq(["123456789b", "-", "LEAF", "-1", "RELAY"])
        );
        assert!(text.contains("NOTE: Currently tunneling through a TCP relay."));
    }

    #[test]
    fn selects_only_6plane_addresses_for_legacy_prefix_queries() {
        let network = json!({"assignedAddresses": [
            "10.0.0.1/24", "fd00::1/64", "fc12:3456:789a:bcde:f012::1/40", "invalid"
        ]});
        let mut out = Vec::new();
        print_addresses(&mut out, &network, "ip6plane", false).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fc12:3456:789a:bcde:f012::1\n"
        );

        let mut out = Vec::new();
        print_addresses(&mut out, &network, "ip6prefix", true).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!(["fc12:3456:789a:bcde:f012"])
        );
    }
}
