use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use relay_platform::{
    agent::{self, AgentOptions},
    api::{self, AppState},
    engine::Engine,
    model::NodeConfig,
    store::{Store, private_directory, secret, write_secret},
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "relay",
    version,
    about = "Independent relay controller and TCP/UDP agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Report build target and the deployment state compatibility contract.
    BuildInfo,
    /// Observe MPTCP kernel capability, interfaces, routes and endpoints.
    MptcpInfo,
    /// Request or delete a UPnP IGD UDP port mapping.
    UpnpMap {
        #[arg(long)]
        description_url: String,
        #[arg(long, default_value = "127.0.0.1")]
        internal_client: String,
        #[arg(long)]
        internal_port: u16,
        #[arg(long)]
        external_port: u16,
        #[arg(long, default_value_t = 3600)]
        lifetime_secs: u32,
        #[arg(long)]
        delete: bool,
        /// Keep renewing the mapping until Ctrl-C.
        #[arg(long)]
        renew: bool,
        /// Seconds between renewals (defaults to half the lifetime).
        #[arg(long)]
        renew_after_secs: Option<u64>,
        /// Retry a failed request after this many seconds (omit to fail fast).
        #[arg(long)]
        retry_secs: Option<u64>,
        /// Maximum retry interval after exponential growth (defaults to retry-secs).
        #[arg(long)]
        retry_max_secs: Option<u64>,
        /// Write the last successful mapping as JSON (atomically).
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Delete the mapping recorded in --state-file before creating a new one.
        #[arg(long)]
        restore_state: bool,
    },
    /// Run the public side of a single-session reverse TCP tunnel.
    ReverseServer {
        #[arg(long)]
        control_listen: SocketAddr,
        #[arg(long)]
        public_listen: SocketAddr,
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Connect a private target to a reverse tunnel server.
    ReverseClient {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        target: String,
        #[arg(long)]
        token_file: PathBuf,
        /// Concurrent control sessions (1-64).
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=64))]
        sessions: u8,
    },
    /// Serve a multiplexed reverse tunnel on one control connection.
    ReverseMuxServer {
        #[arg(long)]
        control_listen: SocketAddr,
        #[arg(long)]
        public_listen: SocketAddr,
        #[arg(long)]
        token_file: PathBuf,
        /// Create a new private JSON file after listeners bind and options validate.
        /// Reports the selected ports when --control-listen/--public-listen use :0.
        #[arg(long)]
        ready_file: Option<PathBuf>,
        /// Concurrent public streams per control connection (1-1024).
        #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u16).range(1..=1024))]
        max_streams: u16,
        /// Close an idle public stream after this many seconds (1-86400).
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u32).range(1..=86400))]
        idle_timeout_secs: u32,
        /// TLS certificate chain for the control listener (requires --tls-key).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// TLS private key for the control listener (requires --tls-cert).
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// CA bundle used to require a client certificate (requires TLS).
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// TLS certificate chain for the public listener (requires --public-tls-key).
        #[arg(long)]
        public_tls_cert: Option<PathBuf>,
        /// TLS private key for the public listener (requires --public-tls-cert).
        #[arg(long)]
        public_tls_key: Option<PathBuf>,
        /// CA bundle that requires a client certificate on the public TLS listener.
        #[arg(long)]
        public_tls_client_ca: Option<PathBuf>,
        /// CIDR allowed to connect to the public listener (repeatable; empty allows all).
        #[arg(long = "allow-public-cidr", value_name = "CIDR")]
        allow_public_cidr: Vec<String>,
        /// Optional loopback HTTP listener that serves reverse mux Prometheus metrics.
        #[arg(long)]
        metrics_listen: Option<SocketAddr>,
        /// Maximum established control connections (1-65535).
        #[arg(long, default_value_t = 1024, value_parser = clap::value_parser!(u32).range(1..=65535))]
        max_controls: u32,
        /// Maximum public streams across all controls in this process (1-1000000).
        #[arg(long, default_value_t = 4096, value_parser = clap::value_parser!(u32).range(1..=1000000))]
        max_total_streams: u32,
        /// Maximum bytes in both directions per public stream; 0 is unlimited.
        #[arg(long, default_value_t = 0)]
        max_stream_bytes: u64,
        /// Optional UDP public listener; relays datagrams to the client's --udp-target.
        #[arg(long)]
        udp_listen: Option<SocketAddr>,
        /// Idle UDP association timeout in seconds (1-86400).
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=86400))]
        udp_idle_secs: u32,
        /// UDP receive-queue capacity in datagrams (16-65536).
        #[arg(long, default_value_t = 1024, value_parser = clap::value_parser!(u32).range(16..=65536))]
        udp_queue: u32,
        /// Per-association UDP packet rate in packets/second; 0 is unlimited.
        #[arg(long, default_value_t = 0)]
        udp_rate_pps: u64,
    },
    /// Connect a private target to a multiplexed reverse server.
    ReverseMuxClient {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        target: String,
        #[arg(long)]
        token_file: PathBuf,
        /// CA bundle for verifying the control server (enables TLS).
        #[arg(long)]
        tls_ca: Option<PathBuf>,
        /// TLS server name (required with --tls-ca).
        #[arg(long)]
        tls_server_name: Option<String>,
        /// Client certificate for mTLS (requires --tls-client-key).
        #[arg(long)]
        tls_client_cert: Option<PathBuf>,
        /// Client private key for mTLS (requires --tls-client-cert).
        #[arg(long)]
        tls_client_key: Option<PathBuf>,
        /// Optional UDP target for UDP datagrams arriving on the server's --udp-listen.
        #[arg(long)]
        udp_target: Option<String>,
        /// Treat public UDP datagrams as SOCKS5 UDP requests (multi-target mode).
        #[arg(long)]
        udp_socks5: bool,
        /// Allow SOCKS5 UDP targets on private/loopback addresses.
        #[arg(long)]
        udp_socks5_allow_private: bool,
        /// Restrict SOCKS5 UDP destinations to these CIDRs (repeatable).
        #[arg(long = "udp-allow-cidr", value_name = "CIDR")]
        udp_allow_cidr: Vec<String>,
    },
    /// Serve a cleartext HTTP/2 (h2c) CONNECT forward proxy.
    Http2Connect {
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        /// Allow private/loopback CONNECT destinations.
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
    },
    /// Subscribe to an IGD event URL; the callback server is external.
    UpnpSubscribe {
        #[arg(long)]
        description_url: String,
        #[arg(long)]
        callback: String,
        #[arg(long, default_value_t = 1800)]
        timeout_secs: u32,
    },
    /// Serve a local UPnP callback, subscribe, print events and renew.
    UpnpEvents {
        #[arg(long)]
        description_url: String,
        #[arg(long)]
        callback: String,
        #[arg(long, default_value_t = 1800)]
        timeout_secs: u32,
    },
    /// Unsubscribe an existing IGD event subscription.
    UpnpUnsubscribe {
        #[arg(long)]
        event_url: String,
        #[arg(long)]
        sid: String,
    },
    /// Discover UPnP IGDs with SSDP and print LOCATION candidates.
    UpnpDiscover {
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..=30))]
        timeout_secs: u64,
    },
    /// Request or delete a PCP UDP port mapping.
    PcpMap {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        internal_port: u16,
        #[arg(long, default_value_t = 0)]
        external_port: u16,
        #[arg(long, default_value_t = 3600)]
        lifetime_secs: u32,
        /// Delete the mapping instead of creating it.
        #[arg(long)]
        delete: bool,
        /// Keep renewing the mapping until Ctrl-C.
        #[arg(long)]
        renew: bool,
        /// Seconds between renewals (defaults to half the lifetime).
        #[arg(long)]
        renew_after_secs: Option<u64>,
        /// Retry a failed request after this many seconds (omit to fail fast).
        #[arg(long)]
        retry_secs: Option<u64>,
        /// Maximum retry interval after exponential growth (defaults to retry-secs).
        #[arg(long)]
        retry_max_secs: Option<u64>,
        /// Write the last successful mapping as JSON (atomically).
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Delete the mapping recorded in --state-file before creating a new one.
        #[arg(long)]
        restore_state: bool,
    },
    /// Request or delete a NAT-PMP UDP port mapping.
    NatMap {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        internal_port: u16,
        #[arg(long, default_value_t = 0)]
        external_port: u16,
        #[arg(long, default_value_t = 3600)]
        lifetime_secs: u32,
        /// Delete the mapping instead of creating it.
        #[arg(long)]
        delete: bool,
        /// Keep renewing the mapping until Ctrl-C.
        #[arg(long)]
        renew: bool,
        /// Seconds between renewals (defaults to half the lifetime).
        #[arg(long)]
        renew_after_secs: Option<u64>,
        /// Retry a failed request after this many seconds (omit to fail fast).
        #[arg(long)]
        retry_secs: Option<u64>,
        /// Maximum retry interval after exponential growth (defaults to retry-secs).
        #[arg(long)]
        retry_max_secs: Option<u64>,
        /// Write the last successful mapping as JSON (atomically).
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Delete the mapping recorded in --state-file before creating a new one.
        #[arg(long)]
        restore_state: bool,
    },
    /// Run the control API and embedded administration interface.
    Server {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[arg(long, default_value = "state/controller")]
        state: PathBuf,
        #[arg(long)]
        admin_password_file: Option<PathBuf>,
        /// Append-only controller recovery log (defaults to STATE/recovery.log).
        #[arg(long)]
        recovery_log: Option<PathBuf>,
        /// Maximum agent sync requests per durable commit; 1 disables coalescing.
        #[arg(long,default_value_t=16,value_parser=clap::value_parser!(u8).range(1..=16))]
        sync_batch_size: u8,
        /// Acknowledge that a TLS reverse proxy protects a non-loopback listener.
        #[arg(long)]
        behind_tls_proxy: bool,
        /// Keep each server's block records this many days after their latest
        /// change (STATE/blocks.sqlite, outside backups and the recovery log).
        #[arg(long,default_value_t=30,value_parser=clap::value_parser!(u32).range(1..=365))]
        block_record_days: u32,
        /// Keep at most this many block records per server, oldest change first to go.
        #[arg(long,default_value_t=10000,value_parser=clap::value_parser!(u32).range(100..=100000))]
        block_records_per_node: u32,
    },
    /// Enroll once, then synchronize configuration and meter real traffic.
    Agent {
        #[arg(long)]
        controller: String,
        #[arg(long)]
        node_id: String,
        #[arg(long, default_value = "state/agent")]
        state: PathBuf,
        #[arg(long)]
        enrollment_token_file: Option<PathBuf>,
        #[arg(long)]
        ca_certificate: Option<PathBuf>,
        /// Directory of local TLS certificate/key profiles (defaults to STATE/tls).
        #[arg(long)]
        tls_directory: Option<PathBuf>,
        #[arg(long,default_value_t=5,value_parser=clap::value_parser!(u64).range(1..=300))]
        poll_seconds: u64,
        /// Connect to this HOST:PORT instead of the controller host's own
        /// address, e.g. a TCP relay; repeat for fallbacks tried in order.
        /// TLS still verifies the controller's name end to end.
        #[arg(long = "controller-address", value_name = "HOST:PORT")]
        controller_addresses: Vec<String>,
        /// Send every controller request through this proxy: http://host:port
        /// (HTTP CONNECT), socks5://host:port (this server resolves the
        /// controller's name) or socks5h://host:port (the proxy resolves it).
        /// TLS still verifies the controller's name end to end. Environment
        /// proxy variables are never used.
        #[arg(long, value_name = "URL", conflicts_with = "controller_addresses")]
        controller_proxy: Option<String>,
        /// SOCKS5 user name and password for --controller-proxy, one per
        /// line, in a file only the agent's user can read (mode 0600). Each
        /// is 1 to 255 bytes; together at most 234 bytes with socks5://,
        /// or 249 less the length of the panel's host name with socks5h://
        /// (a non-ASCII name counts in its ASCII xn-- form; 246 when the
        /// panel URL is an IPv4 address, 234 for IPv6).
        #[arg(long, value_name = "PATH", requires = "controller_proxy")]
        controller_proxy_credentials_file: Option<PathBuf>,
    },
    /// Run the same forwarding engine without a controller.
    Standalone {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "state/standalone/agent.sqlite")]
        database: PathBuf,
        /// Directory of local TLS profiles, required for private certificates.
        #[arg(long)]
        tls_directory: Option<PathBuf>,
        /// Reload versioned JSON every two seconds; invalid updates keep the prior version.
        #[arg(long)]
        watch: bool,
    },
    /// Validate a node configuration without opening listeners.
    Validate {
        #[arg(long)]
        config: PathBuf,
    },
    /// Create a consistent SQLite backup with private file permissions.
    Backup {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Set a new random password for a controller user while the controller
    /// is stopped. Writes it to a private file and never prints it; the
    /// user's sessions and API tokens are revoked.
    ResetPassword {
        #[arg(long, visible_alias = "state-dir", default_value = "state/controller")]
        state: PathBuf,
        /// The controller's recovery log (defaults to STATE/recovery.log, as for `server`).
        #[arg(long)]
        recovery_log: Option<PathBuf>,
        /// Username whose password is replaced, e.g. admin.
        #[arg(long)]
        user: String,
        /// Private file for the new password (defaults to STATE/USER-password.secret);
        /// an existing file is replaced.
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Restore a controller backup by replaying its latest log and head manifest.
    Restore {
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        recovery_log: PathBuf,
        /// New private state directory; must not already exist.
        #[arg(long)]
        output: PathBuf,
    },
    /// Print locally admitted payload counters; never prints credentials.
    Usage {
        #[arg(long)]
        database: PathBuf,
    },
}

fn retry_policy(
    initial: Option<u64>,
    max: Option<u64>,
) -> Result<Option<relay_platform::nat::RetryPolicy>> {
    match initial {
        Some(seconds) => {
            let max = max.unwrap_or(seconds);
            Ok(Some(relay_platform::nat::RetryPolicy::new(
                Duration::from_secs(seconds),
                Duration::from_secs(max),
            )?))
        }
        None => {
            if max.is_some() {
                anyhow::bail!("retry-max-secs requires retry-secs");
            }
            Ok(None)
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "relay=info,relay_platform=info".into()),
        )
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(relay_platform::logs::Capture)
        .init();
    let cli = Cli::parse();
    let stop = CancellationToken::new();
    let signal = stop.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        signal.cancel();
    });
    match cli.command {
        Command::UpnpMap {
            description_url,
            internal_client,
            internal_port,
            external_port,
            lifetime_secs,
            delete,
            renew,
            renew_after_secs,
            retry_secs,
            retry_max_secs,
            state_file,
            restore_state,
        } => {
            if restore_state && !delete {
                let path = state_file
                    .as_ref()
                    .context("--restore-state requires --state-file")?;
                if let Some(previous) =
                    relay_platform::state::read_json::<relay_platform::upnp::Mapping>(path)?
                    && (previous.internal_port != internal_port
                        || previous.external_port != external_port)
                {
                    relay_platform::upnp::map(
                        &description_url,
                        &internal_client,
                        previous.internal_port,
                        previous.external_port,
                        0,
                        true,
                    )
                    .await?;
                    relay_platform::state::remove_if_present(path)?;
                }
            }
            if renew && !delete {
                let after = renew_after_secs
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_secs(u64::from((lifetime_secs / 2).max(1))));
                let cancel = CancellationToken::new();
                let stop = cancel.clone();
                let task = relay_platform::upnp::maintain(
                    &description_url,
                    &internal_client,
                    internal_port,
                    external_port,
                    lifetime_secs,
                    after,
                    retry_policy(retry_secs, retry_max_secs)?,
                    stop,
                    move |mapping| {
                        println!("{}", serde_json::to_string(mapping).unwrap_or_default());
                        if let Some(path) = &state_file {
                            let _ = relay_platform::state::write_json_atomic(path, mapping);
                        }
                    },
                );
                tokio::select! {
                    result = task => result,
                    _ = tokio::signal::ctrl_c() => { cancel.cancel(); Ok(()) }
                }?;
            } else {
                let mapping = relay_platform::upnp::map(
                    &description_url,
                    &internal_client,
                    internal_port,
                    external_port,
                    lifetime_secs,
                    delete,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&mapping)?);
                if let Some(path) = &state_file {
                    if delete {
                        relay_platform::state::remove_if_present(path)?;
                    } else {
                        relay_platform::state::write_json_atomic(path, &mapping)?;
                    }
                }
            }
        }
        Command::ReverseServer {
            control_listen,
            public_listen,
            token_file,
        } => {
            let token = std::fs::read_to_string(&token_file)?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            let control = tokio::net::TcpListener::bind(control_listen).await?;
            let public = tokio::net::TcpListener::bind(public_listen).await?;
            relay_platform::reverse::serve(control, public, token).await?;
        }
        Command::ReverseClient {
            server,
            target,
            token_file,
            sessions,
        } => {
            let token = std::fs::read_to_string(&token_file)?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            relay_platform::reverse::client_pool(server, target, token, usize::from(sessions))
                .await?;
        }
        Command::ReverseMuxServer {
            control_listen,
            public_listen,
            token_file,
            ready_file,
            max_streams,
            idle_timeout_secs,
            tls_cert,
            tls_key,
            tls_client_ca,
            public_tls_cert,
            public_tls_key,
            public_tls_client_ca,
            allow_public_cidr,
            metrics_listen,
            max_controls,
            max_total_streams,
            max_stream_bytes,
            udp_listen,
            udp_idle_secs,
            udp_queue,
            udp_rate_pps,
        } => {
            let token = std::fs::read_to_string(&token_file)?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            ensure!(
                !token.is_empty() && token.len() <= 256,
                "reverse token must be 1..256 bytes"
            );
            relay_platform::reverse_mux::set_max_controls(max_controls);
            relay_platform::reverse_mux::set_max_total_streams(max_total_streams);
            relay_platform::reverse_mux::set_max_stream_bytes(max_stream_bytes);
            relay_platform::reverse_mux::set_udp_idle_secs(u64::from(udp_idle_secs));
            relay_platform::reverse_mux::set_udp_queue_capacity(udp_queue);
            relay_platform::reverse_mux::set_udp_rate_pps(udp_rate_pps);
            let control = tokio::net::TcpListener::bind(control_listen).await?;
            let public = tokio::net::TcpListener::bind(public_listen).await?;
            let udp = match udp_listen {
                Some(address) => Some(std::sync::Arc::new(
                    tokio::net::UdpSocket::bind(address).await?,
                )),
                None => None,
            };
            if udp.is_some() && max_controls != 1 {
                anyhow::bail!("--udp-listen currently requires --max-controls 1");
            }
            let metrics_address = if let Some(address) = metrics_listen {
                let listener = tokio::net::TcpListener::bind(address).await?;
                let address = listener.local_addr()?;
                tokio::spawn(serve_mux_metrics(listener));
                Some(address)
            } else {
                None
            };
            let allow_public = allow_public_cidr
                .iter()
                .map(|value| {
                    value
                        .parse::<ipnet::IpNet>()
                        .with_context(|| format!("invalid public CIDR {value}"))
                })
                .collect::<Result<Vec<_>>>()?;
            let public_tls = match (public_tls_cert, public_tls_key, public_tls_client_ca) {
                (Some(cert), Some(key), Some(ca)) => Some(
                    relay_platform::reverse_mux::tls_acceptor_with_client_ca(&cert, &key, &ca)?,
                ),
                (Some(cert), Some(key), None) => {
                    Some(relay_platform::reverse_mux::tls_acceptor(&cert, &key)?)
                }
                (None, None, None) => None,
                (None, None, Some(_)) => anyhow::bail!(
                    "--public-tls-client-ca requires --public-tls-cert and --public-tls-key"
                ),
                _ => anyhow::bail!(
                    "--public-tls-cert, --public-tls-key and --public-tls-client-ca must be paired"
                ),
            };
            let control_tls = match (tls_cert, tls_key, tls_client_ca) {
                (Some(cert), Some(key), client_ca) => Some(match client_ca {
                    Some(ca) => {
                        relay_platform::reverse_mux::tls_acceptor_with_client_ca(&cert, &key, &ca)?
                    }
                    None => relay_platform::reverse_mux::tls_acceptor(&cert, &key)?,
                }),
                (None, None, None) => None,
                _ => anyhow::bail!(
                    "--tls-cert, --tls-key and --tls-client-ca require both certificate and key"
                ),
            };
            if let Some(path) = ready_file {
                // Consumers wait for a complete JSON document and monitor the
                // process too. Never overwrite a stale file or a symlink.
                write_secret(
                    &path,
                    &serde_json::to_vec(&serde_json::json!({
                        "state": "listeners_bound",
                        "version": env!("CARGO_PKG_VERSION"),
                        "pid": std::process::id(),
                        "control_listen": control.local_addr()?,
                        "public_listen": public.local_addr()?,
                        "udp_listen": udp.as_ref().map(|s| s.local_addr()).transpose()?,
                        "metrics_listen": metrics_address,
                    }))?,
                )?;
            }
            match control_tls {
                Some(acceptor) => {
                    if let Some(udp) = udp {
                        relay_platform::reverse_mux::serve_mux_tls_public_udp(
                            control,
                            public,
                            token,
                            acceptor,
                            public_tls,
                            Some(udp),
                            usize::from(max_streams),
                            u64::from(idle_timeout_secs),
                            allow_public.clone(),
                        )
                        .await?;
                    } else if let Some(public_acceptor) = public_tls {
                        relay_platform::reverse_mux::serve_mux_tls_public(
                            control,
                            public,
                            token,
                            acceptor,
                            Some(public_acceptor),
                            usize::from(max_streams),
                            u64::from(idle_timeout_secs),
                            allow_public.clone(),
                        )
                        .await?;
                    } else {
                        relay_platform::reverse_mux::serve_mux_tls(
                            control,
                            public,
                            token,
                            acceptor,
                            usize::from(max_streams),
                            u64::from(idle_timeout_secs),
                            allow_public.clone(),
                        )
                        .await?;
                    }
                }
                None => {
                    if let Some(udp) = udp {
                        if let Some(public_acceptor) = public_tls {
                            relay_platform::reverse_mux::serve_mux_public_tls_udp(
                                control,
                                public,
                                token,
                                public_acceptor,
                                udp,
                                usize::from(max_streams),
                                u64::from(idle_timeout_secs),
                                allow_public.clone(),
                            )
                            .await?;
                        } else {
                            relay_platform::reverse_mux::serve_mux_plain_udp(
                                control,
                                public,
                                token,
                                udp,
                                usize::from(max_streams),
                                u64::from(idle_timeout_secs),
                                allow_public.clone(),
                            )
                            .await?;
                        }
                    } else if let Some(public_acceptor) = public_tls {
                        relay_platform::reverse_mux::serve_mux_public_tls(
                            control,
                            public,
                            token,
                            public_acceptor,
                            usize::from(max_streams),
                            u64::from(idle_timeout_secs),
                            allow_public.clone(),
                        )
                        .await?;
                    } else {
                        relay_platform::reverse_mux::serve_mux_with_options(
                            control,
                            public,
                            token,
                            usize::from(max_streams),
                            u64::from(idle_timeout_secs),
                            allow_public.clone(),
                        )
                        .await?;
                    }
                }
            }
        }
        Command::ReverseMuxClient {
            server,
            target,
            token_file,
            tls_ca,
            tls_server_name,
            tls_client_cert,
            tls_client_key,
            udp_target,
            udp_socks5,
            udp_socks5_allow_private,
            udp_allow_cidr,
        } => {
            let token = std::fs::read_to_string(&token_file)?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if udp_socks5 && udp_target.is_some() {
                anyhow::bail!("--udp-socks5 and --udp-target cannot be combined");
            }
            if udp_socks5_allow_private && !udp_socks5 {
                anyhow::bail!("--udp-socks5-allow-private requires --udp-socks5");
            }
            if !udp_allow_cidr.is_empty() && !udp_socks5 {
                anyhow::bail!("--udp-allow-cidr requires --udp-socks5");
            }
            let udp_allow = udp_allow_cidr
                .iter()
                .map(|value| {
                    value
                        .parse::<ipnet::IpNet>()
                        .with_context(|| format!("invalid UDP allow CIDR {value}"))
                })
                .collect::<Result<Vec<_>>>()?;
            let tls = match (tls_ca, tls_server_name, tls_client_cert, tls_client_key) {
                (Some(ca), Some(name), Some(cert), Some(key)) => {
                    Some(relay_platform::reverse_mux::tls_connector_with_identity(
                        &ca, &name, &cert, &key,
                    )?)
                }
                (Some(ca), Some(name), None, None) => {
                    Some(relay_platform::reverse_mux::tls_connector(&ca, &name)?)
                }
                (None, None, None, None) => None,
                _ => anyhow::bail!(
                    "--tls-ca/--tls-server-name and --tls-client-cert/--tls-client-key must be paired"
                ),
            };
            loop {
                let result = match &tls {
                    Some((connector, name)) => {
                        if udp_socks5 {
                            relay_platform::reverse_mux::client_mux_tls_udp_socks5_with_allowlist(
                                server,
                                target.clone(),
                                token.clone(),
                                connector.clone(),
                                name.clone(),
                                udp_socks5_allow_private,
                                udp_allow.clone(),
                            )
                            .await
                        } else {
                            relay_platform::reverse_mux::client_mux_tls_udp(
                                server,
                                target.clone(),
                                token.clone(),
                                connector.clone(),
                                name.clone(),
                                udp_target.clone(),
                            )
                            .await
                        }
                    }
                    None => {
                        if udp_socks5 {
                            relay_platform::reverse_mux::client_mux_udp_socks5_with_allowlist(
                                server,
                                target.clone(),
                                token.clone(),
                                udp_socks5_allow_private,
                                udp_allow.clone(),
                            )
                            .await
                        } else {
                            relay_platform::reverse_mux::client_mux_udp(
                                server,
                                target.clone(),
                                token.clone(),
                                udp_target.clone(),
                            )
                            .await
                        }
                    }
                };
                if let Err(error) = result {
                    tracing::warn!(%error, "reverse mux client ended; reconnecting");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        Command::Http2Connect {
            listen,
            username,
            password,
            allow_private,
            tls_cert,
            tls_key,
            tls_client_ca,
        } => {
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let config = relay_platform::http_connect::ServerConfig {
                username,
                password,
                allow_private_destinations: allow_private,
            };
            match (tls_cert, tls_key, tls_client_ca) {
                (Some(cert), Some(key), ca) => {
                    let acceptor =
                        relay_platform::http2_connect::tls_acceptor_h2(&cert, &key, ca.as_deref())?;
                    relay_platform::http2_connect::serve_tls(listener, config, acceptor).await?;
                }
                (None, None, None) => {
                    relay_platform::http2_connect::serve(listener, config).await?;
                }
                _ => anyhow::bail!("--tls-cert and --tls-key must be supplied together"),
            }
        }
        Command::UpnpSubscribe {
            description_url,
            callback,
            timeout_secs,
        } => {
            let subscription =
                relay_platform::upnp::subscribe(&description_url, &callback, timeout_secs).await?;
            println!("{}", serde_json::to_string_pretty(&subscription)?);
        }
        Command::UpnpEvents {
            description_url,
            callback,
            timeout_secs,
        } => {
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let task = relay_platform::upnp::run_events(
                &description_url,
                &callback,
                timeout_secs,
                stop,
                |event| println!("{}", serde_json::to_string(event).unwrap_or_default()),
            );
            let signal_cancel = cancel.clone();
            let signal = tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                signal_cancel.cancel();
            });
            let subscription = task.await?;
            signal.abort();
            println!("{}", serde_json::to_string_pretty(&subscription)?);
        }
        Command::UpnpUnsubscribe { event_url, sid } => {
            relay_platform::upnp::unsubscribe(&event_url, &sid).await?;
            println!("{}", serde_json::json!({"ok": true}));
        }
        Command::UpnpDiscover { timeout_secs } => {
            let found = relay_platform::upnp::discover(Duration::from_secs(timeout_secs)).await?;
            println!("{}", serde_json::to_string_pretty(&found)?);
        }
        Command::PcpMap {
            gateway,
            internal_port,
            external_port,
            lifetime_secs,
            delete,
            renew,
            renew_after_secs,
            retry_secs,
            retry_max_secs,
            state_file,
            restore_state,
        } => {
            let gateway = relay_platform::pcp::gateway_from(&gateway)?;
            let lifetime = if delete { 0 } else { lifetime_secs };
            if restore_state && !delete {
                let path = state_file
                    .as_ref()
                    .context("--restore-state requires --state-file")?;
                if let Some(previous) =
                    relay_platform::state::read_json::<relay_platform::pcp::Mapping>(path)?
                    && (previous.internal_port != internal_port
                        || previous.external_port != external_port)
                {
                    relay_platform::pcp::map(
                        gateway,
                        previous.internal_port,
                        previous.external_port,
                        0,
                    )
                    .await?;
                    relay_platform::state::remove_if_present(path)?;
                }
            }
            if renew && !delete {
                let after = renew_after_secs
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_secs(u64::from((lifetime_secs / 2).max(1))));
                let cancel = CancellationToken::new();
                let stop = cancel.clone();
                let task = relay_platform::pcp::maintain(
                    gateway,
                    internal_port,
                    external_port,
                    lifetime,
                    after,
                    retry_policy(retry_secs, retry_max_secs)?,
                    stop,
                    move |mapping| {
                        println!("{}", serde_json::to_string(mapping).unwrap_or_default());
                        if let Some(path) = &state_file {
                            let _ = relay_platform::state::write_json_atomic(path, mapping);
                        }
                    },
                );
                tokio::select! {
                    result = task => result,
                    _ = tokio::signal::ctrl_c() => { cancel.cancel(); Ok(()) }
                }?;
            } else {
                let mapping =
                    relay_platform::pcp::map(gateway, internal_port, external_port, lifetime)
                        .await?;
                println!("{}", serde_json::to_string_pretty(&mapping)?);
                if let Some(path) = &state_file {
                    if delete {
                        relay_platform::state::remove_if_present(path)?;
                    } else {
                        relay_platform::state::write_json_atomic(path, &mapping)?;
                    }
                }
            }
        }
        Command::NatMap {
            gateway,
            internal_port,
            external_port,
            lifetime_secs,
            delete,
            renew,
            renew_after_secs,
            retry_secs,
            retry_max_secs,
            state_file,
            restore_state,
        } => {
            let gateway = relay_platform::nat::gateway_from(&gateway)?;
            relay_platform::nat::validate_ports(internal_port, external_port)?;
            relay_platform::nat::validate_lifetime(lifetime_secs)?;
            let lifetime = if delete { 0 } else { lifetime_secs };
            if restore_state && !delete {
                let path = state_file
                    .as_ref()
                    .context("--restore-state requires --state-file")?;
                if let Some(previous) =
                    relay_platform::state::read_json::<relay_platform::nat::Mapping>(path)?
                    && (previous.internal_port != internal_port
                        || previous.external_port != external_port)
                {
                    relay_platform::nat::map(
                        gateway,
                        previous.internal_port,
                        previous.external_port,
                        0,
                    )
                    .await?;
                    relay_platform::state::remove_if_present(path)?;
                }
            }
            if renew && !delete {
                let after = renew_after_secs
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_secs(u64::from((lifetime_secs / 2).max(1))));
                let cancel = CancellationToken::new();
                let stop = cancel.clone();
                let task = relay_platform::nat::maintain(
                    gateway,
                    internal_port,
                    external_port,
                    lifetime,
                    after,
                    retry_policy(retry_secs, retry_max_secs)?,
                    stop,
                    move |mapping| {
                        println!("{}", serde_json::to_string(mapping).unwrap_or_default());
                        if let Some(path) = &state_file {
                            let _ = relay_platform::state::write_json_atomic(path, mapping);
                        }
                    },
                );
                tokio::select! {
                    result = task => result,
                    _ = tokio::signal::ctrl_c() => {
                        cancel.cancel();
                        Ok(())
                    }
                }?;
            } else {
                let mapping =
                    relay_platform::nat::map(gateway, internal_port, external_port, lifetime)
                        .await?;
                println!("{}", serde_json::to_string_pretty(&mapping)?);
                if let Some(path) = &state_file {
                    if delete {
                        relay_platform::state::remove_if_present(path)?;
                    } else {
                        relay_platform::state::write_json_atomic(path, &mapping)?;
                    }
                }
            }
        }
        Command::MptcpInfo => {
            println!(
                "{}",
                serde_json::to_string_pretty(&relay_platform::mptcp::detect())?
            );
        }
        Command::BuildInfo => {
            // Bump the relevant contract before an incompatible persisted-state
            // change. Deployment rollback requires exact contract equality and
            // never restores older state or recovery logs.
            println!(
                "{}",
                serde_json::json!({
                    "product": "relay-platform",
                    "version": env!("CARGO_PKG_VERSION"),
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "deployment_format": 1,
                    "state_contract": {"controller": 2, "agent": 2},
                    "controller_schema": 5
                })
            );
        }
        Command::Server {
            listen,
            state,
            admin_password_file,
            recovery_log,
            sync_batch_size,
            behind_tls_proxy,
            block_record_days,
            block_records_per_node,
        } => {
            ensure!(
                listen.ip().is_loopback() || behind_tls_proxy,
                "a non-loopback control listener requires --behind-tls-proxy and an HTTPS reverse proxy"
            );
            let trusted_proxies = match std::env::var("RELAY_TRUSTED_PROXIES") {
                Ok(value) if !value.is_empty() => value
                    .split(',')
                    .map(|ip| ip.trim().parse())
                    .collect::<Result<Vec<_>, _>>()
                    .context("RELAY_TRUSTED_PROXIES requires comma-separated IP addresses")?,
                Ok(_) | Err(std::env::VarError::NotPresent) => vec![],
                Err(error) => return Err(error.into()),
            };
            private_directory(&state)?;
            let store = Store::open(&state.join("controller.sqlite"))?;
            let _instance = store.lock_instance()?;
            store
                .enable_recovery_log(&recovery_log.unwrap_or_else(|| state.join("recovery.log")))?;
            store.set_kind("controller")?;
            store.enable_history(&state.join("history.sqlite"))?;
            // A block-record file that cannot be used is logged and the
            // controller runs without records.
            store.enable_block_records(
                &state.join("blocks.sqlite"),
                relay_platform::connections::Retention {
                    days: block_record_days,
                    per_node: block_records_per_node,
                },
            );
            if store.needs_bootstrap()? {
                let password_path =
                    admin_password_file.unwrap_or_else(|| state.join("admin-password.secret"));
                if !password_path.exists() {
                    write_secret(&password_path, secret().as_bytes())?;
                }
                let password = std::fs::read_to_string(&password_path)?;
                store.bootstrap(password.trim())?;
                tracing::info!(username="admin",password_file=%password_path.display(),"administrator initialized; password is stored in the private file");
            }
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(address=%listener.local_addr()?,"controller listening");
            tokio::spawn(relay_platform::store::backups::run(
                store.clone(),
                stop.clone(),
            ));
            tokio::spawn(relay_platform::alerts::run(
                store.clone(),
                Duration::from_secs(2),
                stop.clone(),
            ));
            tokio::spawn(relay_platform::commerce::run_entitlements(
                store.clone(),
                Duration::from_secs(60),
                stop.clone(),
            ));
            tokio::spawn(relay_platform::federation::run(
                store.clone(),
                Duration::from_secs(60),
                stop.clone(),
            ));
            // Saved-chain refreshes move on as soon as their servers report.
            tokio::spawn(relay_platform::chain::run(
                store.clone(),
                Duration::from_secs(2),
                stop.clone(),
            ));
            // Provider DNS: every 30 s, after the 90 s heartbeat window so that
            // agents report before their health gates are judged.
            tokio::spawn(relay_platform::dns::run(
                store.clone(),
                Duration::from_secs(30),
                Duration::from_secs(90),
                stop.clone(),
            ));
            let history = tokio::spawn(relay_platform::history::run(
                store.clone(),
                Duration::from_secs(60),
                stop.clone(),
            ));
            axum::serve(
                listener,
                api::router(
                    AppState::new(store)
                        .with_trusted_proxies(trusted_proxies)
                        .with_sync_batch_size(sync_batch_size as usize)?
                        .with_shutdown(stop.clone()),
                )
                .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(stop.clone().cancelled_owned())
            .await?;
            // The last minute of buckets is written once the listener stops.
            stop.cancel();
            let _ = history.await;
        }
        Command::ResetPassword {
            state,
            recovery_log,
            user,
            password_file,
        } => {
            let report = reset_password(&state, recovery_log, &user, password_file)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Restore {
            backup,
            recovery_log,
            output,
        } => {
            let report =
                relay_platform::journal::restore_controller(&backup, &recovery_log, &output)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Agent {
            controller,
            node_id,
            state,
            enrollment_token_file,
            ca_certificate,
            tls_directory,
            poll_seconds,
            controller_addresses,
            controller_proxy,
            controller_proxy_credentials_file,
        } => {
            private_directory(&state)?;
            let store = Store::open(&state.join("agent.sqlite"))?;
            agent::run(
                store,
                AgentOptions {
                    controller,
                    node_id,
                    enrollment_token_file,
                    ca_certificate,
                    tls_directory: Some(tls_directory.unwrap_or_else(|| state.join("tls"))),
                    poll_interval: Duration::from_secs(poll_seconds),
                    controller_addresses,
                    controller_proxy: controller_proxy.map(|url| agent::ControllerProxy {
                        url,
                        credentials_file: controller_proxy_credentials_file,
                    }),
                },
                stop,
            )
            .await?;
        }
        Command::Standalone {
            config,
            database,
            tls_directory,
            watch,
        } => {
            let store = Store::open(&database)?;
            let _instance = store.lock_instance()?;
            store.set_kind("agent")?;
            let engine = Engine::with_tls_directory(store, tls_directory);
            let initial = read_config(&config).await?;
            engine.apply(initial).await?;
            tracing::info!(
                revision = engine.revision().await,
                "standalone configuration active"
            );
            loop {
                tokio::select! {biased;_=stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(2)),if watch=>{
                    match read_config(&config).await {Ok(update)=>if let Err(error)=engine.apply(update).await{tracing::warn!(%error,"reload rejected; previous revision remains active");},Err(error)=>tracing::warn!(%error,"cannot read configuration; previous revision remains active")}
                }}
            }
            engine.shutdown().await?;
        }
        Command::Validate { config } => {
            read_config(&config).await?.validate()?;
            println!("configuration valid");
        }
        Command::Backup { database, output } => {
            ensure!(database.exists(), "source database does not exist");
            if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                private_directory(parent)?;
            }
            Store::open(&database)?.backup(&output)?;
            println!("backup created: {}", output.display());
        }
        Command::Usage { database } => {
            ensure!(database.exists(), "database does not exist");
            println!(
                "{}",
                serde_json::to_string_pretty(&Store::open(&database)?.agent_usage(false)?)?
            );
        }
    }
    Ok(())
}
/// `relay reset-password`. Writes go through the store's recovery log like
/// any controller write, so a later `relay restore` replays the reset.
fn reset_password(
    state: &Path,
    recovery_log: Option<PathBuf>,
    user: &str,
    password_file: Option<PathBuf>,
) -> Result<serde_json::Value> {
    ensure!(relay_platform::model::identifier(user), "invalid username");
    let database = state.join("controller.sqlite");
    ensure!(
        database.is_file(),
        "{} has no controller database",
        state.display()
    );
    // Opening the database as another account (often root) would leave files
    // the service account cannot open, so the controller would not start.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&database)?.uid();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let effective = unsafe { nix::libc::geteuid() };
        ensure!(
            owner == effective,
            "run reset-password as the account that owns {} (uid {owner}), e.g. with sudo -u",
            database.display()
        );
    }
    let store = Store::open(&database)?;
    let _instance = store
        .lock_instance()
        .context("stop the controller before resetting a password")?;
    ensure!(
        store.metadata("kind")?.as_deref() == Some("controller"),
        "{} is not a controller database",
        database.display()
    );
    store
        .enable_recovery_log(&recovery_log.unwrap_or_else(|| state.join("recovery.log")))
        .context("open the controller's recovery log (pass the server's --recovery-log if it is elsewhere)")?;
    ensure!(!store.needs_bootstrap()?, "the controller has no users yet");
    let path = password_file.unwrap_or_else(|| state.join(format!("{user}-password.secret")));
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .context("password file needs a file name")?
        .to_string_lossy();
    // The new password is durable in a private file before it is committed.
    let temporary = directory.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
    let password = secret();
    write_secret(&temporary, password.as_bytes())?;
    let reset = match store.reset_password_offline(user, &password) {
        Ok(reset) => reset,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
    };
    std::fs::rename(&temporary, &path)
        .and_then(|()| std::fs::File::open(directory)?.sync_all())
        .with_context(|| {
            format!(
                "the password was changed; it is in {} because it could not be moved to {}",
                temporary.display(),
                path.display()
            )
        })?;
    Ok(serde_json::json!({
        "user": reset.username,
        "user_id": reset.user_id,
        "password_file": path,
        "revoked_sessions": reset.revoked_sessions,
        "revoked_api_tokens": reset.revoked_api_tokens,
        "disabled": reset.disabled,
    }))
}
async fn read_config(path: &PathBuf) -> Result<NodeConfig> {
    serde_json::from_slice(&tokio::fs::read(path).await?).context("invalid configuration JSON")
}
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=terminate.recv()=>{}}
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn serve_mux_metrics(listener: tokio::net::TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            let body = relay_platform::reverse_mux::metrics_text();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}
