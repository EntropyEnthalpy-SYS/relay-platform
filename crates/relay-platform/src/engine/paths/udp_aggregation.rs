//! Authenticated transport for one edge of one approved path.
use super::Identity;
use anyhow::Result;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, ServerConfig, TransportConfig};
use std::sync::Arc;

const ALPN: &[u8] = b"relay-udp-agg/1";

fn server(
    identity: &Identity,
    peer: Vec<u8>,
    transport: Arc<TransportConfig>,
) -> Result<ServerConfig> {
    let mut tls = (**identity.server(vec![peer])?.config()).clone();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.migration(false).transport_config(transport);
    Ok(config)
}

fn client(
    identity: &Identity,
    peer: Vec<u8>,
    transport: Arc<TransportConfig>,
) -> Result<ClientConfig> {
    let mut tls = (**identity.client(peer)?.config()).clone();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport);
    Ok(config)
}

#[cfg(test)]
mod tests;
