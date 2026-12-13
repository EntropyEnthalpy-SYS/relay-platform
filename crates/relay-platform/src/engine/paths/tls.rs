//! TLS 1.3 raw public keys. The authenticated control channel, not a DNS
//! name or a shared CA, binds an ephemeral signing key to a neighbor.
use anyhow::{Context, Result};
use std::sync::Arc;
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
        SignatureScheme,
        client::{
            AlwaysResolvesClientRawPublicKeys,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{
            ring::{default_provider, sign::any_supported_type},
            verify_tls13_signature_with_raw_key,
        },
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
        server::{
            AlwaysResolvesServerRawPublicKeys,
            danger::{ClientCertVerified, ClientCertVerifier},
        },
        sign::CertifiedKey,
        version::TLS13,
    },
};

#[derive(Clone)]
pub(crate) struct Identity(Arc<CertifiedKey>);

impl Identity {
    pub(crate) fn new() -> Result<Self> {
        let bytes =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("cannot generate path signing key"))?;
        let key = any_supported_type(&PrivatePkcs8KeyDer::from(bytes.as_ref()).into())?;
        let public = key
            .public_key()
            .context("missing path public key")?
            .as_ref()
            .to_vec();
        Ok(Self(Arc::new(CertifiedKey::new(vec![public.into()], key))))
    }
    pub(super) fn public(&self) -> Vec<u8> {
        self.0.cert[0].as_ref().to_vec()
    }
    pub(super) fn server(&self, peers: Vec<Vec<u8>>) -> Result<TlsAcceptor> {
        let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(Arc::new(Pins(peers)))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                self.0.clone(),
            )));
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config).into())
    }
    pub(super) fn client(&self, peer: Vec<u8>) -> Result<TlsConnector> {
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pins(vec![peer])))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                self.0.clone(),
            )));
        Ok(Arc::new(config).into())
    }
}

#[derive(Debug)]
struct Pins(Vec<Vec<u8>>);
impl Pins {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        if !self.0.iter().any(|pin| pin.as_slice() == cert.as_ref()) {
            return Err(Error::General("unapproved path peer".into()));
        }
        Ok(())
    }
}

macro_rules! raw_signatures {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("paths require TLS 1.3".into()))
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature_with_raw_key(
                msg,
                &cert.as_ref().into(),
                dss,
                &default_provider().signature_verification_algorithms,
            )
        }
    };
}
impl ServerCertVerifier for Pins {
    raw_signatures!();
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(cert)?;
        Ok(ServerCertVerified::assertion())
    }
}
impl ClientCertVerifier for Pins {
    raw_signatures!();
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(cert)?;
        Ok(ClientCertVerified::assertion())
    }
}
