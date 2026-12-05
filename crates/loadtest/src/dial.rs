//! How a fake node dials the controller: with the agent's own connector (the default, so that
//! connections behave as a real node's), or, for an experiment, the same TLS with `TCP_NODELAY`
//! set on the node's side (`--tcp-nodelay`): the agent's connector leaves Nagle's algorithm on.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tonic::transport::Channel;
use torngat_proto::v1::control_client::ControlClient;

pub enum Dial {
    Agent(torngat_agent::Connector),
    NoDelay {
        tls: tokio_rustls::TlsConnector,
        addr: String,
    },
}

impl std::fmt::Debug for Dial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Dial::Agent(_) => "Dial::Agent",
            Dial::NoDelay { .. } => "Dial::NoDelay",
        })
    }
}

impl Dial {
    /// For the node of `cfg` (a file key): the agent's connector, or the experiment's.
    pub fn new(
        cfg: &torngat_agent::AgentConfig,
        key_pem: &[u8],
        nodelay: bool,
    ) -> Result<Self, String> {
        if !nodelay {
            return torngat_agent::Connector::new(cfg)
                .map(Dial::Agent)
                .map_err(|e| e.to_string());
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&cfg.ca_pem) {
            roots
                .add(c.map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        }
        let chain = CertificateDer::pem_slice_iter(&cfg.cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| e.to_string())?;
        let key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| e.to_string())?;
        let certified = rustls::sign::CertifiedKey::new(chain, key);
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Dial::NoDelay {
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
            addr: cfg.controller_url.trim_start_matches("https://").to_owned(),
        })
    }

    pub async fn connect(&self) -> Result<ControlClient<Channel>, String> {
        let (tls, addr) = match self {
            Dial::Agent(c) => return c.connect().await.map_err(|e| e.to_string()),
            Dial::NoDelay { tls, addr } => (tls.clone(), addr.clone()),
        };
        let connector = tower::service_fn(move |_: http::Uri| {
            let (tls, addr) = (tls.clone(), addr.clone());
            async move {
                let tcp = tokio::net::TcpStream::connect(&addr).await?;
                tcp.set_nodelay(true)?;
                let name = ServerName::try_from(torngat_pki::CONTROLLER_NAME)
                    .map_err(std::io::Error::other)?;
                let stream = tls.connect(name, tcp).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        });
        let channel = tonic::transport::Endpoint::from_static("http://controller.invalid")
            .connect_timeout(Duration::from_secs(5))
            .connect_with_connector(connector)
            .await
            .map_err(|e| e.to_string())?;
        Ok(ControlClient::new(channel).max_decoding_message_size(torngat_agent::MAX_DOWN_MESSAGE))
    }
}
