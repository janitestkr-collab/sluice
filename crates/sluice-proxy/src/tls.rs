use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::error::ProxyError;

/// Returns the active process-level `rustls` crypto provider, falling back to the
/// workspace `ring` provider when no global provider has been installed.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    if let Some(installed) = CryptoProvider::get_default() {
        return Arc::clone(installed);
    }
    // Workspace tonic transport enables `tls-ring`, so `ring` is the compiled provider.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `tokio_rustls::TlsAcceptor` advertising ALPN `["h2", "http/1.1"]`.
pub fn build_tls_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, ProxyError> {
    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| ProxyError::Tls(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| ProxyError::Tls(err.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
