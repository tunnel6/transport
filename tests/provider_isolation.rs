//! A separate test process deliberately starts with a restricted host provider.
mod common;

use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn host_default_provider_cannot_replace_transport_provider() {
  tokio::time::timeout(Duration::from_secs(10), async {
    let mut host_provider = rustls::crypto::aws_lc_rs::default_provider();
    // A host may configure a provider with a different signature policy.
    host_provider.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
      all: &[],
      mapping: &[],
    };
    assert!(!host_provider
      .signature_verification_algorithms
      .supported_schemes()
      .contains(&rustls::SignatureScheme::ML_DSA_87));
    host_provider
      .install_default()
      .expect("isolated test process");
    let host_default = rustls::crypto::CryptoProvider::get_default()
      .unwrap()
      .clone();
    let ca = common::TestCa::new(&rcgen::PKCS_ML_DSA_87);
    let identity = ca.issue(
      "edge",
      vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
      &rcgen::PKCS_ML_DSA_87,
      false,
    );
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
      rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(identity.chain.clone(), identity.key())
    .unwrap();
    config.alpn_protocols = vec![b"edge-health/1".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
      let (stream, _) = listener.accept().await.unwrap();
      tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await
        .unwrap()
    });
    let connection =
      yat_transport::connect_healthcheck("127.0.0.1", port, ca.root.pem().as_bytes(), None, None)
        .await
        .unwrap();
    let _server_connection = server.await.unwrap();
    assert!(Arc::ptr_eq(
      &host_default,
      rustls::crypto::CryptoProvider::get_default().unwrap()
    ));
    drop(connection);
  })
  .await
  .expect("provider isolation handshake timed out");
}
