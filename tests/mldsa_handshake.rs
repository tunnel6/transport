//! Default-build regression tests. No process-wide CryptoProvider is installed.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Identity, TestCa};
use rcgen::{ExtendedKeyUsagePurpose as Eku, PKCS_ML_DSA_87, PKCS_RSA_SHA256};
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yat_transport::{connect_healthcheck, connect_mtls, generate_csr, TlsConnection};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
  Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

async fn tcp_server(
  ca: &TestCa,
  identity: &Identity,
  mutual: bool,
) -> (u16, tokio::task::JoinHandle<()>) {
  let builder = rustls::ServerConfig::builder_with_provider(provider())
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap();
  let builder = if mutual {
    builder.with_client_cert_verifier(
      rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(ca.roots()), provider())
        .build()
        .unwrap(),
    )
  } else {
    builder.with_no_client_auth()
  };
  let mut config = builder
    .with_single_cert(identity.chain.clone(), identity.key())
    .unwrap();
  config.alpn_protocols = vec![b"tunnel/1".to_vec(), b"edge-health/1".to_vec()];
  let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let task = tokio::spawn(async move {
    let (stream, _) = listener.accept().await.unwrap();
    let mut tls = acceptor.accept(stream).await.unwrap();
    assert_eq!(
      tls.get_ref().1.protocol_version(),
      Some(rustls::ProtocolVersion::TLSv1_3)
    );
    if mutual {
      assert_eq!(tls.get_ref().1.peer_certificates().unwrap().len(), 2);
    }
    let mut ping = [0; 4];
    tls.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
    tls.write_all(b"pong").await.unwrap();
  });
  (port, task)
}

async fn exchange(connection: TlsConnection) {
  let (mut read, mut write) = connection.into_split();
  write.write_all(b"ping").await.unwrap();
  let mut pong = [0; 4];
  read.read_exact(&mut pong).await.unwrap();
  assert_eq!(&pong, b"pong");
}

#[tokio::test]
async fn production_tcp_entries_verify_mldsa_chains_without_global_provider() {
  tokio::time::timeout(Duration::from_secs(10), async {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let ca = TestCa::new(&PKCS_ML_DSA_87);
    let server = ca.issue("edge", vec![Eku::ServerAuth], &PKCS_ML_DSA_87, false);
    let roots = ca.root.pem();
    // Real healthcheck and enrollment entry points construct CaOnlyVerifier first.
    let (port, task) = tcp_server(&ca, &server, false).await;
    exchange(
      connect_healthcheck("127.0.0.1", port, roots.as_bytes(), None, Some("edge"))
        .await
        .unwrap(),
    )
    .await;
    task.await.unwrap();
    let (port, task) = tcp_server(&ca, &server, false).await;
    exchange(
      yat_transport::connection::connect_one_way_tls(
        "127.0.0.1",
        port,
        roots.as_bytes(),
        None,
        Some("edge"),
      )
      .await
      .unwrap(),
    )
    .await;
    task.await.unwrap();

    let client = ca.issue("device_test", vec![Eku::ClientAuth], &PKCS_ML_DSA_87, false);
    let (port, task) = tcp_server(&ca, &server, true).await;
    exchange(
      connect_mtls(
        "127.0.0.1",
        port,
        roots.as_bytes(),
        client.cert_pem.as_bytes(),
        client.key_pem.as_bytes(),
        None,
        Some("edge"),
      )
      .await
      .unwrap(),
    )
    .await;
    task.await.unwrap();
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
  })
  .await
  .expect("TCP tests timed out");
}

#[test]
fn explicit_rsa3072_and_mldsa87_identity_paths_are_supported() {
  let generated =
    yat_transport::generate_key_pair_for(yat_transport::ClientIdentityAlgorithm::Rsa3072).unwrap();
  let key = rustls_pemfile::private_key(&mut generated.private_key_pem.as_bytes())
    .unwrap()
    .unwrap();
  assert!(matches!(key, PrivateKeyDer::Pkcs8(_)));
  let signing_key = provider().key_provider.load_private_key(key).unwrap();
  let signer = signing_key
    .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
    .unwrap();
  assert_eq!(signer.scheme(), rustls::SignatureScheme::RSA_PKCS1_SHA256);
  let csr = generate_csr(&generated, "spike").unwrap();
  assert!(std::str::from_utf8(&csr)
    .unwrap()
    .contains("BEGIN CERTIFICATE REQUEST"));
  if let Ok(path) = std::env::var("MLDSA_SPIKE_CSR_OUT") {
    std::fs::write(path, csr).unwrap();
  }

  let mldsa =
    yat_transport::generate_key_pair_for(yat_transport::ClientIdentityAlgorithm::Mldsa87).unwrap();
  let key = rustls_pemfile::private_key(&mut mldsa.private_key_pem.as_bytes())
    .unwrap()
    .unwrap();
  let signing_key = provider().key_provider.load_private_key(key).unwrap();
  let signer = signing_key
    .choose_scheme(&[rustls::SignatureScheme::ML_DSA_87])
    .unwrap();
  assert_eq!(signer.scheme(), rustls::SignatureScheme::ML_DSA_87);
}

#[tokio::test]
async fn production_tcp_entries_verify_rsa_and_mixed_algorithm_chains() {
  tokio::time::timeout(Duration::from_secs(10), async {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());

    // Classical Edge: RSA identity at both TLS layers.
    let rsa_ca = TestCa::new(&PKCS_RSA_SHA256);
    let rsa_server = rsa_ca.issue("edge", vec![Eku::ServerAuth], &PKCS_RSA_SHA256, false);
    let rsa_client = rsa_ca.issue("device", vec![Eku::ClientAuth], &PKCS_RSA_SHA256, false);
    let (port, task) = tcp_server(&rsa_ca, &rsa_server, true).await;
    exchange(
      connect_mtls(
        "127.0.0.1",
        port,
        rsa_ca.root.pem().as_bytes(),
        rsa_client.cert_pem.as_bytes(),
        rsa_client.key_pem.as_bytes(),
        None,
        Some("edge"),
      )
      .await
      .unwrap(),
    )
    .await;
    task.await.unwrap();

    // Dual-CA Edge: RSA root, ML-DSA-87 sub-CA/leaf, and an RSA device key.
    let mixed_ca = TestCa::mixed(&PKCS_RSA_SHA256, &PKCS_ML_DSA_87);
    let mixed_server = mixed_ca.issue("edge", vec![Eku::ServerAuth], &PKCS_ML_DSA_87, false);
    let mixed_client = mixed_ca.issue("device", vec![Eku::ClientAuth], &PKCS_RSA_SHA256, false);
    let (port, task) = tcp_server(&mixed_ca, &mixed_server, true).await;
    exchange(
      connect_mtls(
        "127.0.0.1",
        port,
        mixed_ca.root.pem().as_bytes(),
        mixed_client.cert_pem.as_bytes(),
        mixed_client.key_pem.as_bytes(),
        None,
        Some("edge"),
      )
      .await
      .unwrap(),
    )
    .await;
    task.await.unwrap();
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
  })
  .await
  .expect("classical and mixed-chain tests timed out");
}

/// Explicit opt-in: missing configuration fails rather than silently succeeding.
#[tokio::test]
#[ignore = "requires the Go server documented in spikes/README.md"]
async fn production_mtls_against_go() {
  tokio::time::timeout(Duration::from_secs(10), async {
    let addr = std::env::var("MLDSA_SPIKE_ADDR").expect("MLDSA_SPIKE_ADDR is required");
    let (host, port) = addr.rsplit_once(':').expect("expected host:port");
    let read = |name| std::fs::read(std::env::var(name).expect(name)).unwrap();
    let ca = read("MLDSA_SPIKE_CA");
    let cert = read("MLDSA_SPIKE_CLIENT_CERT");
    let key = read("MLDSA_SPIKE_CLIENT_KEY");
    let connection = connect_mtls(
      host,
      port.parse().unwrap(),
      &ca,
      &cert,
      &key,
      Some("localhost"),
      None,
    )
    .await
    .unwrap();
    let (mut reader, mut writer) = connection.into_split();
    writer.write_all(b"ping\n").await.unwrap();
    let mut reply = [0; 5];
    reader.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong\n");
  })
  .await
  .expect("Go mTLS timed out");
}

#[tokio::test]
async fn pairing_discovery_and_connections_still_support_classical_paired_edges() {
  tokio::time::timeout(Duration::from_secs(10), async {
    let ca = TestCa::new(&rcgen::PKCS_ECDSA_P256_SHA256);
    let identity = ca.issue(
      "paired-edge",
      vec![Eku::ServerAuth],
      &rcgen::PKCS_ECDSA_P256_SHA256,
      false,
    );
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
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
    let chain = yat_transport::discover_pairing_certificates("127.0.0.1", port)
      .await
      .unwrap();
    let _server_connection = server.await.unwrap();
    assert_eq!(
      chain,
      identity
        .chain
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect::<Vec<_>>()
    );
    let (port, task) = tcp_server(&ca, &identity, false).await;
    exchange(
      connect_healthcheck("127.0.0.1", port, ca.root.pem().as_bytes(), None, None)
        .await
        .unwrap(),
    )
    .await;
    task.await.unwrap();
  })
  .await
  .expect("classical pairing timed out");
}

#[tokio::test]
async fn production_tls_rejects_wrong_root_expiry_and_tls12() {
  tokio::time::timeout(Duration::from_secs(10), async {
    let ca = TestCa::new(&PKCS_ML_DSA_87);
    let wrong_ca = TestCa::new(&PKCS_ML_DSA_87);
    let legacy_ca = TestCa::new(&rcgen::PKCS_ECDSA_P256_SHA256);
    for (identity, versions) in [
      (
        wrong_ca.issue("foreign", vec![Eku::ServerAuth], &PKCS_ML_DSA_87, false),
        vec![&rustls::version::TLS13],
      ),
      (
        ca.issue("expired", vec![Eku::ServerAuth], &PKCS_ML_DSA_87, true),
        vec![&rustls::version::TLS13],
      ),
      (
        legacy_ca.issue(
          "tls12-only",
          vec![Eku::ServerAuth],
          &rcgen::PKCS_ECDSA_P256_SHA256,
          false,
        ),
        vec![&rustls::version::TLS12],
      ),
    ] {
      let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(identity.chain.clone(), identity.key())
        .unwrap();
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
      let port = listener.local_addr().unwrap().port();
      let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(tokio_rustls::TlsAcceptor::from(Arc::new(config))
          .accept(stream)
          .await
          .is_err());
      });
      // Trust the legacy root in the TLS 1.2 case so only the protocol version differs.
      let root = if versions[0] == &rustls::version::TLS12 {
        legacy_ca.root.pem()
      } else {
        ca.root.pem()
      };
      assert!(
        connect_healthcheck("127.0.0.1", port, root.as_bytes(), None, None)
          .await
          .is_err()
      );
      server.await.unwrap();
    }
  })
  .await
  .expect("TLS rejection tests timed out");
}
