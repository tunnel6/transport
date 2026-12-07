//! Shared TLS 1.3 configuration for TCP, pairing discovery, and QUIC.
//!
//! Never install a process-wide provider: Electron or another dependency may
//! already have chosen one. Every config and verifier receives this provider
//! explicitly, including when rustls features are unified by downstream crates.

use std::sync::{Arc, OnceLock};

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{ClientConfig, ConfigBuilder, ServerConfig};

pub(crate) fn provider() -> Arc<CryptoProvider> {
  static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
  PROVIDER
    .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
    .clone()
}

pub(crate) fn client_builder(
) -> Result<ConfigBuilder<ClientConfig, rustls::WantsVerifier>, rustls::Error> {
  ClientConfig::builder_with_provider(provider()).with_protocol_versions(&[&rustls::version::TLS13])
}

pub(crate) fn server_builder(
) -> Result<ConfigBuilder<ServerConfig, rustls::WantsVerifier>, rustls::Error> {
  ServerConfig::builder_with_provider(provider()).with_protocol_versions(&[&rustls::version::TLS13])
}

pub(crate) fn generate_key_pair_for(
  algorithm: &'static rcgen::SignatureAlgorithm,
) -> Result<rcgen::KeyPair, rcgen::Error> {
  if algorithm == &rcgen::PKCS_RSA_SHA256 {
    rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)
  } else {
    rcgen::KeyPair::generate_for(algorithm)
  }
}

pub(crate) fn signature_verification_algorithms() -> WebPkiSupportedAlgorithms {
  provider().signature_verification_algorithms
}
