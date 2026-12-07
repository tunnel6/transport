//! 证书和密钥对生成
//!
//! 负责生成密钥对和 CSR（证书签名请求）

use crate::error::{Result, TransportError};
use rcgen::{
  CertificateParams, DistinguishedName, DnType, KeyPair, SignatureAlgorithm, PKCS_ML_DSA_87,
  PKCS_RSA_SHA256,
};
use rustls::pki_types::CertificateDer;

/// 证书申请结果
#[derive(Debug, Clone)]
pub struct CertRequestResult {
  /// 客户端证书 (PEM)
  pub certificate: Vec<u8>,
  /// 证书链 (PEM) - 包含叶子证书 + 中间 CA
  pub certificate_chain: Vec<u8>,
  /// 私钥 (PEM)
  pub private_key: Vec<u8>,
  /// CA 证书链 (PEM)
  pub ca_certificate: Vec<u8>,
  /// 过期时间戳（毫秒）
  pub expires_at: u64,
  /// 证书序列号
  pub serial_number: String,
}

/// 生成的密钥对
pub struct GeneratedKeyPair {
  /// 私钥 (PEM 格式)
  pub private_key_pem: String,
  /// 内部密钥对对象
  pub(crate) key_pair: KeyPair,
}

/// Identity key algorithm used for a client CSR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientIdentityAlgorithm {
  /// RSA-3072 is the classical identity; old Edge versions accept RSA CSRs.
  Rsa3072,
  /// ML-DSA-87 remains an explicit feature, not an experiment.
  Mldsa87,
}

impl ClientIdentityAlgorithm {
  pub fn signature_algorithm(self) -> &'static SignatureAlgorithm {
    match self {
      Self::Rsa3072 => &PKCS_RSA_SHA256,
      Self::Mldsa87 => &PKCS_ML_DSA_87,
    }
  }
}

/// Generate a CSR identity with an explicit algorithm.
pub fn generate_key_pair_for(algorithm: ClientIdentityAlgorithm) -> Result<GeneratedKeyPair> {
  let key_pair = crate::tls_provider::generate_key_pair_for(algorithm.signature_algorithm())
    .map_err(|e| TransportError::Certificate(format!("Failed to generate key pair: {}", e)))?;

  let private_key_pem = key_pair.serialize_pem();

  Ok(GeneratedKeyPair {
    private_key_pem,
    key_pair,
  })
}

/// 生成 CSR（证书签名请求）
///
/// # Arguments
/// * `key_pair` - 密钥对
/// * `device_id` - 设备 ID
pub fn generate_csr(
  key_pair: &GeneratedKeyPair,
  device_id: &str,
) -> Result<Vec<u8>> {
  let mut params = CertificateParams::default();

  // CSR contains only the device identity; authorization comes from the enrollment token.
  let mut dn = DistinguishedName::new();
  dn.push(
    DnType::CommonName,
    format!("device_{}", device_id),
  );
  dn.push(DnType::OrganizationName, "YAT Client");
  params.distinguished_name = dn;

  // 生成 CSR
  let csr = params
    .serialize_request(&key_pair.key_pair)
    .map_err(|e| TransportError::Certificate(format!("Failed to generate CSR: {}", e)))?;

  let pem_str = csr
    .pem()
    .map_err(|e| TransportError::Certificate(format!("Failed to encode CSR: {}", e)))?;

  Ok(pem_str.into_bytes())
}

/// Select the CSR identity algorithm from the Edge TLS leaf.
///
/// Classical CA material (including legacy P-256) receives RSA-3072; only an
/// ML-DSA-87 Edge requests an ML-DSA-87 CSR.
pub fn identity_algorithm_for_chain(
  chain: &[CertificateDer<'_>],
) -> Result<ClientIdentityAlgorithm> {
  let leaf = chain
    .first()
    .ok_or_else(|| TransportError::Certificate("Edge certificate chain is empty".to_string()))?;
  let (_, certificate) = x509_parser::parse_x509_certificate(leaf.as_ref())
    .map_err(|_| TransportError::Certificate("Invalid Edge certificate".to_string()))?;
  let algorithm = certificate.public_key().algorithm.algorithm.to_id_string();

  if algorithm == "2.16.840.1.101.3.4.3.19" {
    Ok(ClientIdentityAlgorithm::Mldsa87)
  } else {
    Ok(ClientIdentityAlgorithm::Rsa3072)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tls_test_support::TestCa;
  use rcgen::PublicKeyData;
  use x509_parser::der_parser::asn1_rs::FromDer;

  #[test]
  fn explicit_identity_algorithms_are_supported() {
    let key_pair = generate_key_pair_for(ClientIdentityAlgorithm::Rsa3072).unwrap();
    assert_eq!(key_pair.key_pair.algorithm(), &rcgen::PKCS_RSA_SHA256);
    let spki_der = key_pair.key_pair.subject_public_key_info();
    let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki_der).unwrap();
    assert_eq!(spki.parsed().unwrap().key_size(), 3072);
    assert!(key_pair.private_key_pem.contains("BEGIN PRIVATE KEY"));
  }

  #[test]
  fn identity_algorithm_follows_the_edge_leaf() {
    let rsa_ca = TestCa::new(&rcgen::PKCS_RSA_SHA256);
    let rsa_leaf = rsa_ca.issue(
      "edge",
      vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
      &rcgen::PKCS_RSA_SHA256,
      false,
    );
    assert_eq!(
      identity_algorithm_for_chain(&rsa_leaf.chain).unwrap(),
      ClientIdentityAlgorithm::Rsa3072
    );

    let mldsa_ca = TestCa::new(&rcgen::PKCS_ML_DSA_87);
    let mldsa_leaf = mldsa_ca.issue(
      "edge",
      vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
      &rcgen::PKCS_ML_DSA_87,
      false,
    );
    assert_eq!(
      identity_algorithm_for_chain(&mldsa_leaf.chain).unwrap(),
      ClientIdentityAlgorithm::Mldsa87
    );
  }

  #[test]
  fn test_generate_csr() {
    let key_pair = generate_key_pair_for(ClientIdentityAlgorithm::Rsa3072).unwrap();
    let csr = generate_csr(&key_pair, "test-device").unwrap();
    let csr_str = String::from_utf8(csr).unwrap();
    assert!(csr_str.contains("BEGIN CERTIFICATE REQUEST"));
  }
}
