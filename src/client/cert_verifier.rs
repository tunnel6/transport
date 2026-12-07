//! 自定义证书验证器
//!
//! 只验证 CA 证书链，不验证服务器名称（SNI/SAN）。
//! 用于不发送 SNI 的 TLS 连接场景：客户端连接时使用对端 IP 作为 ServerName，
//! 服务器证书只有域名 SAN，名称验证必然失败，但 CA 链验证仍然有效。

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{
  CertificateError, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use std::sync::Arc;

#[derive(Debug)]
pub(crate) struct CaOnlyVerifier {
  inner: Arc<WebPkiServerVerifier>,
  // P2P peers use their clientAuth device certificate in the server role.
  // Verify that usage explicitly; never accept an InvalidPurpose error alone.
  peer_verifier: Option<Arc<dyn ClientCertVerifier>>,
}

impl CaOnlyVerifier {
  pub fn new(root_store: Arc<RootCertStore>) -> Result<Arc<Self>, TlsError> {
    Self::new_with_options(root_store, false)
  }

  pub fn new_allow_invalid_purpose(root_store: Arc<RootCertStore>) -> Result<Arc<Self>, TlsError> {
    Self::new_with_options(root_store, true)
  }

  fn new_with_options(
    root_store: Arc<RootCertStore>,
    allow_invalid_purpose: bool,
  ) -> Result<Arc<Self>, TlsError> {
    let inner = WebPkiServerVerifier::builder_with_provider(
      root_store.clone(),
      crate::tls_provider::provider(),
    )
    .build()
    .map_err(|e| TlsError::General(e.to_string()))?;
    let peer_verifier = if allow_invalid_purpose {
      Some(
        WebPkiClientVerifier::builder_with_provider(root_store, crate::tls_provider::provider())
          .build()
          .map_err(|e| TlsError::General(e.to_string()))?,
      )
    } else {
      None
    };
    Ok(Arc::new(Self {
      inner,
      peer_verifier,
    }))
  }
}

impl ServerCertVerifier for CaOnlyVerifier {
  fn verify_server_cert(
    &self,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    ocsp_response: &[u8],
    now: UnixTime,
  ) -> Result<ServerCertVerified, TlsError> {
    // 委托给 WebPkiServerVerifier：
    //   - CA 链验证失败 → 错误照常传播（安全性保留）
    //   - 名称不匹配 (NotValidForName) → 忽略（预期行为，因为不发 SNI）
    match self
      .inner
      .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    {
      Ok(v) => Ok(v),
      // rustls 0.23+: match both old and new error variants
      Err(TlsError::InvalidCertificate(CertificateError::NotValidForName)) => {
        Ok(ServerCertVerified::assertion())
      }
      Err(TlsError::InvalidCertificate(CertificateError::NotValidForNameContext { .. })) => {
        Ok(ServerCertVerified::assertion())
      }
      Err(TlsError::InvalidCertificate(
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. },
      )) if self.peer_verifier.is_some() => {
        self
          .peer_verifier
          .as_ref()
          .unwrap()
          .verify_client_cert(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
      }
      Err(e) => Err(e),
    }
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, TlsError> {
    self.inner.verify_tls12_signature(message, cert, dss)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, TlsError> {
    self.inner.verify_tls13_signature(message, cert, dss)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.inner.supported_verify_schemes()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tls_test_support::TestCa;
  use rcgen::{ExtendedKeyUsagePurpose as Eku, PKCS_ML_DSA_87};

  #[test]
  fn p2p_client_auth_fallback_still_verifies_the_chain() {
    let ca = TestCa::new(&PKCS_ML_DSA_87);
    let foreign_ca = TestCa::new(&PKCS_ML_DSA_87);
    let verifier = CaOnlyVerifier::new_allow_invalid_purpose(Arc::new(ca.roots())).unwrap();
    let name = ServerName::try_from("yat-p2p").unwrap();
    let now = UnixTime::now();
    let check = |chain: &[CertificateDer<'_>]| {
      verifier.verify_server_cert(&chain[0], &chain[1..], &name, &[], now)
    };
    let peer = ca.issue("device", vec![Eku::ClientAuth], &PKCS_ML_DSA_87, false);
    assert!(check(&peer.chain).is_ok());
    let foreign = foreign_ca.issue("foreign", vec![Eku::ClientAuth], &PKCS_ML_DSA_87, false);
    assert!(
      check(&foreign.chain).is_err(),
      "clientAuth must not bypass issuer validation"
    );
    assert!(check(&peer.chain[..1]).is_err(), "intermediate is required");
    let expired = ca.issue("expired", vec![Eku::ClientAuth], &PKCS_ML_DSA_87, true);
    assert!(check(&expired.chain).is_err());
    let wrong_usage = ca.issue("code", vec![Eku::CodeSigning], &PKCS_ML_DSA_87, false);
    assert!(check(&wrong_usage.chain).is_err());
    let mut corrupt = peer.chain[0].as_ref().to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(check(&[CertificateDer::from(corrupt), ca.sub.der().clone()]).is_err());
    let normal = CaOnlyVerifier::new(Arc::new(ca.roots())).unwrap();
    assert!(
      normal
        .verify_server_cert(&peer.chain[0], &peer.chain[1..], &name, &[], now)
        .is_err(),
      "enrollment and Edge TLS still require serverAuth"
    );
  }
}
