#![allow(dead_code)]

use rcgen::{
  BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
  ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub struct TestCa {
  pub root: Certificate,
  pub sub: Certificate,
  sub_params: CertificateParams,
  sub_key: KeyPair,
}

pub struct Identity {
  pub chain: Vec<CertificateDer<'static>>,
  pub cert_pem: String,
  pub key_pem: String,
}

impl TestCa {
  pub fn new(algorithm: &'static SignatureAlgorithm) -> Self {
    Self::mixed(algorithm, algorithm)
  }

  pub fn mixed(
    root_algorithm: &'static SignatureAlgorithm,
    sub_algorithm: &'static SignatureAlgorithm,
  ) -> Self {
    let root_key = KeyPair::generate_for(root_algorithm).unwrap();
    let mut root_params = params("transport-test-root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = root_params.self_signed(&root_key).unwrap();
    let sub_key = KeyPair::generate_for(sub_algorithm).unwrap();
    let mut sub_params = params("transport-test-sub");
    sub_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    sub_params.key_usages = root_params.key_usages.clone();
    let sub = sub_params
      .signed_by(&sub_key, &Issuer::from_params(&root_params, &root_key))
      .unwrap();
    Self {
      root,
      sub,
      sub_params,
      sub_key,
    }
  }

  pub fn issue(
    &self,
    name: &str,
    usages: Vec<ExtendedKeyUsagePurpose>,
    algorithm: &'static SignatureAlgorithm,
    expired: bool,
  ) -> Identity {
    let key = KeyPair::generate_for(algorithm).unwrap();
    self.issue_with_key(name, usages, key, expired)
  }

  pub fn issue_with_key(
    &self,
    name: &str,
    usages: Vec<ExtendedKeyUsagePurpose>,
    key: KeyPair,
    expired: bool,
  ) -> Identity {
    let mut leaf_params = params(name);
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = usages;
    if expired {
      leaf_params.not_before = rcgen::date_time_ymd(2019, 1, 1);
      leaf_params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    }
    let leaf = leaf_params
      .signed_by(&key, &Issuer::from_params(&self.sub_params, &self.sub_key))
      .unwrap();
    Identity {
      chain: vec![leaf.der().clone(), self.sub.der().clone()],
      cert_pem: leaf.pem() + &self.sub.pem(),
      key_pem: key.serialize_pem(),
    }
  }

  pub fn roots(&self) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(self.root.der().clone()).unwrap();
    roots
  }
}

impl Identity {
  pub fn key(&self) -> PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut self.key_pem.as_bytes())
      .unwrap()
      .unwrap()
  }
}

fn params(name: &str) -> CertificateParams {
  let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
  let mut dn = DistinguishedName::new();
  dn.push(DnType::CommonName, name);
  params.distinguished_name = dn;
  params
}
