# TLS / QUIC dependency review (2026-12-06)

Keep **tokio-rustls + quinn**, backed by rustls' native **aws-lc-rs** provider.
The current released backend supports ML-DSA without `rustls-post-quantum` or
`unstable` features. This review covers API compatibility and functional tests;
it does not establish a throughput ranking of QUIC implementations.

## Selection

| Choice                  | Fit for this project                                                                                                                | Decision                                                                 |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| tokio-rustls 0.26.6     | Wraps rustls in Tokio streams; existing framing and EdgeClient already use these streams                                            | Keep                                                                     |
| quinn 0.11.12           | Accepts explicit rustls config, existing UDP sockets and Tokio runtime; existing ICE and forwarding use its streams and connections | Keep; select `runtime-tokio` + `rustls-aws-lc-rs`                        |
| tokio-openssl / OpenSSL | OpenSSL supports ML-DSA, but replacing TCP TLS would introduce a separate configuration and certificate stack alongside QUIC        | No demonstrated benefit for this migration; not prototyped               |
| quiche 0.30.1           | Defaults to a BoringSSL backend; replacing Quinn requires adapting endpoint/I/O, connection and stream handling                     | No demonstrated benefit for the existing ICE integration; not prototyped |
| s2n-quic 1.92.0         | Offers a rustls backend, so it does not by itself remove provider configuration; adopting it requires replacing Quinn-specific APIs | No demonstrated benefit for this migration; not prototyped               |

## Implemented dependency configuration

- `rustls >= 0.23.48` (0.23 series), explicit `std` + `aws_lc_rs`.
- `tokio-rustls >= 0.26.6` (0.26 series), explicit `aws_lc_rs`.
- `quinn >= 0.11.12` (0.11 series), explicit `runtime-tokio` + `rustls-aws-lc-rs`.
  Quinn's old `rustls` feature is an alias for `rustls-ring`; it must not be used
  when selecting AWS-LC.
- `rcgen >= 0.14.11` (0.14 series), `pem` + `aws_lc_rs`, no default ring backend.
- The workspace lockfile pins AWS-LC, webpki and the resolved crate versions.
- `ring` remains for ICE probe HMAC. Downstream feature unification may enable
  ring elsewhere; transport never infers a TLS provider from global features.

The native rustls provider's signature table includes ML-DSA-87, and its key
provider loads ML-DSA PKCS#8 and signs CertificateVerify. rcgen's ordinary
`aws_lc_rs` feature exposes `PKCS_ML_DSA_87` and CSR generation. The former spike
adapter and its unstable features are unnecessary and have been removed.

rustls 0.23.47 includes handshake/QUIC correctness fixes; 0.23.48 is the selected
patch baseline. 0.23.48 also changes default KEX ordering (hybrid ML-KEM first,
then P-384). We use upstream defaults; this change does not impose an
ML-KEM-1024-only policy or complete the separate KEX migration.

## Runtime policy and regression coverage

All TCP, discovery and QUIC configs explicitly select TLS 1.3. Server and client
verifiers receive the same native provider. The library never installs a global
provider, including when loaded in a process with an existing host provider.

Shared cryptographic capability still supports classical paired Edge certificates.
SaaS-only root/algorithm policy belongs to the enrollment and identity boundary;
a provider supporting ML-DSA is not itself an ML-DSA-87-only certificate policy.

P2P endpoints reuse device certificates with `clientAuth` in the server role.
That exception must run full client certificate chain validation; ignoring an
`InvalidPurpose` error is insufficient. Tests reject a foreign root, missing
intermediate, expired certificate, wrong EKU and tampered signature.

Run from `modules/tunnel`:

```bash
cargo test -p yat-transport --locked
cargo check -p yat-transport --features napi-bindings --locked
cargo check -p yat-network --features napi-bindings --locked
```

Default tests exercise production healthcheck/enrollment/mTLS entry points,
explicit provider isolation, classical pairing, TLS 1.2 rejection and actual ICE
endpoints using two-device ML-DSA `leaf + sub` chains with bidirectional
certificate verification and stream transfer. The external Go test is explicitly
ignored by default; execute it as described in [spikes/README.md](spikes/README.md).
No missing external-server configuration is reported as a passed handshake.

Local macOS arm64 results do not cover Windows, Linux musl, packet loss or MTU
stress. Those remain release checks, together with Captain/Edge state migration
and the shared network identity recovery work.

## Sources

Published versions/features were checked through the crates.io API and the
resolved crate sources, rather than relying only on README claims about PQ KEX.

- [tokio-rustls](https://github.com/rustls/tokio-rustls), [0.26.6 features](https://docs.rs/crate/tokio-rustls/0.26.6/features)
- [Quinn](https://github.com/quinn-rs/quinn), [0.11.12 features](https://docs.rs/crate/quinn/0.11.12/features)
- [rustls 0.23.48 provider](https://docs.rs/rustls/0.23.48/rustls/crypto/aws_lc_rs/index.html), [private-key support](https://docs.rs/rustls/0.23.48/src/rustls/crypto/aws_lc_rs/sign.rs.html)
- [rustls 0.23.47 release](https://github.com/rustls/rustls/releases/tag/v/0.23.47), [0.23.48 release](https://github.com/rustls/rustls/releases/tag/v/0.23.48)
- [rcgen 0.14.11](https://docs.rs/rcgen/0.14.11/rcgen/), [AWS-LC signature support](https://docs.rs/aws-lc-rs/1.19.0/aws_lc_rs/signature/index.html)
- [quiche](https://github.com/cloudflare/quiche/blob/master/quiche/Cargo.toml), [s2n-quic](https://github.com/aws/s2n-quic/blob/main/quic/s2n-quic/Cargo.toml), [s2n rustls backend](https://github.com/aws/s2n-quic/blob/main/quic/s2n-quic-rustls/Cargo.toml)
- [tokio-openssl](https://crates.io/crates/tokio-openssl), [OpenSSL ML-DSA](https://docs.openssl.org/3.6/man7/EVP_PKEY-ML-DSA/)
