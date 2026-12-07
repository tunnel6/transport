# ML-DSA-87 Go / Rust interoperability fixture

The original spike is now a regression fixture. Default transport builds use
rustls' native aws-lc-rs provider, ML-DSA-87 identity generation and TLS 1.3.
`pq-spike` and `rustls-post-quantum` have been removed. See
[TLS_DEPENDENCIES.md](../TLS_DEPENDENCIES.md) for the dependency review.

## Default tests

From `modules/tunnel`:

```bash
cargo test -p yat-transport --locked
```

These tests use production TCP entry points and real ICE QUIC endpoint builders.
They send `leaf + sub-CA`, trust only the root, and verify both peers in mTLS.
No global provider installation is needed. A separate process checks that a
restricted host provider cannot change transport's provider.

## Go interoperability

Use Go 1.27+ for `crypto/mldsa`. The fixture is a separate Go module and must be
built from its own directory. It generates a root allowing one intermediate,
a pathlen-zero sub-CA and server/client leaves. TLS sends `leaf + sub` only.

Terminal 1, from `modules/tunnel/transport/spikes/mldsa_server`:

```bash
go run . -client -addr 127.0.0.1:8443 -out /tmp/yat-mldsa-interop
```

Terminal 2, from `modules/tunnel`:

```bash
MLDSA_SPIKE_ADDR=127.0.0.1:8443 \
MLDSA_SPIKE_CA=/tmp/yat-mldsa-interop/root-ca.crt \
MLDSA_SPIKE_CLIENT_CERT=/tmp/yat-mldsa-interop/client.crt \
MLDSA_SPIKE_CLIENT_KEY=/tmp/yat-mldsa-interop/client.key \
cargo test -p yat-transport --locked --test mldsa_handshake \
  production_mtls_against_go -- --ignored --nocapture
```

The external test is visibly ignored in ordinary `cargo test`. When explicitly
requested it requires all four variables, connects through production
`connect_mtls`, and exchanges application data. Missing configuration fails.
The Go server requires client authentication with `-client` and logs TLS version
and client signature algorithm; it also requires the client's leaf+sub chain.

## Production CSR interoperability

From `modules/tunnel`, with the output directory already created:

```bash
MLDSA_SPIKE_CSR_OUT=/tmp/yat-mldsa-interop/csr.pem \
cargo test -p yat-transport --locked --test mldsa_handshake \
  production_identity_and_csr_use_mldsa87 -- --nocapture
```

From `modules/tunnel/transport/spikes/mldsa_server`:

```bash
go run . -csr /tmp/yat-mldsa-interop/csr.pem -out /tmp/yat-mldsa-csr-check
```

This invokes Go's `ParseCertificateRequest` + `CheckSignature` and signs the
public key from the production Rust CSR. Expected log: `sigalg=ML-DSA-87`.
The CSR check is a separate run; it generates its own root and exits.

## Remaining release coverage

The fixture proves cryptographic interoperability, not the Captain registration
protocol or persisted-state migration. Windows/Linux musl builds, packet-loss and
MTU stress, actual Captain/Edge root constraints, enrollment credentials and
rollback remain checks in the repository migration plan.
