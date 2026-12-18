# Guide: Rust `rustls` (0.23.48+) & Post-Quantum Crypto Migration

Standards referenced:
- **IETF RFC 10024** (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`)
- **NIST FIPS 203** (`ML-KEM-768` / `ML-KEM-1024`) and **NIST FIPS 204** (`ML-DSA-65` / `ML-DSA-87`)

[Saudi NCA requirements](/guides/nca.md) · Check the deployed provider's effective suites and groups against the selected level. Flag unsupported options instead of relying on the browser defaults below.

## 1. `rustls` 0.23.48+: Use `aws_lc_rs` (Not `ring`-Only)

The #1 trap in Rust services (`axum`, `hyper-rustls`, `reqwest`, `tonic`, `tokio-rustls`, `quinn`) is pinning `rustls` to the `ring` crypto provider:
- **`ring` does NOT implement ML-KEM / `X25519MLKEM768`.**
- **`aws-lc-rs` (default provider in `rustls` 0.23+)** implements hardware-accelerated `X25519MLKEM768` and classical fallback.
- **Important 2026 update (`rustls` `0.23.48+`):** `rustls` now prefers **`X25519MLKEM768` by default** whenever `aws_lc_rs` is active. The older `prefer-post-quantum` Cargo feature now **has no effect beyond enabling `aws_lc_rs`** — upgrade to `rustls = "0.23.48"` (or newer) and remove `prefer-post-quantum` rather than relying on older `0.23.22` tutorials.

### Audit `Cargo.toml` and `Cargo.lock`
```sh
grep -rnE "rustls|ring|aws-lc-rs|prefer-post-quantum|kx_groups|ALL_KX_GROUPS" Cargo.toml src/
cargo tree -i rustls
```

### Safe `Cargo.toml` configuration
```toml
[dependencies]
rustls = { version = "0.23.48", default-features = false, features = ["aws_lc_rs", "std", "tls12"] }
```

*(Keep `"tls12"` enabled unless every client is guaranteed to support TLS 1.3.)*

### Safe `ClientConfig` & `ServerConfig`
Use `rustls::crypto::aws_lc_rs::default_provider()` without stripping `X25519MLKEM768` or classical curves (`X25519`, `SECP256R1`, `SECP384R1`):

```rust
use std::sync::Arc;
use rustls::crypto::aws_lc_rs;

// Installs aws-lc-rs with X25519MLKEM768 first + classical X25519/P-256/P-384 fallback.
let provider = Arc::new(aws_lc_rs::default_provider());

let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(root_store)
    .with_no_client_auth();
```

If your code builds a custom `CryptoProvider` with `kx_groups`, mirror `rustls` 0.23.48's verified default order — `aws_lc_rs::kx_group::X25519MLKEM768` **first**, followed by `SECP384R1`, `X25519`, and `SECP256R1` for backward compatibility:

```rust
let mut custom = aws_lc_rs::default_provider();
custom.kx_groups = vec![
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::SECP384R1,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];
```

Check ecosystem crate features carefully so outbound HTTP/QUIC clients also negotiate `X25519MLKEM768` instead of silently pulling in `ring`:
- **`reqwest` 0.13+:** The `rustls` feature enables `aws-lc-rs` by default. On **`reqwest` 0.12**, disable `ring` via `rustls-tls-webpki-roots-no-provider` (or `rustls-tls-native-roots-no-provider`) and call `rustls::crypto::aws_lc_rs::default_provider().install_default()`.
- **`hyper-rustls`:** Enable the `aws-lc-rs` feature (with `default-features = false` if `ring` was previously active).
- **`quinn`:** Disable default features (`default-features = false`) and enable `rustls-aws-lc-rs` (its default `rustls` feature selects `rustls-ring`, and plain `aws-lc-rs` does not enable `dep:rustls`).

## 2. Application ML-KEM & ML-DSA in Rust

- **Never implement ML-KEM or ML-DSA from scratch** (constant-time guarantees cannot be validated by unit tests).
- Prefer **`aws-lc-rs`** (C/asm backend already in your `rustls` dependency tree; FIPS-validated only when built with its `fips` feature). The **RustCrypto** crates (`ml-kem`, `ml-dsa`, `slh-dsa`) are not independently audited, so use them only if `aws-lc-rs` is unavailable, paired with a published hybrid combiner (X-Wing or HPKE, both still Internet-Drafts, per the [hybrid envelope guide](/guides/envelope-hybrid-kem.md)).
- **Always pair ML-KEM with AEAD** (`aes-gcm`, `chacha20poly1305`, or `aws_lc_rs::aead`) because FIPS 203 implicit rejection returns a pseudorandom shared secret on corrupted 1,088-byte ciphertexts without returning `Err`.

## 3. Verify the general compatibility profile

1. **Confirm default provider kx_groups order in unit test:** Assert `aws_lc_rs::default_provider().kx_groups[0].name() == rustls::NamedGroup::X25519MLKEM768` AND that `X25519` and `rustls::NamedGroup::SECP256R1` are also present.
2. **Independent-peer TLS handshake test:** Start your `rustls` server (or connect your `rustls` client) against **OpenSSL 3.5+ / 4.x** or Go 1.27:
   ```sh
   # 1) Default client must negotiate X25519MLKEM768
   openssl s_client -connect 127.0.0.1:<port> -tls1_3 -brief </dev/null
   # 2) Classical TLS 1.3 fallback must still succeed
   openssl s_client -connect 127.0.0.1:<port> -tls1_3 -groups X25519:prime256v1:secp384r1 -brief </dev/null
   # 3) Classical TLS 1.2 fallback (if tls12 feature enabled)
   openssl s_client -connect 127.0.0.1:<port> -tls1_2 -brief </dev/null
   ```
3. **Negative signature & AEAD tests:** Assert empty, truncated, extended, and 1-bit-flipped signatures/ciphertexts return `Err`.
4. **Commit permanent `cargo test` checks** and inspect the full non-truncated test summary (`cargo test -- --nocapture`).
