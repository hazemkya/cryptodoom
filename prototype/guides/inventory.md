# Cryptographic Inventory Procedure (Prototype Draft)

Run this before changing any code. The goal is to separate **asymmetric
public-key cryptography** (broken by Shor's algorithm on a cryptanalytically
relevant quantum computer) from **symmetric cryptography and hashes** (do not
churn unnecessarily).

## 1. Classify what you find

| Category | Examples | Quantum status (NIST IR 8547) | Migration priority |
| :--- | :--- | :--- | :--- |
| Ephemeral key exchange | TLS ECDHE (X25519, P-256, P-384), SSH curve25519, DH | Vulnerable to harvest-now, decrypt-later | **1 (Urgent)** |
| Static key wrapping / KEM | RSA-OAEP, ECIES, HPKE classical KEM | Vulnerable to harvest-now, decrypt-later | **1 (Urgent)** |
| Digital signatures | RSA-PSS/PKCS1v15, ECDSA, Ed25519, JWT RS256/ES256 | Vulnerable once quantum computers exist | **2 (Plan cutover)** |
| Symmetric encryption | AES-256-GCM, ChaCha20-Poly1305 | Quantum-safe at 256-bit key size | Keep (audit weak modes only) |
| Cryptographic hashes | SHA-256, SHA-384, SHA-512, SHA-3 | Quantum-safe | Keep (replace SHA-1 / MD5 only) |

## 2. Search the repository

Inspect dependency manifests, TLS configuration, and crypto imports:

- **Go:** `go.mod` version; imports of `crypto/tls`, `crypto/rsa`, `crypto/ecdh`,
  `crypto/ecdsa`, `crypto/ed25519`, `golang.org/x/crypto`. Check every
  `tls.Config` for pinned `CurvePreferences` or `MaxVersion`.
- **Node.js / TypeScript:** `node -v`, `process.versions.openssl`, `node:tls`,
  `node:crypto`, `jose`, `jsonwebtoken`, custom `ecdhCurve` or `ciphers`.
- **Python:** `cryptography`, `ssl.SSLContext`, `pyjwt`, `paramiko`.
- **Rust:** `rustls`, `ring`, `aws-lc-rs`, `openssl`, `ed25519-dalek`.
- **Edge / Infrastructure:** `nginx.conf` (`ssl_ecdh_curve`, `ssl_protocols`),
  Envoy, HAProxy, Caddy, Kubernetes Ingress, Terraform CDN/LB TLS policies.

## 3. Record every finding before editing

For each site, capture:
1. File path and line number.
2. Role: key exchange, key wrapping, or signature.
3. Who is on the other side: browsers, internal services, mobile apps, or
   offline stored artifacts (determines whether hybrid fallback is required).
4. Runtime or OpenSSL version currently deployed.

Proceed to the matching migration guide from `/guides/index.txt`.
