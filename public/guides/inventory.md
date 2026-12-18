# Cryptographic Inventory Procedure

Run this before changing any code. Final **NIST IR 8547 (27 October 2026)**
deprecates all covered quantum-vulnerable classical public-key algorithms
(RSA, ECDH, ECDSA, EdDSA, DH — regardless of key size) after 31 December 2030
and disallows them after 31 December 2035 (hybrid key establishment remains
permitted past 2035).

After **NSA Advisory PP-26-4956** (December 2026, which lists elliptic curves
other than P-384/P-521 and EdDSA among the algorithms to replace, and which
Edge cites), **Chrome plans to stop trusting
publicly trusted chains with an ECDSA P-256 CA key on 15 March 2027, and Edge
(including WebView2) by that date**. **Windows** plans to remove trust in ECDSA
P-256 root certificates on 23 February 2027 (other Microsoft products are being
evaluated), which is likely to affect Windows clients that use the system trust
store. Firefox plans to prefer P-384 ahead of X25519/P-256 when hybrid PQ is
unavailable and is evaluating interim mitigations to move away from P-256, but
has announced no P-256 CA cutoff date; Safari has not announced a cutoff.

[Saudi NCA requirements](/guides/nca.md) · Record the system owner, purpose, data sensitivity, trust boundaries and mandated level per data flow. Use the Saudi checklist for algorithm and fallback decisions.

## 1. Classify what you find

| Category | Examples | Quantum status (NIST IR 8547 vs CNSA 2.0) | Migration priority |
| :--- | :--- | :--- | :--- |
| Ephemeral key exchange | TLS ECDHE (`X25519`, `P-256`, `P-384`), QUIC, SMTP STARTTLS, SSH `curve25519`, IKEv2 DH | Vulnerable to harvest-now, decrypt-later | **1 (Urgent)** |
| Static key wrapping / KEM | RSA-OAEP, ECIES, HPKE classical KEM, `age` / OpenPGP recipients | Vulnerable to harvest-now, decrypt-later | **1 (Urgent)** |
| Public CA chains & pins | ECDSA P-256 intermediate/root CAs, hardcoded SPKI/cert pins, DANE TLSA pins | **Chrome/Edge plan to distrust P-256 CAs on 15 Mar 2027** | **1 (Immediate if P-256 CA or pinned)** |
| Digital signatures | RSA-PSS/PKCS1v15, ECDSA, Ed25519, JWT `RS256`/`ES256`, SSH host/user keys, code signing | Vulnerable once quantum computers exist (256-bit ECC flagged for priority audit) | **2 (Plan dual-verify cutover)** |
| Symmetric encryption | AES-128/256-GCM, ChaCha20-Poly1305 | **NIST IR 8547:** AES-128 & AES-256 approved (ChaCha20-Poly1305 is IETF RFC 8439, quantum-resistant for non-FIPS TLS). **CNSA 2.0 (NSS):** AES-256 required (AES-128 disallowed). **Australia ASD ISM:** AES-128/192 not approved beyond 2030. | Replace 3DES/RC4. Review AES-128 against the selected profile. |
| Cryptographic hashes | SHA-256, SHA-384, SHA-512, SHA-3 | **NIST IR 8547:** SHA-256+ approved. **CNSA 2.0 (NSS):** SHA-384/512 required (SHA-256 disallowed). **Australia ASD ISM:** SHA-224/256 not approved beyond 2030. | Replace SHA-1/MD5/SHA-224. Review SHA-256 against the selected profile. |

### Jurisdiction / compliance checkpoints to confirm with your person

- **Commercial Web (NIST IR 8547):** Deprecated > 2030, disallowed > 2035; hybrid `ML-KEM-768` (NIST's default parameter set) + `ML-DSA-65` (cryptodoom's recommended default); CA/B Forum SC-081 leaf cap `200d → 100d` (15 Mar 2027) `→ 47d / 10d DCV reuse` (15 Mar 2029).
- **EU / UK / APAC:** EU Coordinated Implementation Roadmap (non-binding, for Member States: first steps and national roadmaps end-2026, high-risk end-2030, medium-risk end-2035); **BSI TR-02102-1 & ANSSI recommend hybrid PQC** (binding only in regulated or qualified scopes; ANSSI aims to require PQC for products entering qualification from 2027); UK NCSC (2028/2031/2035); **Australia ASD ISM does not approve EdDSA (Ed25519) or ML-DSA-44 at all, and stops approving classical public-key algorithms after 2030, and also ML-KEM-768, ML-DSA-65, AES-128/192, and SHA-224/256** (target `ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`; hybrids not recommended).
- **US federal civilian (EO 14412, OMB M-26-15):** HVAs and high-impact systems (not NSS): key establishment 31 Dec 2030 / signatures 31 Dec 2031 (EO 14412 dates); M-26-15 also prioritises systems with highly sensitive data.
- **US National Security Systems (CNSA 2.0, CNSSP 15):** acquisition gate **1 Jan 2027**, non-CNSA-2.0 equipment phased out by 31 Dec 2030, mandated 31 Dec 2031 (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`, single-tree SP 800-208 `LMS`/`XMSS`, with signing and state management in hardware such as an HSM; pure PQC allowed).

## 2. Search the repository (end-to-end, not just crypto imports)

Inspect dependency manifests, **server AND outbound client** TLS configs,
hardcoded pins, serialization/storage, CLI entrypoints, and non-web protocols:

- **Go:** the toolchain version (Go 1.24+ `crypto/mlkem`, Go 1.26+ SecP ML-KEM hybrids, Go 1.27+ `crypto/mldsa` & `tls.MLDSA44/65/87`) **and the main module's `go.mod` `go` line**, which decides the TLS defaults whatever the toolchain: it must say `go 1.24` or later for `X25519MLKEM768` and `go 1.26` or later for the SecP hybrids, or Go applies `tlsmlkem=0` / `tlssecpmlkem=0` (in a workspace, the `go.work` `go` line decides); imports of `crypto/tls`, `crypto/rsa`, `crypto/ecdh`, `crypto/ecdsa`, `crypto/ed25519`, `golang.org/x/crypto/ssh`. Check every `&tls.Config{}` (both servers and outbound `http.Client`/`tls.Dial`) for pinned `CurvePreferences` or `MaxVersion`, and check `GODEBUG=tlsmlkem=0` / `tlssecpmlkem=0` in the environment, `godebug` lines in `go.mod`/`go.work`, and `//go:debug` directives.
- **Node.js / TypeScript:** `node -v`, `process.versions.openssl` (Node.js 22.20+ and 24.5+/25/26 bundle OpenSSL 3.5+; ML-DSA landed in 24.6+, ML-KEM `crypto.encapsulate`/`decapsulate` & Web Crypto ML-KEM/ML-DSA in 24.7+), `node:tls`, `node:crypto`, `jose`, `jsonwebtoken`, custom `ecdhCurve` or `ciphers`.
- **Python:** `cryptography` (`pyca/cryptography` v48+ exposes ML-KEM/ML-DSA via OpenSSL 3.5+/4.x, AWS-LC, or BoringSSL backends—not native Rust; v49+ adds X.509 ML-DSA signing/loading, v50+ enables ML-DSA in X.509 verification by default, v51+ bundles OpenSSL 4.1.x and adds OpenSSH `ssh-mldsa44-ed25519` key support), `ssl.SSLContext`, `pyjwt`, `paramiko`, `asyncssh`.
- **Rust:** `rustls` 0.23+ with `aws-lc-rs` (`0.23.48+` always prefers `X25519MLKEM768` regardless of crate features and deprecates `ring`; `0.23.27–0.23.47` preferred it via the default `prefer-post-quantum` feature and `0.23.22–0.23.26` offered it last; `ring` lacks ML-KEM), `openssl`, `ed25519-dalek`, `rPGP`.
- **SSH libraries & servers:** `golang.org/x/crypto/ssh`, `SSH.NET`, `AsyncSSH`, `Apache MINA SSHD`, `PuTTY`, and `sshd_config`. Target **OpenSSH 10.6+** (`mlkem768x25519-sha256` KEX per RFC 10042 works immediately by default with no new keys since 10.0; Category 2 hybrid `ssh-mldsa44-ed25519` is in 10.6's default algorithm lists once host/user keys are generated (last in host-key preference, so classical host keys still win where both exist)—remove/regenerate any OpenSSH 10.4–10.5 `ssh-mldsa44-ed25519@openssh.com` experimental keys and config entries before upgrading, since 10.6 no longer recognises those names; check with `sshd -t`).
- **File / recipient / envelope encryption:** `age`, OpenPGP (`rPGP`/GnuPG), custom KMS/envelope wrappers (follow NIST SP 800-227 and use library implementations of X-Wing `draft-connolly-cfrg-xwing-kem` or HPKE `draft-ietf-hpke-pq`, both still Internet-Drafts; never roll custom HKDF combiners).
- **Edge, Email, Identity & Internal Infrastructure:** `nginx.conf` (`ssl_ecdh_curve`, `ssl_conf_command Groups`, `ssl_protocols`), Envoy, HAProxy, Caddy, Postfix/MTA STARTTLS + MTA-STS + **DANE TLSA pins** (check which certificates or keys the pins cover before CA rotation), Kubernetes Ingress, Istio (`COMPLIANCE_POLICY=pqc` is experimental and allows only `X25519MLKEM768` with TLS 1.3, rejecting classical clients; prefer `meshConfig.tlsDefaults.ecdhCurves: [X25519MLKEM768, X25519, P-256]`, which applies to gateways and other non-`ISTIO_MUTUAL` TLS only: mesh mTLS ignores it), CDN-to-origin TLS (e.g., Cloudflare Automatic Key Exchange), and OIDC/JWKS/COSE signing keys (RFC 9964 AKP keys).
- **Serialization, storage, pins & CLI entrypoints:** Hardcoded certificate/SPKI pins (check mobile, SDK and service clients before rotating certificates or CAs), database column sizes, PEM/DER/JWK/Bech32/wallet serializers, hardcoded key/signature byte-length checks, and CLI scripts.

## 3. Record every finding before editing

For each site, capture (optionally emitting a **CycloneDX 1.7 CBOM**; CISA's CBOM
minimum elements are due under EO 14412):

1. File path, line number, and affected serializers/CLI entrypoints.
2. Role: key exchange, key wrapping, signature, certificate/SPKI/TLSA pin, or protocol framing.
3. Complexity tier: config/binding toggle, library extension, or **multi-step protocol redesign** (stop and escalate protocol redesigns to a human reviewer).
4. Peer/interop profile: public browsers, internal services, mobile apps, or offline stored artifacts (determines classical fallback requirements).
5. Runtime / OpenSSL / OpenSSH version currently deployed and applicable compliance profile (Commercial NIST, EU/BSI/ANSSI, UK NCSC, ASD ISM, CNSA 2.0 or NCA Moderate/Advanced).

Proceed to the matching migration guide from `/guides/index.txt`.
