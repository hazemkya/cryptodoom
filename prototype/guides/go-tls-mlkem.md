# Guide: Migrate Go TLS 1.3 & Key Encapsulation to ML-KEM-768 (Prototype Draft)

Standards referenced:
- **NIST FIPS 203** — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM-768)
- **IETF RFC 10024** — Hybrid TLS 1.3 key exchange `X25519MLKEM768` (IANA group `0x11EC` / `4588`)
- **NIST IR 8547** — Transition to Post-Quantum Cryptography Standards (October 2026)

Human-readable page: `/guide/go-tls-mlkem/`

## Why this migration comes first

TLS traffic encrypted with classical ECDHE (`X25519` or `P-256`) can be
recorded in transit today and decrypted once a cryptanalytically relevant
quantum computer exists ("harvest now, decrypt later"). Migrating TLS 1.3 key
exchange to the hybrid group `X25519MLKEM768` closes this exposure immediately
while remaining secure if either X25519 or ML-KEM-768 holds.

## Prerequisites

- **Go 1.24 or newer** (introduces `crypto/mlkem` and enables
  `tls.X25519MLKEM768` by default in `crypto/tls`).
- **Go 1.25 or newer recommended** (exposes `tls.ConnectionState.CurveID` so
  tests and telemetry can verify the negotiated group directly).

## Step 1: Audit `go.mod` and every `tls.Config`

Search the repository for:
- `go ` version directive in `go.mod` and CI/Dockerfile toolchains.
- Every `&tls.Config{...}` literal.
- Any `GODEBUG` setting containing `tlsmlkem=0` (disables ML-KEM in TLS 1.3).

Watch for the two most common silent blockers in Go codebases:
1. **Pinned `CurvePreferences`:** Setting `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}`
   overrides Go 1.24+'s default and **silently turns off `tls.X25519MLKEM768`**.
2. **TLS 1.2 ceiling:** `X25519MLKEM768` requires TLS 1.3. Any `MaxVersion: tls.VersionTLS12`
   prevents post-quantum negotiation.

## Step 2: Update `crypto/tls` configuration

### Before (classical only — vulnerable to harvest-now, decrypt-later)

```go
tlsConfig := &tls.Config{
    MinVersion: tls.VersionTLS12,
    CurvePreferences: []tls.CurveID{
        tls.X25519,
        tls.CurveP256,
    },
}
```

### After (hybrid post-quantum TLS 1.3)

Either leave `CurvePreferences: nil` (Go 1.24+ automatically puts
`tls.X25519MLKEM768` first), or declare it explicitly when you must enforce an
allowlist:

```go
tlsConfig := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768, // Hybrid X25519 + FIPS 203 ML-KEM-768 (RFC 10024, 0x11EC)
        tls.X25519,         // Classical fallback for legacy peers
    },
}
```

Note on packet sizes: RFC 10024 `X25519MLKEM768` sends a 1,216-byte client key
share (1,184-byte ML-KEM-768 encapsulation key + 32-byte X25519 key) and a
1,120-byte server key share (1,088-byte ciphertext + 32-byte X25519 key).
Verify that any middleboxes, firewalls, or custom TLS parsers in front of the
service handle multi-packet TLS ClientHello messages cleanly.

## Step 3: Replace application-level classical key wrapping with `crypto/mlkem`

Where application code uses classical ECDH or RSA-OAEP to establish a shared
symmetric key (for example, wrapping an AES-256-GCM data encryption key), use
Go's standard library `crypto/mlkem` (FIPS 203 ML-KEM-768):

- Encapsulation (public) key: `1,184` bytes (`mlkem.EncapsulationKeySize768`)
- Ciphertext: `1,088` bytes (`mlkem.CiphertextSize768`)
- Shared secret: `32` bytes (`mlkem.SharedKeySize`)
- Decapsulation (secret) key seed: `64` bytes (`mlkem.SeedSize`) — persist the
  64-byte seed (`dk.Bytes()`) securely rather than expanding the full 2,400-byte
  internal representation.

```go
package pqc

import (
    "crypto/mlkem"
    "fmt"
)

func WrapKey(recipientPubKey []byte) (sharedKey, ciphertext []byte, err error) {
    ek, err := mlkem.NewEncapsulationKey768(recipientPubKey)
    if err != nil {
        return nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", err)
    }
    sharedKey, ciphertext = ek.Encapsulate()
    return sharedKey, ciphertext, nil
}

func UnwrapKey(dk *mlkem.DecapsulationKey768, ciphertext []byte) ([]byte, error) {
    sharedKey, err := dk.Decapsulate(ciphertext)
    if err != nil {
        return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
    }
    return sharedKey, nil
}
```

Combine the 32-byte `sharedKey` with an existing classical ECDH shared secret
through HKDF-SHA256 if your threat model requires hybrid transition security.

## Step 4: Verify the migration

1. **Automated Go handshake test (Go 1.25+):**
   Connect a test client to your `httptest.NewUnstartedServer` configured with
   your production `tls.Config` and assert:

   ```go
   state := resp.TLS
   if state.Version != tls.VersionTLS13 {
       t.Fatalf("got TLS %x, want TLS 1.3", state.Version)
   }
   if state.CurveID != tls.X25519MLKEM768 {
       t.Fatalf("got CurveID %v, want X25519MLKEM768", state.CurveID)
   }
   ```

2. **Check `GODEBUG`:** Confirm `tlsmlkem=0` is absent from environment files,
   systemd units, Dockerfiles, and Kubernetes manifests.
3. **Live handshake verification (OpenSSL 3.5+):**
   ```sh
   openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519MLKEM768:X25519 -brief </dev/null
   ```
   Expected output includes `Protocol version: TLSv1.3` and `Negotiated TLS1.3 group: X25519MLKEM768`.
4. **Update storage schemas if persisting keys/ciphertexts:** Ensure database
   columns or wire framing accommodate 1,184-byte public keys and 1,088-byte
   ciphertexts.

## What this guide does NOT finish

- **TLS leaf/intermediate certificates:** Public WebPKI CAs are transitioning on
  their own browser-trust schedules. Enabling `X25519MLKEM768` secures session
  confidentiality today without waiting for PQC X.509 certificates.
- **Application digital signatures (JWTs, webhooks, release signing):** Plan
  migration to FIPS 204 ML-DSA-65 (public key 1,952 bytes, signature 3,309
  bytes) or FIPS 205 SLH-DSA as a second phase.
