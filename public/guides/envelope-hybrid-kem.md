# Guide: Envelope & Application Hybrid KEMs (NIST SP 800-227, HPKE, X-Wing)

Standards and drafts referenced:
- **NIST FIPS 203** (`ML-KEM-768` commercial default; `ML-KEM-1024` for CNSA 2.0)
- **NIST SP 800-227** (Recommendations for Key-Encapsulation Mechanisms & hybrid combiners)
- **IETF RFC 9180 + `draft-ietf-hpke-pq`** (Post-Quantum & Hybrid HPKE)
- **`draft-connolly-cfrg-xwing-kem`** (X-Wing standalone `ML-KEM-768 + X25519` hybrid KEM; an individual Internet-Draft, not endorsed by the IETF and not a standard)

Application-layer encryption made up 4 of the 22 `PQCMigrate-Bench` tasks (file recipients in `age`/Kage, OpenPGP encryption in rPGP, and messaging in MLS++); one agent's `age` patch failed the project's command-line test script. The benchmark's one combiner bug was in SSH: SSH.NET combined the shared secrets with the wrong hash (see the SSH guide). This guide covers that mistake for application code (**never invent a custom combiner**) along with **FIPS 203 implicit rejection**.

[Saudi NCA requirements](/guides/nca.md) · Check the classical component, PQ parameters, combiner, KDF and AEAD together. X-Wing uses X25519, outside the curve list in clause 2-4-3.

## 1. Critical Rule: Never Invent a Custom Hybrid Combiner

A standalone hybrid KEM (outside TLS 1.3) **cannot** simply concatenate or hash `ss_mlkem || ss_x25519` without binding ciphertexts and public keys:
- **TLS 1.3 `X25519MLKEM768` (`0x11EC`)** relies on the TLS handshake transcript hash to bind public keys and ciphertexts.
- **Standalone envelopes have no TLS transcript.** Use **HPKE (`crypto/hpke`)** or **X-Wing (`draft-connolly-cfrg-xwing-kem`)**, which bind the classical ciphertext and public key into the combiner per NIST SP 800-227.
- **Swapping TLS 1.3's combiner for X-Wing breaks interoperability.**

## 2. Go 1.26 / 1.27+ Standard Library: `crypto/hpke` (Recommended)

Go 1.26+ ships RFC 9180 HPKE with built-in post-quantum hybrids in the standard library — **zero third-party dependencies**:
- `hpke.MLKEM768X25519()` — X-Wing hybrid KEM (commercial default)
- `hpke.MLKEM768P256()` — FIPS hybrid KEM
- `hpke.MLKEM1024P384()` — P-384 hybrid with ML-KEM-1024
- `hpke.MLKEM768()` / `hpke.MLKEM1024()` — pure ML-KEM (when policy mandates pure PQC)

```go
package envelope

import (
	"crypto/hpke"
	"fmt"
)

// SealPayload encrypts plaintext with hybrid ML-KEM-768 + X25519 (X-Wing) HPKE + AES-256-GCM.
func SealPayload(pub hpke.PublicKey, domainInfo, plaintext []byte) ([]byte, error) {
	return hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), domainInfo, plaintext)
}

// OpenPayload authenticates and decrypts the HPKE envelope.
// Tampered ciphertexts fail AEAD authentication even under FIPS 203 implicit rejection.
func OpenPayload(priv hpke.PrivateKey, domainInfo, sealed []byte) ([]byte, error) {
	pt, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), domainInfo, sealed)
	if err != nil {
		return nil, fmt.Errorf("envelope open failed: %w", err)
	}
	return pt, nil
}
```

Key generation & serialization (store the compact seed, not expanded keys):

```go
kem := hpke.MLKEM768X25519()
priv, err := kem.GenerateKey()
pubBytes := priv.PublicKey().Bytes()
// Rehydrate: pub, err := kem.NewPublicKey(pubBytes)
```

## 3. Standalone FIPS 203 ML-KEM & Mandatory AEAD Rule

If you use raw `ML-KEM-768` (`crypto/mlkem` in Go 1.24+, `crypto.encapsulate`/`decapsulate` in Node 24.7+, or `MLKEM768PrivateKey` in Python `cryptography` v48+/v50+):
1. **FIPS 203 implicit rejection:** Decapsulating a corrupted or bit-flipped 1,088-byte ciphertext **does NOT return an error or throw an exception** — it silently returns a pseudorandom 32-byte key.
2. **Always bind to AEAD:** Never use raw ML-KEM shared secrets with unauthenticated encryption (e.g., AES-CBC without MAC). Always derive an AEAD key (AES-256-GCM or ChaCha20-Poly1305) with domain-separated HKDF/KDF and bind the version/algorithm header as AAD so tampered ciphertexts fail cleanly at AEAD open.
3. **Mind API return order differences across languages:**
   - **Go (`crypto/mlkem`):** `ss, ct := ek.Encapsulate()`
   - **Python (`cryptography` v48–v51):** `ss, ct = pk.encapsulate()` (shared secret FIRST, ciphertext SECOND)
   - **Node.js (`24.7+`):** `const { ciphertext, sharedKey } = crypto.encapsulate(publicKey)` (named object properties)

## 4. Exact Byte Sizes & Serialization Checklist

Before changing code, audit every database column, Protobuf/JSON/CBOR codec, fixed-size buffer, and CLI script (in `PQCMigrate-Bench` the two models passed only 6 and 7 of 11 key-encoding component variants, 55–64%):

| Primitive | Public key | Ciphertext | Shared secret | Private seed |
| :--- | :---: | :---: | :---: | :---: |
| `ML-KEM-768` | 1,184 B | 1,088 B | 32 B | 64 B |
| `ML-KEM-1024` | 1,568 B | 1,568 B | 32 B | 64 B |
| `ML-KEM-768 + X25519` (X-Wing / HPKE) | 1,216 B | 1,120 B | 32 B | 32 B seed |

- **Version every envelope header** (e.g. `v1: x25519`, `v2: hpke-mlkem768-x25519`) so existing classical ciphertexts remain readable during dual-read migration!
- **Never delete classical decrypt paths** until all persisted ciphertexts have been re-encrypted and verified.

## 5. Mandatory Verification Gate

1. **Known-Answer Tests / Cross-implementation check:** Validate ML-KEM via `crypto/mlkem/mlkemtest` (Go 1.26+) or NIST ACVP vectors, and test HPKE/KEM interop against an independent implementation when possible.
2. **Backward compatibility:** Confirm existing v1 classical ciphertexts still decrypt after enabling v2 hybrid encryption.
3. **Negative / tamper tests:** Flip 1 bit in the KEM ciphertext, 1 bit in the AEAD ciphertext, 1 bit in the AAD/domain info, and pass truncated/empty/oversized ciphertexts — **every single case must return an authentication error**.
4. **End-to-end serialization & CLI test:** Serialize public/private keys to storage format (PEM/JSON/DB/file), reload in a fresh instance, and test CLI encrypt/decrypt commands end to end.
