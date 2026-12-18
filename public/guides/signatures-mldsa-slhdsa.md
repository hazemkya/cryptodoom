# Guide: Digital Signatures (FIPS 204 ML-DSA, FIPS 205 SLH-DSA, RFC 9964 JOSE & COSE)

Standards referenced:
- **NIST FIPS 204** (`ML-DSA-65` commercial default; `ML-DSA-87` CNSA 2.0; `ML-DSA-44` Category 2)
- **NIST FIPS 205** (`SLH-DSA` stateless hash-based fallback, conservative security assumption)
- **IETF RFC 9964** (ML-DSA for JOSE / JWT and COSE using AKP keys)
- **NIST SP 800-208** (`LMS` / `XMSS` stateful hash-based signatures — **HSM-only**)

In `PQCMigrate-Bench`, GPT-6.2 Sol passed **1 of 3 signing** and **2 of 5 signature-verification** component variants and GLM 5.3 Flash passed 2 of 3 and 3 of 5 (one of GPT-6.2 Sol's signing failures, Activeledger, was a two-second test timeout with no defect found), both models failed the `x/crypto/ssh` ML-DSA checks that reject malformed signatures, and one patch left wallet serialization limited to the classical key. Write **negative malformed-signature tests** and migrate **key encoding and sizes** along with the signature calls.

[Saudi NCA requirements](/guides/nca.md) · Check the selected level, key storage and signature parameters before using these examples. For certificates, verify every CA signature separately under clause 5-1-7.

## 1. Choose the Right Algorithm

| Use case | Algorithm | Public key | Signature | Private key / seed |
| :--- | :--- | :---: | :---: | :---: |
| **Commercial default (APIs, tokens, private PKI, artifacts)** | `ML-DSA-65` (FIPS 204) | 1,952 B | 3,309 B | 32 B seed |
| **US National Security Systems / CNSA 2.0 (Category 5)** | `ML-DSA-87` (FIPS 204) | 2,592 B | 4,627 B | 32 B seed |
| **Conservative hash-based fallback (long-lived roots, offline signing)** | `SLH-DSA-SHA2-128s` / `192s` / `256s` (FIPS 205) | 32–64 B | 7,856–29,792 B | 64–128 B key (48–96 B seed) |
| **Firmware / boot ROM (CNSA 2.0, HSM only)** | Single-tree `LMS` / `XMSS` (SP 800-208) | — | — | **Monotonic HSM counter ONLY** |

- **Never deploy SP 800-208 `LMS`/`XMSS` in software, VMs, containers, or snapshotted disks:** Reusing a one-time state index catastrophically leaks the private key.
- **Do not deploy FIPS 206 (`FN-DSA` / Falcon) or `HQC`:** Neither has a final NIST FIPS standard yet.
- **Prioritize key establishment (TLS / SSH / KEM) before signatures** unless you issue long-lived artifacts, root certificates, or firmware.

## 2. Native Runtime APIs (Verified on Live Runtimes)

### Go 1.27+ (`crypto/mldsa` & `crypto/x509`)
Go 1.27 provides native FIPS 204 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` in `crypto/mldsa` and `crypto/x509`:

```go
priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
sig, err := priv.Sign(rand.Reader, msg, nil)
err = mldsa.Verify(priv.Public().(*mldsa.PublicKey), msg, sig, nil)
```

Store the 32-byte seed (`priv.Bytes()`) and rehydrate with `mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)`.

### Node.js 24.6+ (`node:crypto`)
```js
import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
// Pass null as digest algorithm — ML-DSA hashes internally per FIPS 204.
const sig = crypto.sign(null, Buffer.from(message), privateKey);
const ok = crypto.verify(null, Buffer.from(message), publicKey, sig);
```

### Python `cryptography` v48+ / v50+ (OpenSSL 3.5+ / 4.x backend)
```python
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.exceptions import InvalidSignature

priv = mldsa.MLDSA65PrivateKey.generate()
pub = priv.public_key()
sig = priv.sign(message)
pub.verify(sig, message)  # Raises InvalidSignature on any mismatch or malformed input
```

### OpenSSL 3.5+ / 4.x CLI
```sh
openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
openssl pkey -in mldsa65.key -pubout -out mldsa65.pub
openssl pkeyutl -sign -inkey mldsa65.key -rawin -in payload.bin -out payload.sig
openssl pkeyutl -verify -pubin -inkey mldsa65.pub -rawin -in payload.bin -sigfile payload.sig
```

## 3. JOSE / JWT & OIDC JWKS (IETF RFC 9964)

[RFC 9964 section 3](https://www.rfc-editor.org/rfc/rfc9964.html#section-3) defines Algorithm Key Pair (AKP). A `COSE_Key` uses `1: 7` for its key type and byte strings for key material. The JSON Web Key (JWK) below uses `"kty": "AKP"` and base64url encoding.

```json
{
  "kty": "AKP",
  "alg": "ML-DSA-65",
  "kid": "2026-12-mldsa65-01",
  "use": "sig",
  "pub": "<base64url-encoded 1952-byte ML-DSA-65 public key>"
}
```

- **`alg` is REQUIRED** on every `"kty": "AKP"` key (`"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"`).
- **`priv`** (private JWK only; **never** publish in JWKS!) holds the **base64url-encoded 32-byte seed**, not the expanded key.
- **RFC 7638 JWK Thumbprints** hash `{"alg":...,"kty":"AKP","pub":...}` in lexicographic key order.
- **Token size budget:** An `ML-DSA-65` JWS signature is ~4.4 KB base64url. Audit HTTP header/cookie limits (browsers cap cookies at ~4 KB; reverse proxies often cap headers at 8 KB) before moving session cookies to ML-DSA JWTs — prefer opaque session IDs or keep ML-DSA JWTs in `Authorization: Bearer` headers.

## 4. Safe Dual-Verification Cutover

Never flip verifiers in a single deployment:
1. **Publish new `ML-DSA-65` public keys** alongside existing RSA/ECDSA keys in JWKS / trust stores.
2. **Deploy verifiers** that validate `alg` explicitly against the key's `alg` (preventing algorithm-confusion attacks) and accept both classical and `ML-DSA-65`.
3. **Switch signers** to `ML-DSA-65` once all verifiers are rolled out.
4. **Retire classical signing keys** after max token TTL expires.

## 5. Mandatory Verification Gate (Especially Negative Tests!)

1. **Cross-implementation verification:** Export the public key (SPKI PEM or RFC 9964 JWK) and signature from your runtime and verify with an independent tool (e.g., Go ↔ OpenSSL 3.5+/4.x or Python ↔ Node).
2. **Malformed signature negative tests (mandatory):** Verify that ALL of the following are rejected (`err != nil` / `false` / `InvalidSignature`):
   - Empty signature (`0` bytes)
   - Truncated signature (`len - 1` bytes)
   - Extended signature (`len + 1` trailing byte — catches parsers that ignore trailing data!)
   - 1-bit flip in the signature AND 1-bit flip in the message
   - Wrong algorithm header or mismatched public key (e.g., `ML-DSA-44` key verifying `ML-DSA-65` token)
3. **Dual-verification test:** Confirm previously issued classical tokens/artifacts still verify during the transition window.
4. **Serialization & limits test:** Confirm database columns, HTTP header buffers, and CLI verify commands handle 1,952-byte keys and 3,309-byte signatures without truncation.
