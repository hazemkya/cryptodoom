# Guide: Python `cryptography` (v48–v51+) & TLS Post-Quantum Migration

Standards referenced:
- **NIST FIPS 203** (`ML-KEM-768` / `ML-KEM-1024`)
- **NIST FIPS 204** (`ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`)
- **IETF RFC 10024** (`X25519MLKEM768` over OpenSSL 3.5+ / 4.x in `ssl`)

[Saudi NCA requirements](/guides/nca.md) · Assess both OpenSSL backends. The sample software keys and browser fallbacks do not establish Advanced protection.

## 1. Confirm `cryptography` Version & Linked OpenSSL 3.5+ / 4.x Backend

`pyca/cryptography` **v48.0+** (through v50/v51+) exposes `ML-KEM` and `ML-DSA` backed by **OpenSSL 3.5+ or 4.x** (binary wheels ship OpenSSL 3.5+/4.x; source builds against older distro OpenSSL 3.0/3.2 will raise `UnsupportedAlgorithm` at runtime!).

Always verify BOTH the Python `ssl` module's OpenSSL AND `cryptography`'s OpenSSL backend:

```sh
python3 -c '
import ssl, cryptography
from cryptography.hazmat.backends import default_backend
print("ssl OpenSSL:", ssl.OPENSSL_VERSION)
print("cryptography:", cryptography.__version__, "|", default_backend().openssl_version_text())
'
```

## 2. Python `ssl` TLS 1.3 (Clients & Servers)

When Python is linked against OpenSSL 3.5+ / 4.x, `ssl.create_default_context()` negotiates `X25519MLKEM768` automatically while keeping classical fallback.

Audit the codebase for overrides that disable PQ or downgrade TLS:
```sh
grep -rnE "set_ecdh_curve|set_ciphers|minimum_version|maximum_version|PROTOCOL_TLSv1|OP_NO_TLSv1_3" .
```

- Remove calls to `ctx.set_ecdh_curve("prime256v1")` (which pins TLS to a single classical curve!).
- Keep `ctx.minimum_version = ssl.TLSVersion.TLSv1_2` and leave `maximum_version` unset (`TLSv1.3`).
- For `urllib3`, `requests`, `httpx`, `aiohttp`, `uvicorn`, `gunicorn`, and `asyncpg`, verify custom `SSLContext` builders do not set legacy `ecdh_curve` or `TLSv1.2` caps.

## 3. FIPS 203 ML-KEM (`cryptography.hazmat.primitives.asymmetric.mlkem`)

[`public_key.encapsulate()`](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/) returns **`(shared_secret, ciphertext)`** in that order. For ML-KEM-768 the secret is 32 bytes and the ciphertext is 1,088 bytes. This standalone example assumes the sender has verified the recipient's public key. It demonstrates payload integrity only. Authenticate the sender separately and use a reviewed hybrid scheme where required.

```python
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os

AAD = b"v1:mlkem768"

def aead(secret):
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"cryptodoom-envelope-v1",  # Replace with your protocol and version.
    ).derive(secret)
    return AESGCM(key)

def encrypt(pub, plaintext):
    shared_secret, ciphertext = pub.encapsulate()
    nonce = os.urandom(12)
    encrypted = aead(shared_secret).encrypt(nonce, plaintext, AAD)
    return ciphertext, nonce, encrypted

def decrypt(priv, ciphertext, nonce, encrypted):
    recovered = priv.decapsulate(ciphertext)
    return aead(recovered).decrypt(nonce, encrypted, AAD)

priv = mlkem.MLKEM768PrivateKey.generate()
ciphertext, nonce, encrypted = encrypt(priv.public_key(), b"example")
plaintext = decrypt(priv, ciphertext, nonce, encrypted)
```

For CNSA 2.0 (Category 5), use `mlkem.MLKEM1024PrivateKey` with `hashes.SHA384()`. For hybrid envelopes combining `ML-KEM-768` + `X25519`, follow the [hybrid envelope guide](/guides/envelope-hybrid-kem.md) (NIST SP 800-227 / X-Wing / HPKE).

## 4. FIPS 204 ML-DSA & X.509 Certificates (`cryptography.hazmat.primitives.asymmetric.mldsa`)

Raw `ML-DSA` signing/verification landed in `cryptography` **v48.0+** for the standard OpenSSL-backed wheels (v47.0 for AWS-LC/BoringSSL builds), X.509 ML-DSA certificate signing/loading requires **v49.0+**, default `x509.verification` acceptance requires **v50.0+**, and OpenSSH `ssh-mldsa44-ed25519` serialization requires **v51.0+**.

```python
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.exceptions import InvalidSignature
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

priv = mldsa.MLDSA65PrivateKey.generate()
pub = priv.public_key()

message = b"release-manifest-v1"
sig = priv.sign(message)
pub.verify(sig, message)  # Raises InvalidSignature on any mismatch

# Self-signed / internal PKI X.509 certificate with ML-DSA-65 (algorithm=None required for ML-DSA!)
now = datetime.datetime.now(datetime.timezone.utc)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "internal-ca.example.internal")])
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(pub)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=30))
    .sign(priv, None)
)
```

*(On `cryptography` v51+, OpenSSH `ssh-mldsa44-ed25519` key serialization is also supported alongside standard PEM/DER SPKI/PKCS8.)*

## 5. Verify the general compatibility profile

1. **Test ML-KEM implicit rejection.** In the ML-KEM example, set `tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]`. Decapsulation returns a different 32-byte secret. Confirm `decrypt(priv, tampered, nonce, encrypted)` raises `cryptography.exceptions.InvalidTag`.
2. **Test ML-DSA negative inputs:** Verify `pub.verify(...)` raises `InvalidSignature` for `b""`, `sig[:-1]`, `sig + b"\x00"`, 1-bit-flipped `sig`, and 1-bit-flipped message.
3. **Cross-implementation check:** Export PEM (`public_bytes` / `private_bytes`) and verify a signature or X.509 cert with `openssl` 3.5+ / 4.x.
4. **TLS verification (if serving/calling TLS):** Verify default `ssl` context negotiates `X25519MLKEM768` AND falls back cleanly to classical `X25519`/`P-256`.
