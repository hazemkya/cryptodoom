# Guide: Node.js TLS 1.3 & Post-Quantum Crypto (Node 22.20+ / 24.5+)

Standards referenced:
- **IETF RFC 10024** (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`)
- **NIST FIPS 203** (`ML-KEM-768` / `ML-KEM-1024`) and **NIST FIPS 204** (`ML-DSA-44` / `65` / `87`)

[Saudi NCA requirements](/guides/nca.md) · Review the deployed TLS defaults and each application KEM and signature separately. Standalone ML-KEM examples only demonstrate the API.

## 1. Confirm Runtime & Bundled OpenSSL 3.5+

Node.js **22.20.0+** (LTS) and **24.5.0+** bundle **OpenSSL 3.5+** with built-in TLS 1.3 `X25519MLKEM768`. Application crypto APIs require:
- **Node.js 24.6.0+:** `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` in `node:crypto`
- **Node.js 24.7.0+:** `crypto.encapsulate()` / `crypto.decapsulate()` for `ml-kem-512` / `ml-kem-768` / `ml-kem-1024`

Check your runtime first:

```sh
node -p "process.version + ' | OpenSSL ' + process.versions.openssl"
```

*(Note: `crypto.getCurves()` only lists elliptic curves, not OpenSSL 3.5+ hybrid KEM groups — an empty grep on `crypto.getCurves()` does NOT mean `X25519MLKEM768` is missing.)*

## 2. TLS 1.3 Servers & Outbound Clients (`node:tls`, `node:https`, `undici`/`fetch`)

### The #1 bug in existing Node.js codebases: hardcoded `ecdhCurve`
Node.js defaults to `tls.DEFAULT_ECDH_CURVE === 'auto'` and `minVersion: 'TLSv1.2'`, `maxVersion: 'TLSv1.3'`. On Node 22.20+ / 24.5+, leaving `ecdhCurve` unset **automatically negotiates `X25519MLKEM768`** on both servers and outbound clients while keeping classical TLS 1.3 and TLS 1.2 fallback intact.

Audit the repo for legacy pins that silently strip ML-KEM:

```sh
grep -rnE "ecdhCurve|minVersion|maxVersion|ciphers|TLSv1_2_method|secureProtocol" .
```

**Before (breaks PQ key exchange):**
```js
const server = https.createServer({
  key,
  cert,
  ecdhCurve: 'P-256:X25519', // Silently disables X25519MLKEM768!
});
```

**After (recommended — unpinned `ecdhCurve`, explicit ECDHE-only TLS 1.2 ciphers):**
```js
import https from 'node:https';

const server = https.createServer({
  key,
  cert,
  minVersion: 'TLSv1.2',
  // Node.js default TLS 1.2 ciphers still allow static non-PFS kRSA on RSA certs.
  // Restrict TLS 1.2 to ECDHE suites (TLS 1.3 cipher suites are unaffected) and leave
  // ecdhCurve unset ('auto') so bundled OpenSSL 3.5+ negotiates X25519MLKEM768 first.
  ciphers:
    'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:' +
    'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:' +
    'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256',
});
```

If a compliance policy requires explicitly offering `SecP384r1MLKEM1024` or `SecP256r1MLKEM768` alongside `X25519MLKEM768`, include classical curves after the hybrids so unmigrated peers do not fail:

```js
ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1'
```

Also audit outbound `https.Agent`, `undici.Agent`, `tls.connect`, and database/Redis TLS clients (`pg`, `ioredis`, `mongodb`) for custom `ecdhCurve` or `maxVersion: 'TLSv1.2'` overrides.

## 3. Application Crypto in Node.js 24.6+ / 24.7+ (`node:crypto`)

### FIPS 203 ML-KEM-768 key encapsulation + mandatory AEAD
```js
import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');

// Sender encapsulates a 32-byte shared key + 1,088-byte ciphertext
const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);

// Receiver decapsulates (FIPS 203 implicit rejection: corrupted 1,088-byte ciphertexts
// do NOT throw — they return a pseudorandom key, so ALWAYS bind to AEAD like AES-256-GCM!)
const recovered = crypto.decapsulate(privateKey, ciphertext);

// Replace the context with your protocol and version on both sides.
const context = Buffer.from('cryptodoom-envelope-v1');
const key = secret => crypto.hkdfSync('sha256', secret, Buffer.alloc(0), context, 32);
const nonce = crypto.randomBytes(12);
const sender = crypto.createCipheriv('aes-256-gcm', key(sharedKey), nonce);
sender.setAAD(context);
const encrypted = Buffer.concat([sender.update('message'), sender.final()]);
const tag = sender.getAuthTag();

const receiver = crypto.createDecipheriv('aes-256-gcm', key(recovered), nonce);
receiver.setAAD(context);
receiver.setAuthTag(tag);
// Only release the plaintext if final() authenticates it.
const plaintext = Buffer.concat([receiver.update(encrypted), receiver.final()]);
```

For hybrid application envelopes (combining `ML-KEM-768` + `X25519`), follow the [hybrid envelope guide](/guides/envelope-hybrid-kem.md) (NIST SP 800-227 / X-Wing / HPKE) rather than inventing an ad-hoc combiner.

### FIPS 204 ML-DSA-65 signing & verification
```js
import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
const sig = crypto.sign(null, Buffer.from(payload), privateKey); // null digest required for ML-DSA
const valid = crypto.verify(null, Buffer.from(payload), publicKey, sig);
```

## 4. Verify the general compatibility profile

1. **Default TLS negotiation against independent peer (OpenSSL 3.5+ / 4.x):**
   ```sh
   openssl s_client -connect 127.0.0.1:<port> -tls1_3 -brief </dev/null
   # Expect: Negotiated TLS1.3 group: X25519MLKEM768
   ```
2. **Classical TLS 1.3 & TLS 1.2 fallback + static RSA rejection:**
   ```sh
   openssl s_client -connect 127.0.0.1:<port> -tls1_3 -groups X25519:prime256v1:secp384r1 -brief </dev/null
   openssl s_client -connect 127.0.0.1:<port> -tls1_2 -brief </dev/null
   # Negative check: static non-PFS RSA on TLS 1.2 MUST fail handshake
   openssl s_client -connect 127.0.0.1:<port> -tls1_2 -cipher kRSA -brief </dev/null
   ```
3. **Negative crypto tests (committed in test suite):**
   - Flip 1 bit in ML-KEM ciphertext → verify derived AEAD decryption throws (do NOT assert `crypto.decapsulate` throws on valid-length tampered ciphertext!).
   - Verify `crypto.verify(null, msg, pub, ...)` returns `false` for empty, truncated (`sig.subarray(0, -1)`), extended (`Buffer.concat([sig, Buffer.from([0])])`), and 1-bit-flipped ML-DSA signatures.
4. **Serialization & PEM export/reload:** Export SPKI/PKCS8 PEM keys, reload with `crypto.createPublicKey`/`createPrivateKey`, and verify cross-runtime interop (e.g. Node ↔ OpenSSL).
