# Guide: OpenSSL 3.5+ & Reverse Proxy TLS 1.3 Hybrid Key Exchange

> **[Saudi NCA](/guides/nca.md)** — Check each proxy listener and its origin connection separately. Review allowed groups, both TLS suite lists and every certificate path before using these browser examples.

Standards referenced:
- **NIST FIPS 203** (`ML-KEM-768` commercial default; `ML-KEM-1024` for CNSA 2.0)
- **IETF RFC 10024** (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`)
- **NIST IR 8547** (final, 27 October 2026)

## 1. Confirm OpenSSL 3.5+ (or 4.0 / 4.1+)

OpenSSL 3.5 LTS, 3.6, 4.0, and 4.1 ship built-in FIPS 203 ML-KEM, FIPS 204 ML-DSA, and FIPS 205 SLH-DSA without external `oqsprovider` builds. Confirm the linked OpenSSL version of your proxy binary (not just `/usr/bin/openssl`):

```sh
openssl version
openssl list -tls1_3 -tls-groups | grep -E 'X25519MLKEM768|SecP'
# For nginx, confirm the OpenSSL it was built/linked against:
nginx -V 2>&1 | grep -i openssl
```

(Add `-all-tls-groups` to `openssl list` to include alias names.)

## 2. Configure Reverse Proxies & Terminators Safely

Prefer TLS 1.3. Retain TLS 1.2 only where policy permits and legacy clients need it. Disable `TLSv1.0`, `TLSv1.1`, and static non-PFS `TLS_RSA_WITH_*` ciphers on TLS 1.2.

### Default group behavior by OpenSSL version
- **OpenSSL 3.5 / 3.6:** Leaving groups unset enables `X25519MLKEM768` by default alongside classical groups.
- **OpenSSL 4.0 / 4.1+:** Leaving groups unset enables `X25519MLKEM768` and `SecP256r1MLKEM768` by default, but **not** `SecP384r1MLKEM1024`.
- **When configuring explicitly:** Put `X25519MLKEM768` first (browser 1-RTT default), include `SecP384r1MLKEM1024` and `SecP256r1MLKEM768` for FIPS peers, and keep classical curves (`secp384r1:X25519:prime256v1`) so unmigrated clients still connect cleanly.

### nginx (built against OpenSSL 3.5+ / 4.x)

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1;
```

On nginx builds that reject hybrid names in `ssl_ecdh_curve`, pass them directly to OpenSSL:

```nginx
ssl_conf_command Groups X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1;
```

Also audit upstream (`proxy_ssl_*`) blocks so CDN-to-origin and proxy-to-upstream TLS are not pinned to classical curves or TLS 1.0/1.1. Validate with `nginx -t` before reloading.

### HAProxy (linked against OpenSSL 3.5+ / AWS-LC)

```haproxy
global
  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
  ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
  ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp384r1:X25519:prime256v1
```

### Envoy (BoringSSL)

Envoy uses BoringSSL, which supports `X25519MLKEM768`. **Envoy 1.40+** adds `X25519MLKEM768` to its default ECDH curves, so leave `ecdh_curves` in `CommonTlsContext.tls_params` unset there. **On Envoy 1.33–1.39** (1.34+ for FIPS builds) it is opt-in: set `ecdh_curves: [X25519MLKEM768, X25519, P-256]` explicitly. Envoy 1.32 and earlier bundle a BoringSSL that does not know the `X25519MLKEM768` name, so upgrade. Either way, set `tls_minimum_protocol_version: TLSv1_2`.

### Caddy & Traefik (Go `crypto/tls`)

**Traefik** inherits Go's unpinned `crypto/tls` defaults (`X25519MLKEM768` from Go 1.24, plus `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` from Go 1.26) and (from v3.8.1, v3.7.21, and v2.11.65) logs a warning if `curvePreferences` in a `TLSOption` lists no post-quantum group; remove any custom `curvePreferences` restriction. **Caddy** pins its own default list (`X25519MLKEM768`, `X25519`, P-256) and cannot offer the SecP hybrids. Its default list has no P-384, so if a P-384 classical fallback matters, set `curves x25519mlkem768 x25519 secp256r1 secp384r1` in the `Caddyfile`; otherwise leave `curves` unset. For both, use a current release built with Go 1.24+ and verify `GODEBUG` does not set `tlsmlkem=0` or `tlssecpmlkem=0`.

## 3. Middlebox MTU Sizing & Certificate Chain Hygiene

- **ClientHello sizing:** `X25519MLKEM768` adds a 1,216-byte key share (~1.5 KB ClientHello), which spans two TCP segments on a 1,500-byte MTU link. If PQ probes time out or reset while classical TLS 1.3 succeeds, audit upstream firewalls, WAFs, load balancers, and PMTUD.
- **Public TLS chains.** Inspect the paths built by each client, including intermediates and the root from its trust store. The server may omit the root. For [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) and [Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/), replace affected chains containing a P-256 CA before 15 March 2027. Check DANE TLSA and client SPKI pins first. Chrome excludes locally trusted private PKIs from this change.

## 4. Verify the general compatibility profile

Run all five checks (default client offer, targeted PQ, classical TLS 1.3 fallback, TLS 1.2 ECDHE fallback, and negative static-RSA rejection):

```sh
# 1) Default client offer (must negotiate X25519MLKEM768 automatically without forcing groups)
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -brief </dev/null

# 2) Targeted hybrid PQ group (repeat with SecP384r1MLKEM1024 / SecP256r1MLKEM768 if configured)
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519MLKEM768 -brief </dev/null

# 3) Classical TLS 1.3 fallback (must succeed for unmigrated peers)
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519:prime256v1:secp384r1 -brief </dev/null

# 4) Classical TLS 1.2 fallback (must negotiate an ECDHE-* ciphersuite; skip only if TLS 1.3-only)
openssl s_client -connect <host>:443 -servername <host> -tls1_2 -brief </dev/null

# 5) Negative check: static non-PFS RSA key exchange MUST fail handshake
openssl s_client -connect <host>:443 -servername <host> -tls1_2 -cipher kRSA -brief </dev/null
```

For public hosts, also run `GET https://cryptodoom.hazem.sa/api/v1/check?host=<host>`; for internal origins, run `go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest check <host> --allow-private`.
