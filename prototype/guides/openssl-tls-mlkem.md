# Guide (Sample): OpenSSL 3.5+ & Reverse Proxy TLS 1.3 Hybrid Key Exchange

STATUS: PROTOTYPE SAMPLE GUIDE.

Standards referenced:
- **NIST FIPS 203** (ML-KEM-768)
- **IETF RFC 10024** (`X25519MLKEM768`, IANA group `0x11EC`)

## 1. Confirm OpenSSL 3.5+

OpenSSL 3.5 ships built-in FIPS 203 ML-KEM, FIPS 204 ML-DSA, and FIPS 205
SLH-DSA support without external providers. Check your runtime first:

```sh
openssl version
openssl list -tls-groups -tls1_3 | grep X25519MLKEM768
```

## 2. Enable `X25519MLKEM768` in nginx (built against OpenSSL 3.5+)

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Reload nginx and check that the configuration passes `nginx -t` with no unknown
group errors.

## 3. Verify the negotiated group

```sh
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519MLKEM768:X25519 -brief </dev/null
```

Confirm `Negotiated TLS1.3 group: X25519MLKEM768`. If the server negotiates
`X25519` or `prime256v1` instead, verify that your CDN or upstream load
balancer is not terminating TLS with an older OpenSSL/BoringSSL build.
