# Saudi NCA NCS-2:2026

Use this guide before applying any stack example or general readiness fix. The [Arabic standard](https://cdn.nca.gov.sa/api/public/cms/files/5cf65ef5-2be6-4d20-abf5-b1385eb6abb5_NCS-2-ar_13-12-2026-.pdf) governs interpretation. Clause numbers below also locate the rules in the [English edition](https://cdn.nca.gov.sa/api/public/cms/files/a97b87a7-6e9b-420b-b353-a2da2c0dedd0_NCS-2-en_13-12-2026-.pdf#page=4). Check [NCA publications](https://nca.gov.sa/en/regulatory-documents/frameworks-and-standard-list/ncs/) for amendments.

## Choose the target

1. **Clauses 1-1 to 1-3.** Start with the [inventory](/guides/inventory.md). Record the owner, purpose, sensitivity and applicable mandates for each system and data flow in use, at rest and in transit. Include clients, intermediaries, providers and storage. A `.sa` domain cannot select a level.
2. **Moderate** accepts Moderate or Advanced components. **Advanced** requires every applicable component to satisfy Advanced. Unqualified requirements apply to both. Compare both levels if undecided and defer changes that depend on the choice.
3. Evaluate the full target today. Track grace periods, exemptions, sector rules and other obligations separately with authority, scope and dates. Where [ECC clause 2-8](https://cdn.nca.gov.sa/api/files/public/upload/86e09090-44e4-481f-bc28-355673607654_ECC--2024-EN.pdf#page=26) applies, document approval, implementation and periodic review.

## Read the evidence

Use `nca=moderate`, `nca=advanced` or `nca=both` for a checker request. The CLI takes `--nca` with the same values. Targeted JSON retains both levels. Match each numbered certificate to its subject and issuer in Technical details. Check the timestamp before comparing downloads. Keep `nca_target`, `checked_at`, `nca.edition`, `nca.revision` and `nca.scope`. Read `compliance_profiles.nca_moderate` or `compliance_profiles.nca_advanced` and each `nca.checks` entry for the selected level.

Each `nca.groups` entry gives the issue, suggested owner and zero-based indices into `nca.checks`. Count an issue once per level if any member fails. Keep each failing path as evidence and verify who operates it. For example, the same X25519 exchange on two addresses can be one issue with two failed checks.

`action_required` means the sample contains a confirmed failure. Otherwise the summary stays `incomplete`. The owner assesses the remaining controls locally. The checker cannot certify compliance.

- Keep default negotiation, optional support, advertised choices and effective configuration separate. A sampled endpoint cannot prove that only approved options are enabled. Account for every edge, origin, client, mail host, trust path and unchecked service separately.
- The checker flags weak or deprecated SSH options outside the clause 4-5 lists as advertised, even when key exchange is incomplete. A mail server that omits STARTTLS needs owner review of the route’s protection. A timed-out check stays inconclusive.
- A pass covers only the stated observation. Preserve failures even with partial coverage. Retry inconclusive measurements. Collect missing evidence for unassessed items. Refer interpretation questions to the security owner. Record evidence for any claim of non-applicability.

## Clause register and owner checklist

In exported reports, § means section. For example, §5-1-7 refers to the certificate signature requirement. Use the [numbered clause index](/guides/nca-coverage.txt) to track each subclause, including notes and items outside the public sample. For MCP, request `get_guide` with path `/guides/nca-coverage.txt`.

For each applicable row, check the source's subclauses, parameters and footnotes against the deployed implementation. The checker supplies selected protocol and certificate observations. Complete the rest locally with the application owner, operator, CA or provider. **M / A** denotes Moderate / Advanced.

### Section 2 Primitives

| Clause | What to verify |
|---|---|
| 2-1 to 2-3 | Match stream and block ciphers, IVs, nonce uniqueness, usage limits, authentication, hashes and output lengths. AES uses 128 or 192 bits for M and 256 for A. For A, document why implementing the other accepted hashes is infeasible and assess residual risk before relying on SHA2-384 or SHA3-384 (note 4). |
| 2-4-1 to 2-4-3 | Check generation records, padding, key sizes and curves. General RSA and finite-field DH are M compatibility options only (notes 5–6). M curves include P-384 and BrainpoolP384r1. A includes P-521, Curve448 and BrainpoolP512r1. Assess P-384 for A only under note 8, with implementation constraints for the alternatives and residual risk documented. |
| 2-5-1 to 2-5-3 | Identify how quantum safety is achieved, including any pre-shared key or QKD design. For PQ encryption verify an approved classical partner and a secure hybrid combiner. Use reviewed library implementations. Assess signatures separately. |
| 2-5-4 to 2-5-7 | Check exact parameters. M / A pairs are ML-KEM-768 / ML-KEM-1024, FrodoKEM-976 / FrodoKEM-1344 and ML-DSA-65 / ML-DSA-87. For SLH-DSA check the SHA2 or SHAKE family, 128 or 192 / 256 parameters and signature count. Apply notes 11–13 on variants and PQ-specific SHAKE outputs. |
| 2-6-1 to 2-6-6 | Document resource constraints before invoking note 10 for ML-KEM-512 or ML-DSA-44. For lightweight primitives document why conventional options are impractical, check the exact algorithm and plan replacement of short keys or digests under note 14. |

### Section 3 Application cryptography

| Clause | What to verify |
|---|---|
| 3-1 to 3-4 | Inspect modes, AEAD, MACs and key wrapping. Test nonce handling, tag length and per-key limits. CBC is M only. XTS is for disk storage. For GCM and GMAC check the complete IV construction in note 15 before judging a 96-bit nonce. Check CCM invocation counting under note 16. |
| 3-5-1 to 3-5-7, 3-5-10 | Match the KDF to its purpose. Never use a password directly as a key. Require unique salts of at least 128 bits for password derivation. PBKDF2 is M only with at least 600,000 iterations. |
| 3-5-8 to 3-5-9 | For scrypt verify N ≥ 2¹⁵ / 2¹⁷, r = 8 and p = 1. For Argon2id or Argon2i verify memory ≥ 64 MB / 1 GB, time cost ≥ 3 / 4, parallelism ≥ 4 and a tag matching the target strength. |
| 3-6 to 3-7 | Verify authenticated ephemeral ECDH, or the applicable transport or symmetric establishment rules including forward secrecy and wrapping. Check every HPKE component. ECIES is for compatibility (note 18). Apply clause 2-5 throughout. |
| 3-8 to 3-9 | Check curves, RSA-PSS restrictions (note 19), or LMS/XMSS hashes, PRF and state protection against reuse. For end-to-end encryption verify endpoint-only access, peer authentication, forward secrecy and independent session key verification (note 20). |

### Section 4 Protocols

| Clause | What to verify |
|---|---|
| 4-1 | Apply sections 2–3 and quantum safety to **every** protocol, including unlisted ones. For OIDC inspect actual issuance and verification policies. A JWKS only shows published keys. |
| 4-2 | Review IPsec policies for the exact integrity or ESP suites, encryption and authentication combinations. Account for the AH recommendation in note 21. |
| 4-3-1 to 4-3-6 | Review HTTPS, HTTP/3 and STARTTLS separately. Prefer TLS 1.3. Verify downgrade protection, allowed suites and HSTS where applicable. TLS 1.3 lists AES-128-GCM for M, AES-256-GCM and ChaCha20-Poly1305 for A. TLS 1.2 needs a legacy purpose and an exact listed suite, including Encrypt-then-MAC for CBC. Limit note 25's A RSA exception to qualifying CAs. |
| 4-4 | Inspect DNSSEC zone signatures (P-384/SHA-384 or Ed448, note 26) separately from DNS message authentication (HMAC-SHA384 / HMAC-SHA512). |
| 4-5 | Verify SSH-2, host and user keys, key exchange and encryption/integrity in each direction against their separate lists. Check actual selections as well as configured alternatives. |
| 4-6 to 4-9 | Obtain device or provider configuration for Bluetooth and BLE security modes, cellular algorithms, WPA3 mode and Kerberos encryption types. Keep emergency and 3GPP exceptions confined to clauses 4-7-4 and 4-7-5. |

**Decisions that need review.** Record each applicable rule separately and escalate unresolved readings with the exact clauses and evidence.

- A listed legacy TLS suite, classical DNSSEC signature or standalone SSH KEM cannot by itself settle clauses 2-5 and 4-1.
- [Clause 4-3-6](https://cdn.nca.gov.sa/api/public/cms/files/a97b87a7-6e9b-420b-b353-a2da2c0dedd0_NCS-2-en_13-12-2026-.pdf#page=25) lists two Advanced TLS 1.3 suites. A suite pass leaves the general hash requirements in clause 2-3 open. For `SecP384r1MLKEM1024` on Advanced, verify note 8 before relying on P-384.
- SSH lists particular X25519 and P-256 hybrids. Neither curve appears in the general clause 2-4-3 list. Do not transfer that SSH allowance to TLS or envelopes.

**Check what the TLS endpoint can enforce.** [Go’s CipherSuites setting](https://pkg.go.dev/crypto/tls#Config) only controls TLS through 1.2. If a stricter TLS 1.3 list is required, document the gap and choose a termination layer that can enforce the policy. [OpenSSL](https://docs.openssl.org/3.5/man3/SSL_CTX_set_cipher_list/) has a separate TLS 1.3 ciphersuites setting. [Node.js](https://nodejs.org/api/tls.html#modifying-the-default-tls-cipher-suite) takes the full TLS 1.3 suite names in its cipher list. Verify effective settings on every listener and origin.

For Saudi targets replace the stack guides' browser defaults and fallback expectations with the owner-approved policy. Verify accepted peers still work and disallowed alternatives are rejected. Preserve trust validation, interoperability tests and serialization checks.

### Sections 5–8 · Certificates, key management, randomness and QKD

| Clause | What to verify |
|---|---|
| 5-1-1 to 5-1-6 | Inspect every path. Check role-specific curves and RSA minima (4,096 bits for roots, 3,072 for other roles) alongside applicable RSA restrictions. PQ root keys require Advanced parameters. |
| 5-1-7 to 5-1-10 | Verify the actual PQ CA signature on every certificate, including roots. A PQ subject key or TLS handshake signature cannot establish this. Review X.509 validation, CRLs, ARLs, hashes and strength matching. Obtain missing issuers from the CA or trust store. |
| 5-2 | Compare full validity intervals. Maximum years are 20 for roots, 5 for intermediates or subordinate CAs and 2 / 1 for end users. Preserve shorter applicable browser limits (note 27). |
| 6-1 | Obtain module records and key history. Hardware private-key limits are 5 / 3 years. Software permits up to 2 years for M and is excluded for A. Properly protected keys may span renewals within those limits. Check clause 6-2-4-2 independently. |
| 6-2-1 to 6-2-5 | Verify generation, owner binding, trusted CA approval, root distribution, secure transport and installation, wrapping strength, hardware storage, authorization and owner control. |
| 6-2-6 to 6-2-10 | Verify fresh CRL or OCSP availability and actual validation, protected archival and retention, secure destruction and media disposal, key accounting, monitoring, approved roles and recovery procedures. |
| 7-1 to 7-2 | Request generator and entropy validation records. Check fresh hybrid PRNG seed entropy (128 / 256 bits), reseeding and statistical test results. |
| 8-1 to 8-2 | If QKD is used, verify ISO/IEC 23837 or both listed ETSI standards, hybrid combination, independent authentication, continuous error monitoring, physical protection and risk controls. |

**Section 9 · Appendices.** A–D are informational. Use E to cross-check algorithms, F–G for definitions and H for changes between editions.

## Close gaps locally

Keep one local record per asset and applicable clause. This example is for the owner or agent. Never upload private inventories, credentials, key material or tokens to the hosted checker.

```json
{
  "edition": "NCS-2:2026", "level": "advanced", "asset": "payments-origin",
  "role": "TLS signing", "clause": "6-1-2-2", "owner": "platform",
  "observed": "software module", "source": "provider record", "observed_at": "2026-12-17",
  "status": "fail", "exception": null, "review_on": "2027-01-15",
  "action": "Move signing to an approved hardware module",
  "verify": "Check module evidence, replacement key history and the deployed certificate path"
}
```

Separate measurements, attestations and provider records. Revisit stale or contradictory evidence. For every change, identify affected peers and pins, confirm library support, test approved and prohibited combinations, and plan rollback before rollout. If a provider or CA cannot meet the target, keep the gap open and name the dependency. Never weaken trust checks to improve a result.
