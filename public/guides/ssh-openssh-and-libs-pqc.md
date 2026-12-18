# Guide: SSH Post-Quantum Migration (OpenSSH 10.6+ & SSH Libraries)

Standards referenced:
- **IETF RFC 10042** (`mlkem768x25519-sha256` hybrid SSH key exchange)
- **NIST FIPS 203** (`ML-KEM-768` / `ML-KEM-1024`) and **NIST FIPS 204** (`ML-DSA`)
- **OpenSSH 10.6** (`ssh-mldsa44-ed25519` composite host/user authentication)

SSH represented **27% (6 of 22)** of real-world tasks in `PQCMigrate-Bench` and surfaced interop and verification failures (including a key-exchange combiner bug that passed all 33 existing regression tests yet failed against OpenSSH). Follow this guide in order: **key exchange first, host/user authentication second, cross-implementation verification always.**

[Saudi NCA requirements](/guides/nca.md) · Use clause 4-5 to check the negotiated exchange, host and user keys, and both traffic directions separately. The sample fallback list and composite keys are for general interoperability.

## 1. OpenSSH 10.6+ Servers & Clients

### Key exchange (immediate HNDL protection, zero key rotation required)
- `mlkem768x25519-sha256` (RFC 10042) has been the **default** KEX since OpenSSH 10.0.
- Check for hardcoded `KexAlgorithms` overrides in `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, and `~/.ssh/config` that silently disable it.
- If you pin `KexAlgorithms` explicitly, put `mlkem768x25519-sha256` first while preserving classical fallback:

```sshd
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256
```

### Hybrid host & user authentication keys (`ssh-mldsa44-ed25519`)
- OpenSSH 10.6 (October 2026) dropped the experimental 10.4–10.5 `@openssh.com` suffix from Category 2 hybrid **`ssh-mldsa44-ed25519`** (specified in the IETF Internet-Draft `draft-ietf-sshm-composite-sigs`) and adds it to the default algorithm lists once keys exist (last in host-key preference, so a client that also accepts classical host keys still picks those).
- **Upgrade hazard:** Before upgrading from OpenSSH 10.4–10.5 to 10.6, remove or regenerate any experimental `ssh-mldsa44-ed25519@openssh.com` keys and config lines (10.6 no longer recognises those names, so config lines naming them fail `sshd -t`), then generate keys with 10.6:

```sh
# Generate hybrid host key alongside existing Ed25519 host key (preserving classical fallback)
sudo ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N ""

# Generate user key
ssh-keygen -t mldsa44-ed25519 -C "ops@example.com"
```

Keep both the hybrid host key and classical `ssh_host_ed25519_key` loaded in `sshd_config` during transition so older SSH clients do not break:

```sshd
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_ed25519_key
```

Validate with `sudo sshd -t` before restarting `sshd`.

## 2. Go `golang.org/x/crypto/ssh` (v0.38+ / v0.60+)

Version requirements:
- **Go 1.24–1.25:** `golang.org/x/crypto` **v0.38.0+** (built with Go 1.24+) enables `mlkem768x25519-sha256` KEX by default.
- **Go 1.26+:** Required by `golang.org/x/crypto` **v0.60.0+** (`go 1.26.0` in its `go.mod`).
- **Go 1.27+ (without `fips140v1.0`):** Required for ML-DSA & composite `ssh-mldsa44-ed25519` host/user keys in `x/crypto/ssh` (on Go < 1.27, ML-DSA key APIs return an error matching `errors.Is(err, errors.ErrUnsupported)`).

Key migration points:
- `ssh.KeyExchangeMLKEM768X25519` (`"mlkem768x25519-sha256"`) is **enabled and first by default** when `Config.KeyExchanges` is left `nil`.
- **Audit for explicit `KeyExchanges` pins:** Removing hardcoded classical-only `KeyExchanges` lists restores `mlkem768x25519-sha256` automatically while keeping classical fallback intact.
- **ML-DSA & composite host/user keys (`v0.60.0+`, Go 1.27+):** Use `ssh.KeyAlgoMLDSA44Ed25519` (`"ssh-mldsa44-ed25519"`), `ssh.KeyAlgoMLDSA44`, `ssh.KeyAlgoMLDSA65`, `ssh.KeyAlgoMLDSA87` for keys, and `ssh.CertAlgoMLDSA44Ed25519` (`"ssh-mldsa44-ed25519-cert"`) for SSH certificates.
- **Verify negotiated algorithms authoritatively:** Use `ClientConfig.AuthCallback` (`ctx.Algorithms.KeyExchange`, `ctx.Algorithms.HostKey`) or `conn.(ssh.AlgorithmsConnMetadata).Algorithms()` rather than guessing from `KEXINIT`.

```go
cfg := &ssh.ClientConfig{
	User: "deploy",
	// Leave Config.KeyExchanges nil to offer mlkem768x25519-sha256 first with classical fallback.
	HostKeyCallback: knownHostsCallback,
	Auth:            []ssh.AuthMethod{signerAuth},
}
```

## 3. Other SSH Libraries (AsyncSSH, SSH.NET, Apache MINA SSHD, Russh)

1. **Never roll a custom `mlkem768x25519-sha256` key-derivation combiner.** Per RFC 10042, the combined secret is `SHA-256(mlkem768_shared_secret || x25519_shared_secret)` (exact raw byte concatenation — **do NOT pre-hash** the ML-KEM shared secret with SHA3-256), and K is encoded as an SSH `string`, **not** an `mpint`, when computing the exchange hash H. In `PQCMigrate-Bench`, an agent hashed the ML-KEM shared secret with SHA3-256 in `SSH.NET`, passed all 33 existing regression tests, and failed the single interop test against OpenSSH.
2. **When policy permits classical fallback**, keep `curve25519-sha256` / `ecdh-sha2-nistp256` after `mlkem768x25519-sha256` in default KEX order.
3. **Host-key & signature negative validation:** Explicitly test rejecting empty, truncated, extended, wrong-algorithm, and 1-bit-flipped host/user signatures (both models in `PQCMigrate-Bench` failed the `x/crypto/ssh` ML-DSA checks that reject malformed signatures, and across the benchmark GPT-6.2 Sol passed 1 of 3 signing and 2 of 5 signature-verification component variants, GLM 5.3 Flash 2 of 3 and 3 of 5).
4. **Escalate custom protocol redesigns:** If an unmaintained SSH library lacks ML-KEM primitives or requires rewriting transport framing/state machines, stop and recommend upgrading the library or terminating SSH via OpenSSH 10.6+ / a supported proxy rather than implementing primitives from scratch.

## 4. Verify the general compatibility profile

1. **Inspect default KEX negotiation against an independent peer (OpenSSH ↔ library):**
   ```sh
   # Verify default client negotiates mlkem768x25519-sha256 (do NOT rely only on forced -o KexAlgorithms)
   ssh -vv -o BatchMode=yes -o ConnectTimeout=5 <host> 2>&1 | grep -E 'kex: algorithm:|kex: host key algorithm:'
   ```
2. **Verify classical fallback where permitted**
   ```sh
   ssh -vv -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 <host> 2>&1 | grep 'kex: algorithm:'
   ```
3. **Run cryptodoom's pre-auth SSH probe** (completes full KEX through `SSH_MSG_NEWKEYS` without authenticating):
   - For standalone SSH, use `/api/v1/ssh?target=<host>&port=<port>` or `cryptodoom ssh <host[:port]>` locally. Internal services require `--allow-private`.
   - For an HTTPS assessment that includes SSH on port 22, use `/api/v1/check?host=<host>&ssh=true`.
   - Compare the selected host key with the advertised list. A client may prefer a classical key even when the server offers both. Verify which key your deployed clients use.
4. **Commit permanent tests** covering default PQ KEX, classical fallback, and malformed/truncated host-key signature rejection, and confirm full non-truncated test output.
