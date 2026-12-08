# Guide: SSH Post-Quantum Migration (OpenSSH 10.6+ & SSH Libraries)

Standards referenced:
- **IETF RFC 10042** (`mlkem768x25519-sha256` hybrid SSH key exchange)
- **NIST FIPS 203** (`ML-KEM-768` / `ML-KEM-1024`) and **NIST FIPS 204** (`ML-DSA`)
- **OpenSSH 10.6** (`ssh-mldsa44-ed25519` composite host/user authentication)

SSH represented **27% (6 of 22)** of real-world tasks in `PQCMigrate-Bench` and surfaced the highest-severity interop and verification failures (including custom combiner bugs that passed all internal unit tests yet failed against OpenSSH). Follow this guide in order: **key exchange first, host/user authentication second, cross-implementation verification always.**

## 1. OpenSSH 10.6+ Servers & Clients

### Key exchange (immediate HNDL protection, zero key rotation required)
- `mlkem768x25519-sha256` (RFC 10042) has been the **default** KEX since OpenSSH 10.0.
- Check for hardcoded `KexAlgorithms` overrides in `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, and `~/.ssh/config` that silently disable it.
- If you pin `KexAlgorithms` explicitly, put `mlkem768x25519-sha256` first while preserving classical fallback:

```sshd
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256
```

### Hybrid host & user authentication keys (`ssh-mldsa44-ed25519`)
- OpenSSH 10.6 (October 2026) standardized Category 2 hybrid **`ssh-mldsa44-ed25519`** (dropping the experimental 10.4–10.5 `@openssh.com` suffix) and enables it by default once keys exist.
- **Upgrade hazard:** Before upgrading from OpenSSH 10.4–10.5 to 10.6, remove any experimental `ssh-mldsa44-ed25519@openssh.com` keys and config lines so `sshd` starts cleanly, then regenerate keys with 10.6:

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

## 2. Go `golang.org/x/crypto/ssh` (v0.42+ / v0.60+)

Version requirements:
- **Go 1.24–1.25:** `golang.org/x/crypto` **v0.42+** enables `mlkem768x25519-sha256` KEX by default.
- **Go 1.26+:** Required by `golang.org/x/crypto` **v0.60.0+** (`go 1.26.0` in its `go.mod`).
- **Go 1.27+ (without `fips140v1.0`):** Required for ML-DSA & composite `ssh-mldsa44-ed25519` host/user keys in `x/crypto/ssh` (on Go < 1.27, ML-DSA key APIs return `errMLDSAUnsupported`).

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

1. **Never roll a custom `mlkem768x25519-sha256` key-derivation combiner.** Per RFC 10042, the combined secret is `SHA-256(mlkem768_shared_secret || x25519_shared_secret)` (exact raw byte concatenation — **do NOT pre-hash** the ML-KEM shared secret with SHA3-256 or wrap it as an SSH `mpint`!). In `PQCMigrate-Bench`, an agent pre-hashed the ML-KEM shared secret in `SSH.NET`, passed 33/33 internal tests, and failed 0/1 against real OpenSSH.
2. **Preserve classical fallback:** Always keep `curve25519-sha256` / `ecdh-sha2-nistp256` after `mlkem768x25519-sha256` in default KEX order.
3. **Host-key & signature negative validation:** Explicitly test rejecting empty, truncated, extended, wrong-algorithm, and 1-bit-flipped host/user signatures (both models in `PQCMigrate-Bench` failed malformed-signature verification checks on `x/crypto/ssh` ML-DSA, and GPT-6.2 Sol achieved only a 33–40% pass rate across signing and verification components).
4. **Escalate custom protocol redesigns:** If an unmaintained SSH library lacks ML-KEM primitives or requires rewriting transport framing/state machines, stop and recommend upgrading the library or terminating SSH via OpenSSH 10.6+ / a supported proxy rather than implementing primitives from scratch.

## 4. Mandatory Verification Gate

1. **Inspect default KEX negotiation against an independent peer (OpenSSH ↔ library):**
   ```sh
   # Verify default client negotiates mlkem768x25519-sha256 (do NOT rely only on forced -o KexAlgorithms)
   ssh -vv -o BatchMode=yes -o ConnectTimeout=5 <host> 2>&1 | grep -E 'kex: algorithm:|kex: host key algorithm:'
   ```
2. **Verify classical fallback:**
   ```sh
   ssh -vv -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 <host> 2>&1 | grep 'kex: algorithm:'
   ```
3. **Run cryptodoom's pre-auth SSH probe** (completes full KEX through `SSH_MSG_NEWKEYS` without authenticating):
   - Public host: `GET https://cryptodoom.hazem.sa/api/v1/check?host=<host>&ssh=true`
   - Private/internal host: `go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest check <host> --allow-private --ssh`
4. **Commit permanent tests** covering default PQ KEX, classical fallback, and malformed/truncated host-key signature rejection, and confirm full non-truncated test output.
