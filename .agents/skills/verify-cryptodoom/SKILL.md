---
name: verify-cryptodoom
description: End-to-end verification checklist for cryptodoom (Go 1.27 probe engine, runtime-verified migration guides, Cloudflare Worker API & MCP, UI parity, and live cryptodoom.hazem.sa checks).
---

# Verify cryptodoom

Run these checks in order after any change to `probe/`, `cmd/`, `worker/`, `public/`, or `tests/`.

## 1. Local Automated Suite (Required Before Commit / Deploy)

```sh
pnpm test && go vet ./... && node --check public/js/site.js
```

This runs:
- `go test -race ./...` — SSRF guard (`code.dny.dev/ssrf`), TLS wire parser, scoring matrix, local mock Go 1.27 PQ/FIPS/fallback TLS servers + ML-DSA-65 cert audit + mock `mlkem768x25519-sha256` SSH server, AND Go 1.27 guide tests (`tests/guides/go_guides_test.go`).
- `pnpm test:worker` — Worker hostname/SSRF validation, `Accept: text/markdown` quality parsing, guide path allowlist, RFC 9457 `application/problem+json`, and Markdown rendering.
- `pnpm test:ui` — `cleanHostname` injection/SSRF checks, single `<h1>` and byte-exact static vs JS `Fix it` prompt/deep-link parity across all 4 HTML pages, and link integrity for every guide in `/guides/index.txt` and `/llms.txt`.
- `pnpm test:guides` — Live Node.js 24 TLS (`X25519MLKEM768` + classical fallback against OpenSSL), ML-KEM implicit rejection + AEAD, ML-DSA-65 ↔ OpenSSL cross-runtime verification + 5 negative tests, and Python `cryptography` ML-KEM/ML-DSA/X.509 ↔ OpenSSL cross-runtime verification.
- `pnpm typecheck` — Strict TypeScript check (`tsc --noEmit`).

## 2. Local Go CLI Smoke Check

Verify positional flags work after `<host>` and classical/SSH/DNSSEC outputs stay accurate:

```sh
go run ./cmd/cryptodoom check github.com --ssh --no-mx --json
go run ./cmd/cryptodoom check www.cloudflare.com --no-mx --json
```

Expect `github.com` to report `tls.hello_retry_request == false`, `ssh.negotiated_kex == "mlkem768x25519-sha256"`, `ssh.classical_fallback_ok == true`, and `www.cloudflare.com` to report `dnssec.signed == true, dnssec.validated_ad == true`.

## 3. Live Production Verification (`https://cryptodoom.hazem.sa`)

Run after `pnpm run deploy`:

```sh
BASE="https://cryptodoom.hazem.sa"
# Tag our traffic so `pnpm usage` leaves it out of visitor reports.
curl() { command curl -A "cryptodoom-verify/1" "$@"; }
curl -sf "$BASE/health"
curl -sfI -H "Accept: text/markdown" "$BASE/" | grep -iE 'content-type: text/markdown|vary:.*accept'
curl -sfI -H "Accept: text/markdown" "$BASE/guide" | grep -iE 'content-type: text/markdown|vary:.*accept'
curl -s -o /dev/null -w "%{http_code}\n" "$BASE/api/v1/check?host=localhost"          # expect 422
curl -s -o /dev/null -w "%{http_code}\n" "$BASE/api/v1/check?host=169.254.169.254"    # expect 400
curl -s -X DELETE -o /dev/null -w "%{http_code}\n" "$BASE/api/v1/check"               # expect 405
curl -sf "$BASE/api/v1/check?host=cloudflare.com" | head -c 300
curl -sf "$BASE/api/v1/check?host=google.com" | grep -q 'smtp.google.com'
curl -sf "$BASE/api/v1/check?host=github.com&ssh=true" | grep -q 'mlkem768x25519-sha256'
curl -sf -X POST "$BASE/mcp" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | grep -q 'check_domain'
```

Usage analytics: within a few minutes `pnpm usage --all` should list `check_api`, `mcp`, and `health` rows tagged with the `cryptodoom-verify/1` user agent (`pnpm usage clients --all`). Workers Logs (dashboard → Workers → cryptodoom → Logs) keep only the Worker's own console output, such as `probe_failed` and `unhandled_error`; per-request invocation logs are off on purpose (`observability.logs.invocation_logs: false` in `wrangler.jsonc`), so the requests above should not appear there.

## 4. Honesty Rule

Always distinguish **implemented**, **locally tested**, **committed**, and **deployed & verified live**. Never claim a guide is verified unless its runtime commands or tests actually ran and passed.
