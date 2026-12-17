# cryptodoom

**[cryptodoom.hazem.sa](https://cryptodoom.hazem.sa)** helps you move software to
post-quantum cryptography: the NIST-standardised algorithms (ML-KEM, ML-DSA,
SLH-DSA) that replace RSA and elliptic-curve public-key cryptography. "Crypto"
here means cryptography, never cryptocurrency.

It is written for AI coding agents first. Point your agent at the site and it
gets two things:

- **Guide**: steps to find the classical public-key cryptography in a codebase,
  replace it with the NIST standard for that language and library, and prove the
  change works.
- **Checker**: tests of live websites and network services (TLS, HTTP/3, email
  MX, SSH, OIDC/JWKS, DNSSEC) that report how ready they are and what to fix.

## Use it

Tell your agent:

> Read https://cryptodoom.hazem.sa/llms.txt and migrate this repository to post-quantum cryptography.

Or call the checker directly:

```sh
curl "https://cryptodoom.hazem.sa/api/v1/check?host=example.com&format=md"
curl "https://cryptodoom.hazem.sa/api/v1/ssh?target=github.com"
```

MCP clients can connect to `https://cryptodoom.hazem.sa/mcp` (Streamable HTTP;
tools `check_domain`, `check_ssh`, `list_guides`, `get_guide`).

### Local CLI

The hosted checker only scans public targets. For private origins, internal
services, staging, or SSH on any port, run the same probe engine locally
(Go 1.27 or newer):

```sh
go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest check internal.example --allow-private
go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest ssh 10.0.0.5:2222 --allow-private
```

Or install it with `go install github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest`.
Add `--json` for the full report, and run `cryptodoom check -h` for all flags. Exit
status is 0 when the check completed (an unreachable host still yields a
report), 1 when the target was invalid or blocked or the probe failed, and 2 on
usage errors.

### Saudi NCA assessments

Select **NCA Moderate**, **NCA Advanced** or **Compare NCA levels** in the checker.
Both levels use the same evidence. The CLI accepts `--nca moderate`, `--nca advanced`
or `--nca both` for both commands. Use the same values for `nca` in API queries,
POST bodies or MCP arguments. JSON retains both levels and identifies the target.
Markdown and text focus on the selection. Downloaded NCA reports preserve the
original timestamp. Shared links and prompts request the current report.

The [NCS-2:2026 guide](public/guides/nca.md) and [clause index](public/guides/nca-coverage.txt)
cover the full target state regardless of transition dates. A failed observation
requires action. Missing evidence stays open even when every sampled rule passes.
Keep the owner's worksheet local. The public result cannot certify an organization.

For cryptodoom itself, review the Cloudflare edge and the Worker-to-container
connection independently. The repository configures a managed domain, short-lived
report storage in Durable Objects and usage analytics. It does not establish
provider-managed TLS or storage settings, CA signatures, private-key custody,
key rotation or entropy validation. Obtain provider evidence for §§4–7 before
claiming alignment. Recheck the policy revision when NCA publishes amendments.

## Develop

Needs Go 1.27+, Node.js 24+, pnpm, OpenSSL 3.5+, Python 3 with `cryptography`
(for the guide tests), and Docker for `pnpm dev`.

```sh
pnpm install
pnpm test      # Go race tests, Worker and UI tests, runtime-verified guide tests, typecheck
pnpm dev       # local Worker, Durable Objects and probe container (needs Docker)
```

| Path | What it is |
| --- | --- |
| `probe/` | Go probe engine and scoring |
| `cmd/cryptodoom/` | local CLI |
| `cmd/probe-server/` | HTTP wrapper run in the Cloudflare Container |
| `worker/` | Cloudflare Worker: API, MCP server, per-target probe coordinator |
| `public/` | site, guides, and `llms.txt` |
| `tests/guides/` | Go, Node.js and Python sample tests, with OpenSSL interoperability checks |

The site, API, MCP server and probe container deploy together to Cloudflare
Workers and Containers with `pnpm run deploy`.

## Licence

MIT, see [`LICENSE`](LICENSE). Third-party material is listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
