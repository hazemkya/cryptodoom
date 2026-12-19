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

Hosted Web checks require a public domain on HTTPS port 443. Use the local CLI
for other HTTPS ports, private origins or internal services. These examples
require Go 1.27 or newer.

```sh
go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest check internal.example --allow-private
go run github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest ssh 10.0.0.5:2222 --allow-private
```

Or install it with `go install github.com/hazemkya/cryptodoom/cmd/cryptodoom@latest`.
Add `--json` for the selected assessment, and run `cryptodoom check -h` for all flags. Exit
status is 0 when the check completed (an unreachable host still yields a
report), 1 when the target was invalid or blocked or the probe failed, and 2 on
usage errors.

Private access skips MX and DNSSEC. By default, certificate verification uses
system roots and public browser rules. For a private PKI, add
`--private-ca roots.pem` alongside `--allow-private`. Only the supplied roots
are trusted for the primary TLS chain. Public browser deadlines are excluded.
The CLI still checks the name, validity period, trust path and weak signatures.

### Saudi NCA assessments

Under **Saudi NCA**, select **NCA Moderate**, **NCA Advanced** or **Both NCA levels**.
General API, MCP and CLI results omit NCA data. API clients using the previous
combined JSON shape can append `&view=full` to the target query. Schema 1.2
also drops the unmeasured `mtc_trust_anchors_supported` field.
Both levels use the same evidence. The CLI accepts `--nca moderate`, `--nca advanced`
or `--nca both` for both commands. Use the same values for `nca` in API queries,
POST bodies or MCP arguments. JSON retains both levels and identifies the target.
Markdown and text focus on the selection. Reports group repeated checks by issue
and suggested owner. Expand a group to see each observation and its outcome.
Downloads preserve the original timestamp. Shared links request the current report.

The [NCS-2:2026 guide](public/guides/nca.md) and [clause index](public/guides/nca-coverage.txt)
cover the full target state regardless of transition dates. A failed observation
requires action. Missing evidence stays open even when every sampled rule passes.
Keep the owner's worksheet local. The public result cannot certify an organization.

### Operating cryptodoom.hazem.sa

Wrangler disables the `workers.dev` alias and version URLs so the site is served
only on `cryptodoom.hazem.sa`. Two Cloudflare rules outside Wrangler protect it.
HTTP redirects to HTTPS with status 308, preserving the path and query.
HTTPS responses set `Strict-Transport-Security: max-age=86400` for one day.
Recheck both after edge changes. These cover part of §4-3-2. The checker
leaves effective downgrade policy open for owner review.

The 17 December 2026 self-check left these decisions open.

- **Edge operator** — keep hybrid protection while seeking an approved curve
  and combiner, removal of draft Kyber and control over classical fallback.
  Cloudflare documents its [edge groups](https://developers.cloudflare.com/ssl/post-quantum-cryptography/)
  and [TLS 1.3 cipher restrictions](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/cipher-suites/customize-cipher-suites/api/).
  Advanced also needs the observed AES-128 suites addressed.
- **PKI operator and CA** — obtain a listed leaf key, qualifying issuer
  signatures and CA validity periods. Check local trust anchors separately
  from certificates sent by the server.
- **Service and DNS owners** — confirm the zone signing plan against §4-4
  before changing shared DNS. Obtain evidence for Worker-to-container
  transport, storage, key custody, rotation and randomness under §§4–7.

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

Wrangler runs `node scripts/build-site.mjs` for development and deployment.
It copies `public/` to `dist/site/` and builds all web guides from the
Markdown in `public/guides/` using the shared `scripts/guide.html` template.

The site, API, MCP server and probe container deploy together with `pnpm run deploy`.
The first runner takes fresh scans. A second handles overflow or startup failure.
Both sleep after five idle minutes.

API and MCP request bodies are limited to 64 KiB. Each client can make about
120 requests per minute across both services, including up to 30 cache misses
or refresh requests. Each message in an MCP batch counts separately. These
limits apply per Cloudflare location and group IPv6 by /64. The Worker CPU
limit is 50 ms per invocation. See `wrangler.jsonc` for these settings.

Each target allows 10 fresh attempts per minute. All targets share 1,000 per
UTC day (`DAILY_SCAN_LIMIT` in `worker/probe-coordinator.ts`). A failed attempt
counts once, including any runner failover. Concurrent callers sharing a scan
use one slot. Cached reports and guides use none. These controls limit work,
but requests and storage can still incur charges.

### Cloudflare cost controls

The zone's single Free rate rule blocks an IP for 10 seconds after 60 requests
in 10 seconds per Cloudflare location. `cryptodoom_rate_scope` skips **only**
the rate limiting phase on other hosts. Disable `cryptodoom_burst_limit`
before removing that exception or reusing the slot.

The separate `cryptodoom-guard` Worker has no public route. Every minute it
estimates calendar-month usage at list prices for this site's Worker, Durable
Objects and probe containers. At $15 it updates `cryptodoom_monthly_budget`
to block the entire hostname until the next UTC month. The timestamp expires
at the firewall. Reporting delays, sampling, outages, shared allowances,
billing increments and uncounted costs such as logs and stored data can
make the actual bill differ.

Redeploy the guard with `pnpm exec wrangler deploy -c wrangler.guard.jsonc`.
Its encrypted `GUARD_CONFIG` JSON holds the account and zone IDs, the three
Durable Object namespace IDs, the probe application UUID and a token with
Account Analytics Read and Zone WAF Edit for this zone. Update it when
rotating the token or replacing these resources. Never bind it to the site.

## Licence

MIT, see [`LICENSE`](LICENSE). Third-party material is listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
