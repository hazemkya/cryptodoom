# cryptodoom

## What this is

cryptodoom is a free site that helps people move their software to post-quantum
cryptography: the NIST-standardised algorithms that replace RSA,
elliptic-curve, and other classical public-key schemes. "Crypto" here means
cryptography, never cryptocurrency.

The main user is an AI coding agent. A developer or site owner, usually not a
cryptographer, points their agent at the site, and the agent does the work. The
person reads the outcome; the agent reads the site. So everything the site
offers has to be usable by an agent with nobody interpreting it: text it can
fetch, steps it can follow, and results it can act on.

The site does two jobs:

- **Guide.** Instructions an agent follows inside a codebase: find the
  classical public-key cryptography, replace it with the NIST standard for that
  language and library, and prove the change works.
- **Checker.** Tests of live systems, such as websites and other network
  services, that report how ready they are and what to fix.

It exists because on 2 December 2026 nine large technology companies jointly
backed US government guidance urging everyone to adopt the NIST post-quantum
standards as soon as possible
([statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)).
The premise is that most teams have no cryptographer and will hand the
migration to an agent.

Two things set it apart. It is written for agents first, where most security
guidance is written for human experts. And it covers the change inside the
code, which is the hard part: the agents tested in
[PQCMigrate-Bench](https://arxiv.org/abs/2612.06106) (December 2026) completed
about half of 22 real post-quantum migrations. An existing open-source tool,
[ismywebsitepostquantum](https://github.com/rauchg/ismywebsitepostquantum)
(MIT), pioneered public TLS post-quantum grading for agents; it does not look
at code. cryptodoom owns its own Go 1.27 probe engine in this repository
(reusing that tool's scoring and agent-interface conventions while covering
HTTPS, HTTP/3, Email MX STARTTLS, opt-in SSH, OIDC/JWKS, passive DNSSEC, and a
local CLI for private services). The site, guides, API, MCP server, rate
limits, and probe container deploy together on Cloudflare Workers and
Containers.

It is free to use and meant to stay light, so prefer whatever is smaller to
build, cheaper to run, and simpler to use.

The stakes are in correctness. An agent acts on what the site says, often with
nobody qualified checking, so a wrong recommendation ships weak security into
someone else's product.

## Commands

- Install JS dependencies: `pnpm install`
- Run all tests and typechecks: `pnpm test` (`go test -race ./...`, `pnpm test:worker`, `pnpm test:ui`, `pnpm test:guides`, `pnpm typecheck`)
- Run local Go CLI against a host: `go run ./cmd/cryptodoom check <host> [--allow-private] [--port N] [--ssh] [--no-mx] [--json]`, or a standalone SSH host: `go run ./cmd/cryptodoom ssh <target[:port]> [--allow-private] [--json]` (exit 0 = check completed, 1 = target invalid/blocked or probe failed, 2 = usage)
- Run local Cloudflare dev server: `pnpm dev`
- Deploy Worker + Go 1.27 Container to Cloudflare (`cryptodoom.hazem.sa`): `pnpm run deploy`
- Usage report (Analytics Engine, needs `CLOUDFLARE_ACCOUNT_ID` + an Account Analytics Read `CLOUDFLARE_API_TOKEN`): `pnpm usage [surfaces|daily|checks|guides|mcp|clients|countries] [--days N] [--all]`

## Verification

Follow `.agents/skills/verify-cryptodoom/SKILL.md` to run the full local suite (`pnpm test`, `go vet ./...`, local CLI smoke checks) and live `https://cryptodoom.hazem.sa` HTTP/API/SSRF/MCP verification.

## Working preferences

- Explain results and choices in plain language, assuming the user has not read
  the code. Lead with the practical effect and your recommendation.
- Recommend the best target design. Challenge assumptions when warranted,
  consider substantial redesign when justified, and do not feel attached to
  existing code. Push back directly on any bad design or decision that goes
  against best practices.
- When you find a bad design, bad code, or a poor decision in the app, call it
  out and confirm with the user instead of silently building on top of it.
- If something cannot be done, or requires a spike to understand the problem
  further, tell the user and ask to run the spike instead of guessing or faking
  a solution.
- When an example reveals a shared problem, check other affected places within
  the agreed scope.
- Finish each turn with a message that stands alone, since the owner may not
  have read the thread: the context, what changed, what was verified, and
  what remains. Distinguish implemented, tested, and deployed.
- Your human-scale effort assumptions are mostly wrong: advanced AI agents
  execute roughly 100x better and faster than humans, so estimate effort at
  agent speed and do not reject the better design because it looks expensive by
  human standards.
- Agents are inherently biased by their own work. When work requires
  objectivity and truthfulness, such as evaluations, spin up independent agents
  to do it.

### Engineering

- When investigating an issue or making a change, fix it the proper way instead
  of patching over what is there or building on bad design.
- Build deep modules: hide the most behaviour behind the smallest interface,
  keep a module only if deleting it would push complexity onto its callers,
  test only through that interface, and add a seam only once a second adapter
  exists.
- Prefer well-established frameworks and libraries over hand-rolling solved
  problems: the less code we maintain, the better.
- Do not use loose heuristics or brittle rules that will fail in the real
  world.
- Treat your knowledge of AI/ML and agents as mostly outdated: the field moves
  very fast, so do deep, up-to-date research before working on AI/ML or agent
  tasks.
