# cryptodoom — Prototype

## Run locally

Serve `prototype/` as the web root from any port (no build step required):

```sh
python3 -m http.server 8080 --directory prototype
```

Then open `http://localhost:8080/` (or `http://127.0.0.1:8080/`). Any static HTTP server pointed at `prototype/` works on any port; prompts and deep links build their `/llms.txt` address from `window.location.origin`.

## Concept

The site pairs two contrasting layers:

- **The interface (top layer):** Minimal, soft, and rounded. Everything uses one self-hosted rounded typeface (**Quicksand**, with **IBM Plex Mono** reserved strictly for code and wire identifiers) and cohesive pill/rounded surfaces. There is no full-width navigation bar—only two floating corner pills sitting directly over the dark world: the **Scan** box in the top-left corner (paired with a compact rounded home link on inner pages) and the **Fix it** button in the top-right corner, opening a rounded native `<dialog>` that builds a page-specific prompt (naming the scanned host on `/checker/`) to copy or open in Claude Code, ChatGPT, or Grok Build via plain anchor deep links.
- **The world (behind it):** A full obsidian-black 3D collapsing classical-cryptography environment spanning edges, corners, deep distance, floor, and close foreground—volumetric cathedral light shafts, shattered concentric elliptic-curve rings in deep space, four sculpted collapsing stone-lattice monoliths sliced by diagonal crimson shear faults, sweeping skeletal ribcage arches, the fractured anatomical skull shedding bone ash into a receding perspective floor grid, full-width collapse rain, and close foreground bokeh embers. Moving the pointer shifts the entire 3D camera with parallax across every depth plane and shears glowing fracture wakes across the world (strictly `<= 0.65 Hz`, zero flashing).

Page text and a matching static still (`assets/skull-still.webp`) render first with zero JavaScript; the zero-dependency 3-draw-call WebGL 2 engine (`js/ossuary-gl.js`) loads lazily only after paint and never downloads under `prefers-reduced-motion: reduce`. On the guide and checker pages, the same world recedes calmly to keep reading contrast effortless, and a quiet WCAG 2.2.2 motion pause toggle sits in the footer of every page.

## Routes included

- `/` — Landing page (full-viewport collapsing 3D world + rounded `cryptodoom`, floating corner Scan & Fix it pills, minimal paths and NIST IR 8547 schedule below the fold; advertises `<link rel="describedby" href="/llms.txt">`)
- `/guide/go-tls-mlkem/` (and `/guide/`) — Minimal human-readable Go `crypto/tls` + `crypto/mlkem` migration guide (advertises `<link rel="describedby" href="/llms.txt">` and `<link rel="alternate" type="text/markdown" href="/guides/go-tls-mlkem.md">`)
- `/checker/` — Live TLS checker (triggered from the top-left corner scan box via `?host=<domain>`; shows both check in progress and a completed Grade D result with remediation items; advertises `<link rel="describedby" href="/llms.txt">`)
- `/llms.txt` — Primary instructions for AI coding agents structured per the `llms.txt` v2.1 specification ([llmstxt.org](https://llmstxt.org/)): H1, blockquote summary, prose/instructions under H3 headings, and H2 link sections (`Guides`, `Checker`, `Web Pages`) with relative URLs so it works from any port
- `/guides/index.txt`, `/guides/inventory.md`, `/guides/go-tls-mlkem.md`, `/guides/openssl-tls-mlkem.md` — Machine-readable guide routes linked from `/llms.txt`
- `/checker/sample-result.json` — Machine-readable checker fixture linked from `/llms.txt`
- `/screenshots/` — Desktop (1440×900) and phone (360×800) captures of landing, guide, checker, and the open Fix it dialog

## Third-party assets, licences & trademark rules

All environment and skull art (procedural 3D SDF, WebGL 2 shaders, `assets/skull-still.webp`, `assets/favicon.svg`), inline UI icons, CSS, and JavaScript are original to this prototype with zero third-party JS/CSS libraries.

### Open-source fonts (`assets/fonts/`)

| Asset | Source | Licence |
| :--- | :--- | :--- |
| **Quicksand** (`quicksand-latin.woff2`, `quicksand-latin-ext.woff2`, variable weights 400–700) | Google Fonts / [google/fonts (`ofl/quicksand/OFL.txt`)](https://github.com/google/fonts/blob/main/ofl/quicksand/OFL.txt) (Andrew Paglinawan & Thomas Jockin) | SIL Open Font License 1.1 (free commercial use & web embedding; Reserved Font Name "Quicksand") |
| **IBM Plex Mono** (`ibm-plex-mono-400-latin.woff2`, `ibm-plex-mono-400-latin-ext.woff2`) | Google Fonts / [IBM/plex (`LICENSE.txt`)](https://github.com/IBM/plex/blob/main/LICENSE.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |

### Trademark marks (`assets/brands/`, unaltered from owners' official files)

| Brand | File(s) in prototype | Official source | Owner's usage rule & rename note |
| :--- | :--- | :--- | :--- |
| **Claude** (Anthropic) | `claude.svg` | `https://claude.com/icon.svg` | Anthropic Trademark Guidelines ([anthropic.com](https://www.anthropic.com) / `marketing@anthropic.com`): **explicit permission is required** before public or commercial logo use; do not alter colors, proportions, or imply endorsement. |
| **ChatGPT / OpenAI** | `openai-white.svg`, `openai-black.svg` | `https://cdn.openai.com/brand/openai-logos.zip` via [openai.com/brand](https://openai.com/brand/) (`OAI_OpenAI-Blossom_White.svg`, `OAI_OpenAI-Blossom_Black.svg`) | OpenAI Design & Brand Guidelines ([openai.com/brand](https://openai.com/brand/)): **permission required** for third-party logo use; do not stretch, crop, alter, apply effects, or lock the Blossom up as primary branding. |
| **Grok Build** (formerly Cursor) | `cursor-dark.svg`, `cursor-light.svg` | `https://ptht05hbb1ssoooe.public.blob.vercel-storage.com/assets/brand/cursor-brand-assets.zip` via [cursor.com/brand](https://cursor.com/brand) (`CUBE_2D_DARK.svg`, `CUBE_2D_LIGHT.svg`) | **No Grok Build brand mark is published:** [cursor.com/brand](https://cursor.com/brand) still serves only the Cursor cube marks under a banner reading *"Cursor is now Grok Build"*, and [grok.com/product/build](https://grok.com/product/build) names the product **Grok Build** without linking to brand files. The prototype keeps the unaltered 2D cube mark and labels it **Grok Build** everywhere visible and accessible (`GROK_BUILD_LABEL` in `js/site.js`). |

Because Anthropic's and OpenAI's published rules require permission before public launch, the `Fix it` dialog and button are styled so removing the `<img class="app-mark">` / `<span class="fix-marks">` elements leaves a clean, aligned, text-only rounded UI.

### Deep-link specifications (verified 6 December 2026)

- **Claude Code:** `claude-cli://open?q=<prompt>` (5,000-character limit; source: `https://code.claude.com/docs/en/deep-links`)
- **ChatGPT:** `codex://new?prompt=<prompt>` (source: `https://learn.chatgpt.com/docs/app/commands`)
- **Grok Build:** `cursor://anysphere.cursor-deeplink/prompt?text=<prompt>` (10,000-character total link limit; label kept in one constant `GROK_BUILD_LABEL` in `js/site.js`; per `https://docs.grok.com/build/agents-window/reference/deeplinks`, the `cursor://` address is unchanged by the rename to Grok Build and `grok://` opens nothing)

The checker's 60/40 scoring split (`X25519MLKEM768` traffic encryption + X.509 certificate chain readiness) reuses the scoring conventions of [`rauchg/ismywebsitepostquantum`](https://github.com/rauchg/ismywebsitepostquantum) (MIT Licence); the production checker will run our own Go 1.27 multi-protocol probe engine on Cloudflare Workers and Containers (no code from `ismywebsitepostquantum` is vendored).

## Sample or invented content

- **Checker probes & domains:** Because this static prototype has no backend probe container wired yet, `payments.northstar-example.test`, `edge.meridian-example.test`, and `pqc.lattice-example.test` (plus `/checker/sample-result.json`) are synthetic RFC 2606 `.test` sample fixtures simulating live TLS checks. Any custom hostname entered in the corner scan box runs the simulated probe flow and falls back to the failing sample profile so remediation states can be inspected.
- **Guide catalog & JS-off origin:** `/guides/index.txt` lists planned guides (`ssh-openssh-and-libs-pqc`, `envelope-hybrid-kem`, `signatures-mldsa-slhdsa`, `nodejs-tls-mlkem`, `python-cryptography-pqc`, `rust-rustls-mlkem`) not yet authored, and `/guides/openssl-tls-mlkem.md` is a concise sample draft. In static HTML (when JavaScript is off), the `Fix it` prompt defaults to `https://cryptodoom.org/llms.txt`; with JavaScript on, it uses `window.location.origin`.
- **Cryptographic facts:** All algorithm names, key/ciphertext byte sizes, TLS/SSH/JOSE+COSE identifiers, Go 1.24–1.27 stdlib APIs, Node.js 22.20+/24.5+ bundled OpenSSL 3.5+ (24.6+ ML-DSA, 24.7+ ML-KEM), Python `cryptography` v48–v51 (OpenSSL 3.5+/4.x backend), Rust `rustls` 0.23.48+ (`aws-lc-rs`), OpenSSH 10.6, Chrome/Edge's 15 March 2027 P-256 CA distrust cutoff, CA/B Forum SC-081, international roadmaps (EU/BSI/ANSSI, UK NCSC, ASD ISM, CNSA 2.0), and final NIST IR 8547 (27 October 2026) dates were verified against primary standards (NIST FIPS 203, 204, 205, SP 800-208, SP 800-227, NIST IR 8547 final, IETF RFC 10024, RFC 10042, RFC 9964, Go `crypto/tls`, `crypto/mlkem`, `crypto/mldsa`, OpenSSL 3.5–4.1).
