# cryptodoom — Prototype

## Run locally

Serve `prototype/` as the web root from any port (no build step required):

```sh
python3 -m http.server 8080 --directory prototype
```

Then open `http://localhost:8080/` (or `http://127.0.0.1:8080/`). Any static HTTP server pointed at `prototype/` works on any port; prompts and deep links build their `/llm.txt` address from `window.location.origin`.

## Concept

When the landing page opens, a colossal high-contrast 3D anatomical skull fills the entire obsidian-black viewport (`#020203`), split by a crimson cranial fracture and pouring bone-ash and vertical collapse streaks down the screen—with the monumental **cryptodoom** title integrated directly into that composition and the rest of the page following below the fold. Moving the pointer turns the skull's gaze and shears glowing fracture ribbons into the gravity cascade (modulated strictly below 0.8 Hz, zero rapid flashing); on the guide and checker pages the skull recedes into a quiet outer margin. A minimal top bar on every page holds only a website scan box (which starts a check at `/checker/?host=<domain>`), a quiet `Guide` link, and the **Fix it** button—opening a native `<dialog>` that builds a page-specific prompt (naming the scanned site on check results) to copy or hand directly to Claude Code, ChatGPT, or Cursor via plain anchor deep links. Page text and a matching static still skull render first with zero JavaScript, the zero-dependency WebGL 2 engine loads lazily only after first paint and never under `prefers-reduced-motion: reduce`, and a quiet WCAG 2.2.2 motion pause toggle sits in the footer of every page.

## Routes included

- `/` — Landing page (full-viewport skull + integrated `cryptodoom`, minimal paths and NIST IR 8547 schedule below the fold)
- `/guide/go-tls-mlkem/` (and `/guide/`) — Minimal human-readable Go `crypto/tls` + `crypto/mlkem` migration guide
- `/checker/` — Live TLS checker (triggered from the top-bar scan box via `?host=<domain>`; shows both check in progress and a completed Grade D result with remediation items)
- `/llm.txt` and `/llms.txt` — Identical primary instructions for AI coding agents (prototype draft)
- `/guides/index.txt`, `/guides/inventory.md`, `/guides/go-tls-mlkem.md`, `/guides/openssl-tls-mlkem.md` — Machine-readable guide routes referenced by `/llm.txt`
- `/checker/sample-result.json` — Machine-readable checker fixture referenced by `/llm.txt`
- `/screenshots/` — Desktop (1440×900) and phone (360×800) captures of landing, guide, checker, and the open Fix it dialog

## Third-party assets, licences & trademark rules

All skull art (procedural 3D SDF, WebGL 2 shaders, `assets/skull-still.webp`, `assets/favicon.svg`), inline UI icons, CSS, and JavaScript are original to this prototype with zero third-party JS/CSS libraries.

### Open-source fonts (`assets/fonts/`)

| Asset | Source | Licence |
| :--- | :--- | :--- |
| **Bodoni Moda** (`bodoni-moda-*.woff2`) | Google Fonts / [indestructible-type/Bodoni](https://github.com/indestructible-type/Bodoni/blob/main/OFL.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |
| **IBM Plex Sans** (`ibm-plex-sans-*.woff2`) | Google Fonts / [IBM/plex](https://github.com/IBM/plex/blob/main/LICENSE.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |
| **IBM Plex Mono** (`ibm-plex-mono-*.woff2`) | Google Fonts / [IBM/plex](https://github.com/IBM/plex/blob/main/LICENSE.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |

### Trademark marks (`assets/brands/`, unaltered from owners' official files)

| Brand | File(s) in prototype | Official source | Owner's usage rule |
| :--- | :--- | :--- | :--- |
| **Claude** (Anthropic) | `claude.svg` | `https://claude.com/icon.svg` | Anthropic Trademark Guidelines ([anthropic.com](https://www.anthropic.com) / `marketing@anthropic.com`): **explicit permission is required** before public or commercial logo use; do not alter colors, proportions, or imply endorsement. |
| **ChatGPT / OpenAI** | `openai-white.svg`, `openai-black.svg` | `https://cdn.openai.com/brand/openai-logos.zip` via [openai.com/brand](https://openai.com/brand/) (`OAI_OpenAI-Blossom_White.svg`, `OAI_OpenAI-Blossom_Black.svg`) | OpenAI Design & Brand Guidelines ([openai.com/brand](https://openai.com/brand/)): **permission required** for third-party logo use; do not stretch, crop, alter, apply effects, or lock the Blossom up as primary branding. |
| **Cursor** (Anysphere / Grok Build) | `cursor-dark.svg`, `cursor-light.svg` | `https://ptht05hbb1ssoooe.public.blob.vercel-storage.com/assets/brand/cursor-brand-assets.zip` via [cursor.com/brand](https://cursor.com/brand) (`CUBE_2D_DARK.svg`, `CUBE_2D_LIGHT.svg`) | Cursor Brand Guidelines ([cursor.com/brand](https://cursor.com/brand)): 2D cube is the default for small sizes; refer to the product simply as **Cursor** (not *Cursor AI* or *Cursor Code*). |

Because Anthropic's and OpenAI's published rules require permission before public launch, the `Fix it` dialog and button are styled so removing the `<img class="app-mark">` / `<span class="fix-marks">` elements leaves a clean, aligned, text-only UI.

### Deep-link specifications (verified 6 December 2026)

- **Claude Code:** `claude-cli://open?q=<prompt>` (5,000-character limit; source: `https://code.claude.com/docs/en/deep-links`)
- **ChatGPT:** `codex://new?prompt=<prompt>` (source: `https://learn.chatgpt.com/docs/app/commands`)
- **Cursor:** `cursor://anysphere.cursor-deeplink/prompt?text=<prompt>` (10,000-character total link limit; label kept in one constant `CURSOR_LABEL` in `js/site.js`; source: `https://docs.grok.com/build/agents-window/reference/deeplinks`)

The checker's 60/40 scoring split (`X25519MLKEM768` traffic encryption + X.509 certificate chain readiness) reuses the scoring model of [`rauchg/ismywebsitepostquantum`](https://github.com/rauchg/ismywebsitepostquantum) (MIT Licence); no code from that repository is vendored.

## Sample or invented content

- **Checker probes & domains:** Because this static prototype has no backend TCP socket, `api.vault-example.test`, `payments.northstar-example.test`, `edge.meridian-example.test`, and `pqc.lattice-example.test` (plus `/checker/sample-result.json`) are synthetic RFC 2606 `.test` sample fixtures simulating live TLS checks. Any custom hostname entered in the top-bar scan box runs the simulated probe flow and falls back to the failing sample profile so remediation states can be inspected.
- **Guide catalog & JS-off origin:** `/guides/index.txt` lists planned guides (`nodejs-tls-mlkem`, `python-cryptography-pqc`, `rust-rustls-mlkem`, `jwt-mldsa`) not yet authored, and `/guides/openssl-tls-mlkem.md` is a concise sample draft. In static HTML (when JavaScript is off), the `Fix it` prompt defaults to `https://cryptodoom.org/llm.txt`; with JavaScript on, it uses `window.location.origin`.
- **Cryptographic facts:** All algorithm names, key/ciphertext byte sizes, TLS group code points, Go 1.24/1.25 stdlib APIs, OpenSSL 3.5 flags, and NIST IR 8547 dates were verified against primary standards (NIST FIPS 203, 204, 205, NIST IR 8547, IETF RFC 10024, Go `crypto/tls` & `crypto/mlkem`, OpenSSL 3.5).
