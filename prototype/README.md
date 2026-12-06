# cryptodoom — Prototype

## Run locally

Serve `prototype/` as the web root from any port (no build step required):

```sh
python3 -m http.server 8080 --directory prototype
```

Then open `http://localhost:8080/` (or `http://127.0.0.1:8080/`). Any other static HTTP server pointed at `prototype/` (such as `npx serve prototype`) works on any port; the agent instruction line builds its URL from `window.location.origin`.

## Concept

On pure void black, classical public-key cryptography is rendered as a monumental 3D anatomical skull sculpted from bone-ivory particles and etched with a crimson cranial fracture—shedding a continuous vertical cascade of falling ash down the viewport to embody "harvest now, decrypt later" key decay. On the landing page, the skull turns toward the cursor and fractures outward in ember-red wherever the pointer sweeps across it, while the primary reading rail and the bone-ivory `/llm.txt` copy control stay completely stationary and high-contrast; on the guide and checker pages, the skull recedes into a quiet outer margin so reading code diffs and TLS diagnostics remains calm. Everything ships as plain HTML, CSS, and zero-dependency ES modules: page text and an authored static still frame render immediately (and stay intact with JavaScript off or WebGL unavailable), while the WebGL 2 animation engine loads lazily only after first paint and is never downloaded when `prefers-reduced-motion: reduce` is enabled.

## Routes included

- `/` — Landing page (full hero skull, agent instruction copy control, two-job overview, NIST IR 8547 transition schedule)
- `/guide/go-tls-mlkem/` (and `/guide/`) — Human-readable Go `crypto/tls` + `crypto/mlkem` migration guide
- `/checker/` — Live TLS checker UI showing both a check in progress and a completed result with concrete remediation items
- `/llm.txt` and `/llms.txt` — Identical primary instructions for AI coding agents (prototype draft)
- `/guides/index.txt`, `/guides/inventory.md`, `/guides/go-tls-mlkem.md`, `/guides/openssl-tls-mlkem.md` — Machine-readable guide routes referenced by `/llm.txt`
- `/checker/sample-result.json` — Machine-readable sample JSON output referenced by `/llm.txt`
- `/screenshots/` — Desktop (1440×900) and phone (360×800) browser captures of landing, guide, and checker

## Third-party assets & licences

All artwork (the procedural 3D skull SDF, WebGL 2 shaders, `assets/skull-still.webp`, `assets/favicon.svg`, and inline UI icons) and all JavaScript/CSS are original to this prototype with zero third-party JS/CSS libraries. The only third-party assets are three self-hosted open-source typefaces in `assets/fonts/`:

| Asset | Source | Licence |
| :--- | :--- | :--- |
| **Instrument Serif** (`instrument-serif-400-*.woff2`) | Google Fonts / [Instrument/instrument-serif](https://github.com/Instrument/instrument-serif/blob/main/OFL.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |
| **IBM Plex Sans** (`ibm-plex-sans-*.woff2`) | Google Fonts / [IBM/plex](https://github.com/IBM/plex/blob/main/LICENSE.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |
| **IBM Plex Mono** (`ibm-plex-mono-*.woff2`) | Google Fonts / [IBM/plex](https://github.com/IBM/plex/blob/main/LICENSE.txt) | SIL Open Font License 1.1 (free commercial use & web embedding) |

The checker's 60/40 scoring split (`X25519MLKEM768` traffic encryption + X.509 certificate chain readiness) mirrors the model of [`rauchg/ismywebsitepostquantum`](https://github.com/rauchg/ismywebsitepostquantum) (MIT Licence); no code from that repository is vendored in this static prototype.

## Sample or invented content

- **Checker probes & domains:** Because this prototype has no backend TCP socket, `api.vault-example.test`, `payments.northstar-example.test`, `edge.meridian-example.test`, and `pqc.lattice-example.test` (plus `/checker/sample-result.json`) are synthetic RFC 2606 `.test` sample fixtures simulating live TLS probes and results. The checker page labels this transparently via a top-level `Prototype sample data` disclosure and provides the real `openssl s_client` command for live checks.
- **Guide catalog & placeholder fallback URL:** `/guides/index.txt` lists planned guides (`nodejs-tls-mlkem`, `python-cryptography-pqc`, `rust-rustls-mlkem`, `jwt-mldsa`) that are not authored yet, and `/guides/openssl-tls-mlkem.md` is a concise sample draft. In static HTML before JavaScript runs (or with JavaScript off), the copyable command shows `https://cryptodoom.org/llm.txt` as a placeholder origin; with JavaScript enabled, it immediately replaces the origin with `window.location.origin`.
- **Cryptographic statements:** All algorithm names, key/ciphertext sizes, TLS group code points, Go standard library APIs, OpenSSL 3.5 CLI flags, and deprecation dates were checked against primary sources (NIST FIPS 203, FIPS 204, FIPS 205, NIST IR 8547, IETF RFC 10024, Go 1.24/1.25 `crypto/mlkem` & `crypto/tls`, and OpenSSL 3.5 documentation).
