# ANVIKSHA (अन्वीक्षा)

> **THE EYE OF INTELLIGENCE**  
> *॥ सत्यस्य अन्वेषणम् ॥ — The Pursuit of Truth.*

Most OSINT scripts blur unverified matches into conclusions, overwrite historical state the moment a URL disappears, and silently drop provenance.

**ANVIKSHA** is engineered with the opposite discipline. Built around a modular **Rust investigation backend** and a **React + TypeScript *Tadpatra* manuscript dashboard**, every lookup runs through **case isolation**, **default-deny RBAC**, **OIDC JWT verification**, and a **SHA-256 evidentiary vault**. When an API rate-limits, requires credentials, hides timestamps, or returns no results, ANVIKSHA records that exact fact—never fabricating timestamps, inflating counts, auto-merging people across shared handles, or treating `NOT FOUND` as proof of absence.

---

## Core Architecture & Component Status

ANVIKSHA spans a 12-crate Rust workspace (`backend/`) paired with a React + Vite + Tailwind CSS v4 frontend (`frontend/`).

| Component | Status | Responsibilities |
|---|---|---|
| [`anviksha-core`](backend/crates/anviksha-core) | Implemented | Typed domain IDs (`CaseId`, `InvestigationId`, `EvidenceId`, etc.), UTC & explicitly unavailable source timestamps, epistemic statuses (`VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, `UNAVAILABLE`), and `PUBLIC_OSINT` vs `AUTHORIZED_PRIVATE` origins |
| [`anviksha-config`](backend/crates/anviksha-config) | Implemented | Strict `ANVIKSHA_*` environment loader, `SecretString` redaction across `Debug`/errors, HTTPS enforcement in production, and fail-closed startup checks |
| [`anviksha-security`](backend/crates/anviksha-security) | Implemented | Default-deny `PolicyEngine`, 4-role RBAC (`ADMIN`, `LEAD_INVESTIGATOR`, `ANALYST`, `AUDITOR`), strict case-boundary enforcement, and immutable security audit models |
| [`anviksha-storage`](backend/crates/anviksha-storage) | Implemented | Async SQLx pools & versioned migrations (`0001`–`0003`) for **SQLite** (runtime-verified) and **PostgreSQL** (DDL-parity migrations included), repositories, transactions, OIDC identity mappings, and persistent intelligence graph tables |
| [`anviksha-evidence`](backend/crates/anviksha-evidence) | Implemented | Case-isolated filesystem `EvidenceVault`, streaming SHA-256 digest computation, path-traversal/symlink guards, provenance records, and append-oriented `CustodyLedger` |
| [`anviksha-connectors`](backend/crates/anviksha-connectors) | Active / Partial Providers | Official **Bluesky** (`bluesky-public`), **Mastodon** (`mastodon-public`), **Reddit** (`reddit-public` OAuth2 `client_credentials`), **GitHub** (`github-public`), **NVD CVE** (`nvd-cve`), and vaulted **Evidence Import** (`evidence-import`); includes bounded pagination, `Retry-After` backoff, diagnostics, and SSRF guards |
| [`anviksha-engine`](backend/crates/anviksha-engine) | Implemented | Bounded concurrent orchestration (`execute` & `execute_deep`), per-connector failure isolation, outbound network SSRF checks, cancellation, persistence, cross-platform correlation dispatch, review locking, and timeline generation |
| [`anviksha-intel`](backend/crates/anviksha-intel) | Implemented | Evidence-backed cross-platform entity extraction, source-deduplicated heuristic scoring (0–100 index; `STRONG_EVIDENCE` requires 2+ independent non-conflicting sources), conflict preservation, optimistic-locked human review (`SUGGESTED`/`ACCEPTED`/`REJECTED`/`NEEDS_REVIEW`), and unified chronological timelines |
| [`anviksha-reports`](backend/crates/anviksha-reports) | Implemented | Byte-deterministic **JSON**, **CSV**, and XSS-escaped **HTML** exports with strict/standard redaction policies, entity/review summaries, unresolved conflict listings, and SHA-256 artifact checksums (**PDF export planned/deferred**) |
| [`anviksha-api`](backend/crates/anviksha-api) | Implemented | Axum REST server (`anvikshad`) serving `/health`, `/api/v1/health`, `/api/v1/openapi.json`, and fail-closed OIDC-protected `/api/v1/*` routes with strict CORS allowlists, `X-Request-Id` propagation, and non-leaking JSON error envelopes |
| [`anviksha-cli`](backend/crates/anviksha-cli) | Implemented | Strict **4-option interactive terminal** + direct Clap subcommands (`anviksha auth`, `cases`, `normal-search`, `deep-search`, `advanced-search`, `intel`, `settings`) with OIDC Authorization Code + `S256` PKCE loopback auth and Freedesktop Secret Service keyring integration |
| [`frontend/`](frontend/) | Implemented | React 19 + TypeScript + Vite 8 + Tailwind CSS v4 *Tadpatra* manuscript workspace integrating all 10 views (`Dashboard`, `Cases`, `Normal Search`, `Deep Search`, `Advanced Deep Search`, `Intelligence Graph` SVG canvas + review panel, `Investigation Timeline`, `Evidence Vault`, `Reports`, `Settings`) with in-memory-only bearer/PKCE sessions |
| [`anviksha-maltego`](backend/crates/anviksha-maltego) | Scaffold | Reserved crate for future Maltego entity/graph transforms |

---

## Epistemic Truth & Forensic Guardrails

Every finding in ANVIKSHA preserves its **source**, **locator URL/identifier**, **collection UTC timestamp**, **original source timestamp** (or explicit unavailability reason), **confidence**, and **SHA-256 evidence digest** under five non-negotiable statuses:

1. **`VERIFIED`** — Authoritatively corroborated by captured evidentiary proof.
2. **`OBSERVED`** — Directly returned by an accessible public endpoint or authorized API.
3. **`NOT_FOUND`** — Queried source responded cleanly with zero match (**never treated as proof that an account or record does not exist**).
4. **`RESTRICTED`** — Blocked by login walls, private accounts, quarantined status, or provider policy.
5. **`UNAVAILABLE`** — Connector unreachable, timed out, rate-limited out, or missing optional API credentials.

Important analytical safeguards enforced in both backend engines and UI labels:
- **Public OSINT vs. Authorized Private separation:** `PUBLIC_OSINT` and `AUTHORIZED_PRIVATE` origins never silently merge.
- **Disappearance ≠ Deletion:** `NO_LONGER_VISIBLE` snapshot transitions never auto-promote to `CONFIRMED_DELETION` without authoritative proof, and previously uncaptured deleted content is never falsely recovered.
- **No Auto-Merged Identities:** Same usernames or similar profile bios produce conservative `WEAK_INDICATOR` links and require human review decisions (`ACCEPTED` / `REJECTED`) before downstream promotion. `REJECTED` edges stay rejected across correlation re-runs.

---

## Web UI & Interactive CLI Workflows

### Web Dashboard (`frontend/`)
Styled after aged *Tadpatra* palm-leaf manuscripts (`docs/BRANDING.md`) with zero runtime CDN calls (`OPSEC`):
1. **Dashboard** — Real API/database health (`/api/v1/health`), active investigator session & RBAC role, authorized case telemetry, and live connector availability.
2. **Cases** — Inspect case boundaries, switch active context, inspect recorded jobs, and create cases (`ADMIN` / `LEAD_INVESTIGATOR` only).
3. **Normal Search** — Validated lookups by `username`, `email`, `phone_number`, `profile_url`, or `post_url`, optional connector allowlisting, pre-flight confirmation, cancellation (`AbortController`), and epistemic result cards.
4. **Deep Search** — Live provider matrix (`bluesky-public`, `mastodon-public`, `reddit-public`, `evidence-import`), capability-checked runs (`public_post_discovery`, `public_comment_collection`, `public_engagement_collection`, `public_media_references`, `historical_snapshots`, `content_revision_comparison`), and prominent **Partial Collection** banners when bounded pagination or upstream limits cap a crawl.
5. **Advanced Deep Search** — Known CVE matching (`nvd-cve`), multi-connector queries, cross-platform correlation trigger (`POST /intel/correlate`), and multi-source / conflict queries.
6. **Intelligence Graph** — Custom interactive **SVG entity-relationship graph** + linear accessible table view, unresolved conflict badges, evidence IDs, and optimistic-locked investigator review form (`409` stale version recovery included).
7. **Investigation Timeline** — Unified chronological feed keeping **Source Time UTC** separate from **Collected Time UTC**, flagging unavailable source timestamps, and isolating `NO_LONGER_VISIBLE` from `CONFIRMED_DELETION`.
8. **Evidence Vault** — Metadata & 64-hex SHA-256 index aggregated from case findings with copyable digests and origin filters.
9. **Reports** — Generates deterministic **JSON**, **CSV**, and sandboxed **HTML** (`<iframe sandbox="" />`) artifacts via Blob download, displaying SHA-256 integrity digests alongside integrity-vs-signing disclaimers.
10. **Settings** — Read-only runtime diagnostics, connector request/timeout/rate-limit counters, OIDC status, and local in-memory session controls.

### Interactive CLI (`anviksha`)
Keeps strictly **four top-level options** in interactive mode (plus clean `Back` / `Exit`):
1. **Normal Search**
2. **Deep Search**
3. **Advanced Deep Search**
4. **Settings**

Non-interactive subcommands match identically (`anviksha interactive`, `anviksha normal-search`, `anviksha deep-search`, `anviksha advanced-search`, `anviksha settings`, `anviksha auth`, `anviksha cases`, `anviksha intel ...`).

---

## Security & Authentication Design

- **Zero Token Persistence in Web Storage:** Access tokens live strictly in React JS heap memory (`AuthProvider`). `localStorage` and `sessionStorage` are **never** touched for tokens.
- **No Client Secrets in Frontend/CLI:** Both the native CLI and the Vite browser flow support OIDC **Authorization Code Flow with `S256` PKCE** against a trusted external Identity Provider.
- **Same-Origin Reverse Proxy Model:** In development, `frontend/vite.config.ts` proxies `/api` and `/health` to `anvikshad` and strips browser `Origin` headers locally so `anvikshad` keeps its fail-closed cross-origin `CORS_ORIGIN_DENIED` policy intact (`403` on untrusted cross-origin calls). In production, serve static `frontend/dist` behind Nginx/Caddy/Traefik on the same HTTPS origin.
- **Fail-Closed Identity & Database RBAC:** Leaving `ANVIKSHA_OIDC_*` unset puts `anvikshad` in `ProductionUnconfiguredAuthProvider` mode (`401 UNAUTHORIZED` on all protected `/api/v1/*` routes). External JWT claims cannot elevate roles; `(issuer, subject)` maps strictly through `investigator_oidc_mappings` and `case_memberships`.
- **No XSS Vectors:** Zero `dangerouslySetInnerHTML`; external profile/post locators reject `javascript:` / `data:` URLs (`rel="noopener noreferrer"` enforced); HTML report previews run inside an empty-sandbox `<iframe>`.

---

## Honest Platform Limitations

- **PostgreSQL Runtime:** Full SQLx migrations exist in parallel for PostgreSQL (`backend/crates/anviksha-storage/migrations/postgres/`) and SQLite (`migrations/sqlite/`). Runtime tests in this repository execute against embedded SQLite; PostgreSQL runtime execution has not been verified locally unless connected to a Postgres instance.
- **Live Connector Availability:**
  - `bluesky-public` works against `https://public.api.bsky.app` without API credentials (subject to AppView rate limits).
  - `mastodon-public` queries explicitly allowlisted HTTPS instances (`ANVIKSHA_MASTODON_INSTANCE` / `ANVIKSHA_MASTODON_ALLOWED_INSTANCES`).
  - `reddit-public` requires `ANVIKSHA_REDDIT_ENABLED=true`, valid OAuth2 app credentials (`CLIENT_ID` / `CLIENT_SECRET`), and descriptive `ANVIKSHA_REDDIT_USER_AGENT`.
  - `github-public` and `nvd-cve` support optional tokens/API keys for higher rate limits (`UNAVAILABLE` / restricted cleanly when unconfigured or network-isolated).
  - Dedicated **DNS / WHOIS / RDAP**, **Shodan**, **Censys**, **VirusTotal**, **HIBP**, and **YouTube** providers are reserved in configuration/documentation (`UNAVAILABLE` / **Planned**) and do not fabricate results.
- **REST API v1 Scope Boundaries:**
  - **PDF reports** are deferred/planned (`json`, `csv`, and `html` are active).
  - Dedicated REST endpoints for **raw binary Evidence Vault file upload/download**, **HTTP `/api/v1/audit` log streaming**, and **web-based admin case-membership / user-role mutations** are not yet exposed on REST API v1 (`EvidenceVault` binary hashing & `audit_events` operate server-side/CLI-side).

---

## Environment Configuration

ANVIKSHA reads `ANVIKSHA_*` runtime variables from your shell/container/systemd unit and **never** auto-loads `.env` files at runtime. Inspect [`.env.example`](.env.example) for the complete reference:

- **API Server & DB:** `ANVIKSHA_ENV` (`development` | `production`), `ANVIKSHA_SERVER_HOST`, `ANVIKSHA_SERVER_PORT`, `ANVIKSHA_DATABASE_URL` (`sqlite:///...` or `postgres://...`), `ANVIKSHA_EVIDENCE_STORAGE_PATH`
- **OIDC Token Verification (Backend):** `ANVIKSHA_OIDC_ISSUER_URL`, `ANVIKSHA_OIDC_AUDIENCE`, `ANVIKSHA_OIDC_JWKS_URL`, `ANVIKSHA_OIDC_ALLOWED_ALGS`
- **Optional Connectors:** `ANVIKSHA_GITHUB_TOKEN`, `ANVIKSHA_NVD_API_KEY`, `ANVIKSHA_MASTODON_ALLOWED_INSTANCES`, `ANVIKSHA_REDDIT_ENABLED`, `ANVIKSHA_REDDIT_CLIENT_ID`, `ANVIKSHA_REDDIT_CLIENT_SECRET`, `ANVIKSHA_REDDIT_USER_AGENT`
- **Frontend Build / Dev (`VITE_*`):** `VITE_API_BASE_URL` (leave blank to use same-origin `/api/v1/*`), `VITE_API_PROXY_TARGET` (Vite dev proxy upstream, default `http://127.0.0.1:8080`), `VITE_OIDC_ISSUER_URL`, `VITE_OIDC_CLIENT_ID`, `VITE_OIDC_SCOPES` (**never store secrets in `VITE_*` variables**)

---

## Setup & Running Across Platforms

### 1. Linux (Ubuntu / Debian / Kali Linux — Primary Target)

**Install prerequisites:**
```bash
sudo apt update
sudo apt install -y build-essential pkg-config curl git libssl-dev libsqlite3-dev libsecret-tools nodejs npm
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup component add rustfmt
```

**Start backend REST API (`anvikshad`) in Terminal 1:**
```bash
cd backend
mkdir -p ../data/evidence_vault
export ANVIKSHA_ENV=development
export ANVIKSHA_SERVER_HOST=127.0.0.1
export ANVIKSHA_SERVER_PORT=8080
export ANVIKSHA_DATABASE_URL="sqlite://$(pwd)/../data/anviksha.db"
export ANVIKSHA_EVIDENCE_STORAGE_PATH="$(pwd)/../data/evidence_vault"
cargo run -p anviksha-api --bin anvikshad
```

**Start Web UI (`frontend/`) in Terminal 2:**
```bash
cd frontend
npm install
npm run dev
# Opens Vite dev server at http://127.0.0.1:5173 proxying /api -> http://127.0.0.1:8080
```

**Run CLI (`anviksha`) in Terminal 3:**
```bash
cd backend
export ANVIKSHA_API_URL=http://127.0.0.1:8080
export ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP=true
cargo run -p anviksha-cli --bin anviksha -- --help
cargo run -p anviksha-cli --bin anviksha
```

---

### 2. Windows + WSL2 Ubuntu (Recommended Windows Workflow)

Rust native Windows targets (`ring` C compiler toolchain) compile cleanly inside **WSL2 Ubuntu** while Vite/Node runs smoothly on **Windows PowerShell** (or directly inside Ubuntu if Linux Node is installed).

**In WSL2 Ubuntu terminal (Backend API + Cargo Workspace):**
```bash
source ~/.cargo/env
cd /mnt/d/ANVIKSHA/backend
mkdir -p /tmp/anviksha_dev/vault
export ANVIKSHA_ENV=development
export ANVIKSHA_SERVER_HOST=0.0.0.0
export ANVIKSHA_SERVER_PORT=8080
export ANVIKSHA_DATABASE_URL="sqlite:///tmp/anviksha_dev/anviksha.db"
export ANVIKSHA_EVIDENCE_STORAGE_PATH="/tmp/anviksha_dev/vault"
cargo run -p anviksha-api --bin anvikshad
```
*(In a second WSL2 tab, check your WSL2 IP with `hostname -I` if non-mirrored networking is active.)*

**In Windows PowerShell (Frontend Dashboard):**
```powershell
cd D:\ANVIKSHA\frontend
npm install
# Replace <WSL_IP> with output from `wsl hostname -I` (or use 127.0.0.1 if mirrored mode is enabled)
$env:VITE_API_PROXY_TARGET = "http://<WSL_IP>:8080"
npm run dev
```

---

### 3. Windows (Native PowerShell)

Native Rust compilation on Windows requires the **Visual Studio C++ Build Tools** (Desktop development with C++ workload, MSVC + Windows SDK, required by C dependencies such as `ring` and `libsqlite3-sys`), plus **Rust (`rustup-init.exe`)** and **Node.js 20+**.

```powershell
# Frontend standalone / build / unit tests work directly in native PowerShell:
cd D:\ANVIKSHA\frontend
npm install
npm run typecheck
npm test
npm run build

# Native Rust backend (when MSVC C++ Build Tools are installed):
cd D:\ANVIKSHA\backend
$env:ANVIKSHA_ENV = "development"
$env:ANVIKSHA_SERVER_HOST = "127.0.0.1"
$env:ANVIKSHA_SERVER_PORT = "8080"
$env:ANVIKSHA_DATABASE_URL = "sqlite://D:/ANVIKSHA/data/anviksha.db"
$env:ANVIKSHA_EVIDENCE_STORAGE_PATH = "D:/ANVIKSHA/data/evidence_vault"
cargo run -p anviksha-api --bin anvikshad
```
> **Note:** `anviksha-cli` OS keyring persistence currently uses Linux Freedesktop `secret-tool`. On Windows native runs without `secret-tool`, interactive login reports missing secure keyring storage honestly instead of writing plaintext tokens to disk.

---

### 4. macOS (Apple Silicon & Intel)

**Install prerequisites via Homebrew:**
```bash
xcode-select --install
brew install rustup node sqlite
rustup-init -y
source "$HOME/.cargo/env"
rustup component add rustfmt
```

**Run backend & frontend:**
```bash
# Terminal 1 — Backend API
cd backend
mkdir -p ../data/evidence_vault
export ANVIKSHA_ENV=development
export ANVIKSHA_SERVER_HOST=127.0.0.1
export ANVIKSHA_SERVER_PORT=8080
export ANVIKSHA_DATABASE_URL="sqlite://$(pwd)/../data/anviksha.db"
export ANVIKSHA_EVIDENCE_STORAGE_PATH="$(pwd)/../data/evidence_vault"
cargo run -p anviksha-api --bin anvikshad

# Terminal 2 — Frontend UI
cd frontend
npm install
npm run dev
```
> **macOS CLI note:** Same as Windows, `token_store.rs` targets Linux Freedesktop `secret-tool`; CLI interactive workflows work locally, while OIDC token persistence requires a future macOS Keychain backend or testing via the Web UI / API.

---

### 5. Termux (Android)

You can compile and run `anvikshad`, `anviksha` CLI, and the `frontend` Vite dashboard inside modern **Termux** on arm64 Android devices (`~2–3 GB` free storage needed for Cargo dependencies).

**Install Termux packages:**
```bash
pkg update && pkg upgrade -y
pkg install -y rust clang make pkg-config openssl sqlite nodejs-lts git binutils
```

**Build & start inside Termux:**
```bash
# Terminal 1 (swipe / New Session) — Backend API
cd ~/ANVIKSHA/backend
mkdir -p ../data/evidence_vault
export ANVIKSHA_ENV=development
export ANVIKSHA_SERVER_HOST=127.0.0.1
export ANVIKSHA_SERVER_PORT=8080
export ANVIKSHA_DATABASE_URL="sqlite://$HOME/ANVIKSHA/data/anviksha.db"
export ANVIKSHA_EVIDENCE_STORAGE_PATH="$HOME/ANVIKSHA/data/evidence_vault"
cargo run -p anviksha-api --bin anvikshad

# Terminal 2 — Frontend Web UI (access in Android browser at http://127.0.0.1:5173)
cd ~/ANVIKSHA/frontend
npm install
npm run dev
```
> **Termux notes:** Termux lacks GNOME `secret-tool` and desktop browser loopback helpers when running headless, so use the **Web UI** in your mobile browser (`http://127.0.0.1:5173`) or CLI direct/local commands cleanly.

---

## Verification & Automated Tests

**Backend Rust Workspace (run in Linux / WSL2 Ubuntu / macOS):**
```bash
cd backend
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace
```
Verified test suite (`backend/`): **150 unit tests + 1 doc-test passing, 0 failed, 3 ignored** (the 3 ignored tests are opt-in external network smoke tests for `bluesky`, `mastodon`, and `reddit` requiring live internet/credentials).

**Frontend React + TypeScript Workspace (`frontend/`):**
```bash
cd frontend
npm run typecheck
npm test
npm run build
```
Verified test suite (`frontend/`): **4 test files passed, 15 unit & React Testing Library integration tests passing, 0 failed**.

---

## Documentation

- [Official Visual & Brand Specification (Tadpatra Parchment)](docs/BRANDING.md)
- [Backend Scripts Directory](scripts/README.md) & [Tests Directory](tests/README.md)

---

## Legal & Ethical Boundaries

ANVIKSHA is strictly for lawful OSINT, incident response, vulnerability correlation, and authorized digital forensic investigations:
- Never attempts authentication bypass, CAPTCHA evasion, or unauthorized private account access.
- Private data may enter only via authorized APIs, lawful records, or account-owner exports tagged `AUTHORIZED_PRIVATE`.
- Designed to run under least-privilege non-root service accounts (`ANVIKSHA_ENV=production` refuses plaintext HTTP endpoints and missing DB/vault paths).

---

*ANVIKSHA (अन्वीक्षा) — ॥ सत्यस्य अन्वेषणम् ॥ — The Pursuit of Truth.*
