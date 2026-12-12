# ANVIKSHA (अन्वीक्षा)

**THE EYE OF INTELLIGENCE**  
*॥ सत्यस्य अन्वेषणम् ॥ — The Pursuit of Truth.*

---

Most OSINT tools dump unverified matches onto a screen, blur guesses into facts, and drop provenance the moment a script exits.

**ANVIKSHA** takes the opposite stance. Built in Rust for **Linux-native OSINT, digital forensics, and defensive security investigations**, every lookup passes through strict case isolation, least-privilege RBAC, and an evidence-first pipeline before a single finding is stored or rendered. When a source is gated, rate-limited, or comes up empty, ANVIKSHA says so plainly—never inventing timestamps, inflating follower counts, or claiming `NOT FOUND` proves non-existence.

---

## Where Things Stand

The core Rust backend, REST API, OIDC authentication layer, and interactive CLI are **implemented and tested** across 11 active crates (113 unit tests + 1 doc-test passing in Linux/WSL2 against SQLite and deterministic local mocks). The Maltego bridge (`anviksha-maltego`) and the *Tadpatra*-inspired React/Tailwind dashboard (`frontend/`) remain initialized structural scaffolds awaiting their dedicated build stages.

| Component | Status | What It Does |
|---|---|---|
| [`anviksha-core`](backend/crates/anviksha-core) | Implemented | Typed domain IDs, UTC/unavailable source timestamps, epistemic finding statuses, and public vs. authorized-private provenance |
| [`anviksha-config`](backend/crates/anviksha-config) | Implemented | `ANVIKSHA_*` environment loader, `SecretString` redaction, HTTPS/TLS checks, and production fail-closed validation |
| [`anviksha-security`](backend/crates/anviksha-security) | Implemented | Default-deny `PolicyEngine`, 4-role RBAC (`Admin`, `LeadInvestigator`, `Analyst`, `Auditor`), case boundaries, and immutable audit models |
| [`anviksha-storage`](backend/crates/anviksha-storage) | Implemented | Async SQLx pools & migrations (SQLite runtime-verified; Postgres migrations compiled), repositories, transactions, and OIDC mappings |
| [`anviksha-evidence`](backend/crates/anviksha-evidence) | Implemented | Streaming SHA-256 evidence vault, path-traversal/symlink guards, provenance metadata, and append-oriented custody events |
| [`anviksha-connectors`](backend/crates/anviksha-connectors) | Foundation + Bluesky, Mastodon & Reddit Deep Search | Modular connector trait, registry, pacing/retries, Link/cursor pagination, plus Bluesky, Mastodon, Reddit OAuth2, GitHub, NVD CVE, evidence-import, and generic JSON API providers |
| [`anviksha-engine`](backend/crates/anviksha-engine) | Implemented | Bounded concurrent orchestration engine, SSRF outbound guards, cancellation, per-connector failure isolation, and persistence |
| [`anviksha-intel`](backend/crates/anviksha-intel) | Implemented | Conservative, evidence-backed entity correlation and case-scoped in-memory intelligence graph (never auto-merges handles) |
| [`anviksha-reports`](backend/crates/anviksha-reports) | Implemented | Deterministic JSON, CSV, and XSS-safe HTML exports with timeline rules, PII redaction, and SHA-256 report digests |
| [`anviksha-api`](backend/crates/anviksha-api) | Implemented | Hardened Axum `/api/v1/*` REST API with OIDC JWT verification, JWKS caching/rotation, CORS allowlists, headers, and OpenAPI 3.1 |
| [`anviksha-cli`](backend/crates/anviksha-cli) | Implemented | Interactive 4-option & Clap terminal client with OIDC Authorization Code + `S256` PKCE, Linux Secret Service storage, and API client |
| [`anviksha-maltego`](backend/crates/anviksha-maltego) | Scaffold | Reserved crate for optional Maltego entity/graph transforms |
| [`frontend/`](frontend/) | Scaffold | React + TypeScript + Vite + Tailwind CSS foundation with manuscript design tokens ([branding spec](docs/BRANDING.md)) |

---

## Truth Without Guesswork

Every finding carried through ANVIKSHA tracks its **source**, **locator**, **collection timestamp**, **original source timestamp** (or explicit unavailability reason), **timezone**, **confidence**, and **SHA-256 evidence reference** under five non-negotiable states:

- **`VERIFIED`** — Authoritatively or cryptographically corroborated by evidence.
- **`OBSERVED`** — Directly retrieved from an accessible public or authorized source.
- **`NOT_FOUND`** — Source responded cleanly with no match (never treated as proof of absence).
- **`RESTRICTED`** — Gated by authentication, paywall, privacy controls, or provider policy.
- **`UNAVAILABLE`** — Source unreachable, timed out, or missing optional credentials.

Public OSINT (`PUBLIC_OSINT`) and investigator-supplied or authorized records (`AUTHORIZED_PRIVATE`) stay strictly separated in storage, reports, and UI payloads.

---

## The Four CLI Operations

ANVIKSHA's interactive terminal deliberately keeps its top-level workflow focused on **four main options** (plus clean `Back` and `Exit` controls), backed by the same REST API and `PolicyEngine` the future web UI will use:

1. **Normal Search** — Validated lookup by **Phone Number**, **Email Address**, **Username**, **Profile URL**, or **Post URL**, with masked pre-flight confirmation and mandatory authorized-case binding (`POST /api/v1/cases/{case_id}/investigations`).
2. **Deep Search** — Investigates public profiles, subreddits, posts, thread replies, available engagement metadata (likes/favourites, reposts/boosts, aggregate post/comment scores), public media URL references (download disabled), historical capture snapshots, and deterministic revision comparisons (`anviksha-core::deep_search` + `DeepSearchConnector` + `InvestigationEngine::execute_deep` + `POST /api/v1/cases/{case_id}/deep-investigations`). **Currently supported sources:** **Bluesky** (`bluesky-public` using unauthenticated official AppView XRPC APIs at `https://public.api.bsky.app/xrpc/...`), **Mastodon** (`mastodon-public` using official REST APIs against explicitly configured HTTPS allowlisted instances via `ANVIKSHA_MASTODON_INSTANCE` / `ANVIKSHA_MASTODON_ALLOWED_INSTANCES` with optional `ANVIKSHA_MASTODON_ACCESS_TOKEN`, strict `public`/`unlisted` visibility filtering, and validated same-instance Link-header pagination), and **Reddit** (`reddit-public` using application-only OAuth2 `client_credentials` at `https://www.reddit.com/api/v1/access_token` + `https://oauth.reddit.com` configured via `ANVIKSHA_REDDIT_ENABLED`, `ANVIKSHA_REDDIT_CLIENT_ID`, `ANVIKSHA_REDDIT_CLIENT_SECRET`, and `ANVIKSHA_REDDIT_USER_AGENT`, respecting private/quarantined restrictions, deleted/removed distinctions, bounded comment trees/`more` truncation markers, and non-fabricated voter timestamps), plus local vaulted **Evidence Import** (`evidence-import` for `HistoricalSnapshots` and `ContentRevisionComparison`). All live connectors enforce bounded pagination, explicit `CollectionCompleteness` metadata, cancellable `Retry-After` backoff, deterministic snapshot ordering, and non-secret `ConnectorDiagnostics`. Uncaptured deleted content remains non-recoverable, `#notFoundPost` / missing observations are never promoted to confirmed deletions, capped/incomplete feeds retain partial status in vault metadata and surface `COMPLETED_WITH_RESTRICTIONS`, and unsupported social platforms or `EvidenceBackedTimeline` searches fail explicitly with `UnsupportedCapability` without downgrading silently.
3. **Advanced Deep Search** — Dispatches **Known CVE Intelligence** (`CVE-YYYY-NNNN` via NVD) when authorized; cross-platform identity correlation, DNS/RDAP infrastructure, passive attack surface, and relationship graph API routes report clear capability status until wired on HTTP endpoints.
4. **Settings** — Displays redacted runtime configuration, real API `/api/v1/health` database status, authenticated `GET /api/v1/deep-investigations/capabilities` safe connector diagnostics (`status`, reachability vs. capability availability, and bounded counters), honest `NOT_EXPOSED` markers for unexposed remote fields, **OIDC PKCE Authentication** (`login`, `status`, `logout`), and **Case Management** (`list`, `select`, `view`, `create`).

---

## Security Architecture

- **OIDC Without Passwords or Secrets in the CLI:** Native CLI login uses Authorization Code Flow + `S256` PKCE over a one-shot `127.0.0.1` loopback listener (`state` + `nonce` verified in constant time, `aud`/`azp`/`iat`/`nbf`/`exp`/`iss` checked against OP JWKS, zero `client_secret`).
- **OS Keyring Storage Only:** Linux sessions persist tokens via Freedesktop Secret Service (`secret-tool` over stdin). If no keyring is unlocked, the CLI refuses plaintext disk storage cleanly.
- **Database-Bound Identity & Case Isolation:** `anviksha-api` ignores role claims in external JWTs and never trusts body-supplied investigator IDs. Every principal resolves `(issuer, subject)` through `investigator_oidc_mappings` and enforces per-case access via `case_memberships` and `PolicyEngine`.
- **Hardened Transport:** Redirects disabled (`Policy::none()`) on authenticated API and OIDC HTTP requests, bounded chunked response sizes, SSRF private-network blocking in outbound connectors, and zero secret leakage in `Debug` or JSON error envelopes.

---

## Honest Platform & Legal Boundaries

ANVIKSHA is built for lawful, verifiable OSINT and defensive forensics:
- It will **never** bypass login walls, circumvent CAPTCHAs, scrape private third-party data, or exploit CVEs.
- Platforms that hide engagement actors (such as third-party likers or historical edits without archives) or require commercial API keys report `RESTRICTED` or `UNAVAILABLE` unless processed from authorized APIs or account-owner exports.
- Linux deployment targets **Kali Linux**, **Ubuntu LTS**, and **Debian Stable** running under least privilege (non-root).

---

## Repository Layout

```text
ANVIKSHA/
├── backend/
│   ├── Cargo.toml                  # Centralized Rust workspace (12 crates)
│   └── crates/                     # Core, config, security, storage, evidence, connectors, engine, intel, reports, api, cli, maltego
├── frontend/                       # React + TypeScript + Vite + Tailwind CSS manuscript UI foundation
├── docs/                           # Official visual identity & Tadpatra manuscript spec (BRANDING.md)
├── scripts/                        # Packaging & operational script space
├── tests/                          # Cross-stack integration test space
├── .env.example                    # Safe placeholder environment variables (never commit real secrets)
├── .gitignore
└── README.md
```

---

## Quickstart (Linux / WSL2 Ubuntu)

### Prerequisites
- **Rust stable toolchain** (`rustc`, `cargo`, `rustfmt`, `build-essential`)
- **Node.js & `npm`** (for the `frontend/` workspace)
- **Optional runtime tools:** `secret-tool` (`libsecret-tools`) + D-Bus session for persistent Linux keyring token storage; PostgreSQL for production DB backends (SQLite works out of the box for local dev/testing)

### Verify the Rust Backend
```bash
cd backend
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace
```

### Run CLI & Inspect Commands
```bash
cd backend
cargo run -p anviksha-cli --bin anviksha -- --help
cargo run -p anviksha-cli --bin anviksha -- settings --section all
```

### Configuration
Copy `.env.example` into your deployment environment and supply values via shell/systemd rather than committing `.env`. In production, `https://` is strictly enforced for `ANVIKSHA_API_URL` and OIDC endpoints (`http://127.0.0.1` is permitted only in `development` with `ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP=true`).

### Frontend Shell
```bash
cd frontend
npm install
npm run build
```

---

*ANVIKSHA (अन्वीक्षा) — The Pursuit of Truth.*
