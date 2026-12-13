# `anviksha-cli`

Professional interactive and scriptable Rust terminal client for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Architecture Overview

- **`cli.rs`:** Clap v4 parser preserving the 4 main options (`interactive`, `normal-search`, `deep-search`, `advanced-search`, `settings`) plus scriptable `cases` and `intel` subcommands.
- **`menu.rs`:** Strict 4-option main menu (`Normal Search`, `Deep Search`, `Advanced Deep Search`, `Settings`) plus separate `Back` / `Exit`.
- **`config.rs` (`CliApiConfig`):** Validates `ANVIKSHA_API_URL`, timeouts, and HTTPS / dev-localhost transport rules.
- **`api_client.rs` (`AnvikshaApiClient`):** Unauthenticated `reqwest` + `rustls` client with automatic redirects disabled (`Policy::none()`), strict connect/request timeouts, streamed byte-size caps, standard JSON envelope parsing, and `X-Request-Id` propagation.
- **`backend.rs` (`CliBackend`):** Houses both `UnconfiguredCliBackend` (standalone) and `ApiCliBackend` (REST API + `BackendCapabilities` guards preventing silent scope downgrades).
- **`workflows.rs` & `settings.rs`:** Interactive and direct workflows enforcing explicit case selection, masked confirmation, distinct epistemic statuses, and redacted diagnostics.

---

## 2. API Connection & Environment Configuration

### Local Development Configuration (`http://127.0.0.1` Explicit Opt-In)
```bash
export ANVIKSHA_ENV=development
export ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP=true
export ANVIKSHA_API_URL=http://127.0.0.1:8080
export ANVIKSHA_API_CONNECT_TIMEOUT_SECS=5
export ANVIKSHA_API_REQUEST_TIMEOUT_SECS=30
```

### HTTPS Upstream Proxy Configuration (Production Mode)
```bash
export ANVIKSHA_ENV=production
export ANVIKSHA_API_URL=https://api.anviksha.example
```

Remote `http://` URLs, embedded credentials (`user:pass@`), and non-HTTP schemes are rejected cleanly at startup.

---

## 3. Workflows, Error Handling & Capability Boundaries

- **Case Management:** `anviksha cases list`, `show --id <CASE_ID>`, `create --id ... --code ... --title ...`, or via **Settings -> Case Management**. Search submission always selects or requires a valid case (`--case` in CLI mode or interactive case selection).
- **Option 1 — Normal Search:** Dispatches `POST /api/v1/cases/{case_id}/investigations` with `mode = "normal_search"` for `phone_number`, `email`, `username`, `profile_url`, and `post_url`; renders `investigation_id`, `request_id`, `connector_reports`, and findings preserving `VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, and `UNAVAILABLE`.
- **Option 2 — Deep Search:** Checks `BackendCapabilities::deep_scope` and validates platform target compatibility before dispatch. Currently connects **Bluesky** (validated ATProto handles and `https://bsky.app` URLs), **Mastodon** (`https://<instance>/@<user>`, `/users/<user>`, status URLs on configured allowlisted instances, plus local usernames on the default instance), and **Reddit** (`https://www.reddit.com/user/<name>`, `/r/<subreddit>`, `/r/<sub>/comments/<id>` post URLs, and `[A-Za-z0-9_-]{3,20}` usernames when OAuth2 is enabled via `ANVIKSHA_REDDIT_*`) (`PublicPostsAndComments`, `EngagementInformation`, `PublicMediaReferences` references-only, `HistoricalActivity`) via `POST /api/v1/cases/{case_id}/deep-investigations`. Unsupported platforms (`example.org`, other social sites) and `EvidenceBackedTimeline` fail honestly with `UnsupportedCapability` and **never silently downgrade** to Normal Search.
- **Option 3 — Advanced Deep Search & Intelligence Review:** Checks `BackendCapabilities::advanced_scope`. Dispatches **Known CVE Intelligence** (`CVE-YYYY-NNNN` via NVD), and exposes persistent **Cross-Platform Correlation & Evidence-Backed Relationship Analysis** interactively inside Option 3 and via scriptable `anviksha intel <correlate|entities|entity|relationships|relationship|review|timeline|query>` commands (`POST /intel/correlate`, optimistic-locked `POST /intel/relationships/{id}/review`, `GET /timeline`, `GET /intel/query`). DNS/RDAP infrastructure and passive attack-surface connectors still fail honestly without substitution.
- **Option 4 — Settings:** Queries `GET /api/v1/health` and `GET /api/v1/deep-investigations/capabilities` to display redacted connector status, reachability, and bounded counters (`ok`, `fail`, `429`, `timeout`, `partial`) without exposing secrets or raw search targets. Remote `database_status` comes strictly from the API response; remote `evidence_storage_status` remains `NOT_EXPOSED`. Partial Deep Search completions also surface `[PARTIAL COLLECTION: ...]` in execution summaries.
- **API Errors Handled:** `400`, `403`, `404`, `408`, `409`, `429`, `500`, transport timeouts, connection refused, `REDIRECT_BLOCKED`, and `RESPONSE_TOO_LARGE`.

---

## 4. Testing & Known Limitations

Run unit & E2E tests inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-cli
```

**Known Limitations:**
- Authentication has been removed; the CLI connects directly to the loopback `anviksha-api` instance without user login or credentials.
- Unsupported platforms in Deep Search (`example.org`, unsupported social platforms) and unimplemented live DNS/RDAP/Shodan/Censys scopes fail honestly rather than downgrading. Live `POST /deep-investigations` does not expose a standalone timeline connector (`anviksha intel timeline` / Option 3 views the persisted unified case timeline via `GET /api/v1/cases/{case_id}/timeline`).
