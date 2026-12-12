# `anviksha-connectors`

Modular, provenance-preserving OSINT and authorized-evidence connector framework for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Connector Architecture

Every connector implements the asynchronous `Connector` trait (`traits.rs`) and registers into `ConnectorRegistry` (`registry.rs`) by unique `SourceId`.

- **Status Model (`status.rs`):**
  - `ACTIVE` — Live access verified via `health_check()` (never assumed from config existence alone).
  - `LIMITED` — Partial or unauthenticated/rate-capped capability available.
  - `API_REQUIRED` — Required provider credentials are absent; execution is refused cleanly.
  - `EVIDENCE_IMPORT` — Operates locally on investigator-provided/vaulted evidence without live remote queries.
  - `UNAVAILABLE` — Integration cannot operate (unreachable, invalid state, or disabled).
- **Typed Inputs (`input.rs`):** `Username`, `Email`, `PhoneNumber`, `ProfileUrl`, `PostUrl`, `Domain`, `IpAddress`, `EvidenceReference`, and `CveId`. Inputs are strictly validated, never cross-converted implicitly, and personal identifiers are redacted in `Debug`.
- **Normalized Results (`result.rs`):** Preserves `SourceReference`, `DataOrigin` (`PublicOsint` vs. `AuthorizedPrivate`), UTC `collected_at`, original `SourceTimestamp` + timezone, `FindingStatus` (`VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, `UNAVAILABLE`), and `into_finding()` conversion. Missing fields remain `None` or `Unavailable`—never fabricated.

---

## 2. Implemented Connectors & Capability Matrix

| Connector ID | Name | Status (Unverified / Missing Key) | Supported Inputs | Auth / Credential | Live API Verification Status |
|---|---|---|---|---|---|
| `evidence-import` | Investigator Evidence Import | `EVIDENCE_IMPORT` | `EvidenceReference` | None (local `anviksha-storage` DB + case isolation) | Runtime-tested against SQLite vault |
| `github-public` | GitHub Public API | `LIMITED` (until `health_check()` confirms `ACTIVE` with token) | `Username`, `ProfileUrl` (`github.com/<user>`) | Optional `ANVIKSHA_GITHUB_TOKEN` | Tested via deterministic mock HTTP server; live GitHub API not called |
| `nvd-cve` | NIST NVD CVE API v2 | `LIMITED` (optional key) or `API_REQUIRED` (`require_api_key=true`) | `CveId` | Optional `ANVIKSHA_NVD_API_KEY` (`apiKey` header) | Tested via deterministic mock HTTP server; live NVD API not called |
| *(configurable)* | `PublicJsonApiConnector` | `LIMITED` or `API_REQUIRED` | Configured `SearchInputKind` | Optional configured header key | Tested via deterministic mock HTTP server |

**Unimplemented Platforms:** Social networks such as X, Instagram, Facebook, LinkedIn, TikTok, and private messaging platforms are **not** claimed or connected here.

---

## 3. Rate Limits, Timeouts & Reliability

`ResilientHttpClient` (`reliability.rs`) wraps `reqwest` (`rustls` + `ring`, redirects disabled) and enforces:
- Request timeouts (`10s` default) mapped to `ConnectorError::Timeout`.
- Per-connector minimum spacing (`RateLimitPolicy`) without bypassing provider limits.
- Bounded retries (`RetryPolicy`) **only** for idempotent `GET` transient failures (`5xx` / timeout) and `429 Retry-After` within `max_backoff`.
- Bounded streaming response reads (`4 MiB` default) and `watch::Receiver<bool>` cancellation.

---

## 4. Privacy, Credentials & Authorization Boundaries

- Connectors receive only their own optional `SecretString` (reusing `anviksha_config::ConnectorCredentials` selectively); secrets never appear in `ConnectorError`, `Debug`, or `NormalizedResult`.
- `anviksha-connectors` provides `authorize_connector_execution` (`Permission::InvestigationManage` + case membership) and `authorize_connector_configuration` (`Permission::ConnectorConfigure`) via `anviksha-security::PolicyEngine`. **The future `anviksha-engine` orchestrator must invoke these guards before executing connectors.**
- `EvidenceImportConnector` enforces strict `case_id` equality between the execution context and the persisted `EvidenceMetadataRecord`.

---

## 5. Testing Instructions

Run deterministic tests inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-connectors
```

## 6. Known Limitations

- Live remote GitHub and NIST NVD HTTP endpoints were **not** queried in automated tests; behavior was verified against local `tokio::net::TcpListener` mock servers reproducing GitHub REST v3 and NVD API v2.0 JSON schemas.
- `PublicJsonApiConnector` performs generic JSON validity checks rather than provider-specific schema parsing.
- Cross-platform identity correlation and full investigation orchestration are deferred to later stages.
