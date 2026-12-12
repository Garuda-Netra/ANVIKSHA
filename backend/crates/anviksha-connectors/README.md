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
- **Normalized Results (`result.rs`):** Preserves `SourceReference`, `DataOrigin` (`PublicOsint` vs. `AuthorizedPrivate`), UTC `collected_at`, original `SourceTimestamp` + timezone, `FindingStatus` (`VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, `UNAVAILABLE`), Deep Search snapshot/historical payloads (`DeepSnapshot`, `Historical`), and `into_finding()` conversion. Missing fields remain `None` or `Unavailable`—never fabricated.
- **Initial Connectors ([`providers`]):** `BlueskyConnector` (`bluesky-public`), `MastodonConnector` (`mastodon-public`), `RedditConnector` (`reddit-public`), `EvidenceImportConnector`, `GitHubConnector`, `NvdConnector`, and `PublicJsonApiConnector`.

- **Deep Search Contract (`deep_search.rs`):** `DeepSearchConnector` trait (including `accepts_target(&SearchInput)` capability routing), `DeepCollectionQuery`, `DeepSearchOutcome`, and explicit `DeepSearchCapabilityDescriptor` declarations across 6 standardized capabilities (`PublicPostDiscovery`, `PublicCommentCollection`, `PublicEngagementCollection`, `PublicMediaReferences`, `HistoricalSnapshots`, `ContentRevisionComparison`) plus media-download permission guards. `BlueskyConnector`, `MastodonConnector`, and `RedditConnector` support all 6 capabilities against official APIs (`RedditConnector` requires OAuth2 client credentials and `ANVIKSHA_REDDIT_ENABLED=true`, failing closed with `ApiRequired`/`Unavailable` otherwise; `MastodonConnector` requires allowlisted instances and `public`/`unlisted` visibility), while `EvidenceImportConnector` implements `HistoricalSnapshots` and `ContentRevisionComparison` over vaulted/imported case evidence and declares live social capabilities `supported: false`.

---

## 2. Implemented Connectors & Capability Matrix

| Connector ID | Name | Status (Unverified / Missing Key) | Supported Inputs | Auth / Credential | Live API Verification Status |
|---|---|---|---|---|---|
| `bluesky-public` | Bluesky AT Protocol Public API | `LIMITED` (until `health_check()` verifies reachability -> `ACTIVE`) | `Username` (ATProto handle), `ProfileUrl` (`https://bsky.app/profile/<actor>`), `PostUrl` (`https://bsky.app/profile/<actor>/post/<rkey>`) | None (unauthenticated public AppView `https://public.api.bsky.app`) | Deterministic loopback mock-HTTP tests + opt-in `#[ignore]` live smoke test |
| `mastodon-public` | Mastodon Federated Public REST API (`docs.joinmastodon.org`) | `LIMITED` (until `health_check()` verifies default instance -> `ACTIVE`) | `ProfileUrl` (`https://<allowed-instance>/@<user>` or `/users/<user>`), `PostUrl` (`https://<allowed-instance>/@<user>/<id>` or `/users/<user>/statuses/<id>`), local `Username` (`[A-Za-z0-9_]{1,30}` on configured default instance) | Optional `ANVIKSHA_MASTODON_ACCESS_TOKEN` (for `/api/v1/accounts/lookup`; falls back to public `/api/v2/search?type=accounts` on 401/403). Requires explicit instance allowlist (`ANVIKSHA_MASTODON_INSTANCE` / `ANVIKSHA_MASTODON_ALLOWED_INSTANCES`). | Deterministic loopback mock-HTTP tests + opt-in `#[ignore]` live smoke test (`mastodon_live_public_instance_smoke_test`) |
| `reddit-public` | Reddit Data API OAuth2 Connector (`oauth.reddit.com`) | `UNAVAILABLE` (when disabled) or `API_REQUIRED` (without OAuth creds) -> `LIMITED` / `ACTIVE` | `ProfileUrl` (`https://www.reddit.com/user/<name>` or `/r/<sub>`), `PostUrl` (`https://www.reddit.com/r/<sub>/comments/<id>`), `Username` (`[A-Za-z0-9_-]{3,20}`) | Required when enabled: `ANVIKSHA_REDDIT_ENABLED=true`, `ANVIKSHA_REDDIT_CLIENT_ID`, `ANVIKSHA_REDDIT_CLIENT_SECRET`, `ANVIKSHA_REDDIT_USER_AGENT`, optional `ANVIKSHA_REDDIT_REDIRECT_URI` (application-only `client_credentials` via `https://www.reddit.com/api/v1/access_token`) | Deterministic loopback mock-HTTP tests + opt-in `#[ignore]` live smoke test (`reddit_live_oauth_smoke_test`) |
| `evidence-import` | Investigator Evidence Import | `EVIDENCE_IMPORT` | `EvidenceReference` | None (local `anviksha-storage` DB + case isolation) | Runtime-tested against SQLite vault |
| `github-public` | GitHub Public API | `LIMITED` (until `health_check()` confirms `ACTIVE` with token) | `Username`, `ProfileUrl` (`github.com/<user>`) | Optional `ANVIKSHA_GITHUB_TOKEN` | Tested via deterministic mock HTTP server; live GitHub API not called |
| `nvd-cve` | NIST NVD CVE API v2 | `LIMITED` (optional key) or `API_REQUIRED` (`require_api_key=true`) | `CveId` | Optional `ANVIKSHA_NVD_API_KEY` (`apiKey` header) | Tested via deterministic mock HTTP server; live NVD API not called |
| *(configurable)* | `PublicJsonApiConnector` | `LIMITED` or `API_REQUIRED` | Configured `SearchInputKind` | Optional configured header key | Tested via deterministic mock HTTP server |

### Official Bluesky AT Protocol Endpoints & Hardening (`bluesky-public`)
- **Fixed Trusted Host:** Production constructor pins strictly to `https://public.api.bsky.app` (no user-controlled base URLs, HTTPS-only, redirects disabled, pre-flight DNS IP validation blocking private/loopback ranges when no proxy is active).
- **Endpoints Used:** `app.bsky.actor.getProfile`, `app.bsky.feed.getAuthorFeed` (bounded cursor pagination), `app.bsky.feed.getPostThread` (bounded thread/parent depth), `app.bsky.feed.getLikes`, `app.bsky.feed.getRepostedBy`, and `com.atproto.identity.resolveHandle`.
- **Pagination Bounds & Collection Completeness:** Enforces strict caps on both pages (`max_feed_pages`, `max_engagement_pages`) and total accepted records (`max_feed_records`, `max_engagement_records`, `max_comment_records`), validates non-empty/control-free cursors (`<= 512` chars), halts repeated cursors and empty pages with dangling cursors, deduplicates posts/comments/engagement actors, and records explicit `CollectionCompleteness` (`pages_requested`, `pages_collected`, `records_received`, `records_accepted`, `duplicates_skipped`, `completed`, `incomplete_reason`). Incomplete or capped feeds are **never** marked complete.
- **Data Validation & Snapshot Compatibility:** Validates post/reply AT-URIs and optional CIDs, preserves author DID vs. handle and parent/root comment IDs, keeps engagement counts separate from actor lists, marks unparseable timestamps `Unavailable(UnparseableOriginalFormat)` without falling back to `collected_at`, deterministically sorts snapshot collections, and restricts `ContentRevisionComparison` strictly to matching case IDs, connector source IDs, target locators, and non-reversed timestamps.
- **Health Diagnostics (`ConnectorDiagnostics`):** `ConnectorRegistry::list_diagnostics()` exposes secret-free operational counters (`request_success_total`, `request_failure_total`, `rate_limit_total`, `timeout_total`, `partial_collection_total`) and timestamps while explicitly stating that `health_check()` only verifies `getProfile` reachability—not every capability or endpoint.
- **Honest Data Boundaries:** View counts and individual repost timestamps are not returned by the public AppView API and stay unavailable; media URLs are preserved strictly as references (`media_download_permitted: false`, `downloaded_evidence: None`); `#notFoundPost` and absent items in subsequent snapshots are recorded as `NotFound` / `NoLongerVisible` (never promoted to `ConfirmedDeleted`); uncaptured historical Bluesky posts/revisions cannot be recovered.

**Unimplemented Platforms, Mastodon & Reddit Constraints:** Social networks such as X, Instagram, Facebook, LinkedIn, TikTok, and private messaging platforms are **not** claimed or connected here. For Mastodon, `public` and `unlisted` statuses only are collected (`private` and `direct` are strictly filtered out), Link-header `rel="next"` pagination enforces same-instance host/scheme validation, individual favourite/reblog actor endpoints (`favourited_by`, `reblogged_by`) never expose per-action timestamps (`Unavailable(NotExposedBySource)`), and arbitrary unallowlisted instances are rejected. For Reddit (`reddit-public`), OAuth2 `client_credentials` + descriptive `User-Agent` are mandatory (zero anonymous `.json` scraping), Reddit's 100 QPM rolling 10-minute budget and `X-Ratelimit-*`/`Retry-After` limits apply without evasion, private/restricted/quarantined subreddits return `Restricted`, deleted (`[deleted]`) and moderator-removed (`[removed]` / `removed_by_category`) items never fabricate uncaptured body text, `kind: "more"` comment placeholders explicitly mark completeness partial, and individual voter identities/timestamps stay `Unavailable(NotExposedBySource)`.

---

## 3. Rate Limits, Timeouts & Reliability

`ResilientHttpClient` (`reliability.rs`) wraps `reqwest` (`rustls` + `ring`, redirects disabled) and enforces:
- Request timeouts (`10s` default) mapped to `ConnectorError::Timeout`.
- Per-connector minimum spacing (`RateLimitPolicy`) without bypassing provider limits.
- Bounded retries (`RetryPolicy`) **only** for idempotent `GET` transient failures (`5xx` / timeout) and `429 Retry-After` within `max_backoff` (malformed `Retry-After` headers safely fall back to bounded exponential backoff; permanent 4xx client errors are never retried).
- Bounded streaming response reads (`4 MiB` default) and `watch::Receiver<bool>` cancellation checked across rate-limit waits, retry sleeps, and pagination loops.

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
# Optional live Bluesky public AppView smoke test (requires internet access, no credentials):
cargo test -p anviksha-connectors bluesky_live_public_appview_smoke_test -- --ignored
```

## 6. Known Limitations

- Automated tests use local `tokio::net::TcpListener` mock servers reproducing Bluesky XRPC, Mastodon REST/Link-header, Reddit OAuth2 REST, GitHub REST v3, and NVD API v2.0 JSON schemas (live smoke tests are opt-in and ignored by default; run `cargo test -p anviksha-connectors mastodon_live_public_instance_smoke_test -- --ignored` or `reddit_live_oauth_smoke_test -- --ignored` manually when configured/desired).
- When `anviksha-config` specifies an outbound proxy, DNS resolution for Bluesky, Mastodon, and Reddit occurs on the proxy rather than local pre-flight lookup.
- `PublicJsonApiConnector` performs generic JSON validity checks rather than provider-specific schema parsing.
