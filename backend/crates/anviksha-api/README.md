# `anviksha-api`

Versioned Axum REST API foundation for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Architecture Overview

- **`state.rs` (`ApiState`):** Shared state holding `DatabasePool`, `InvestigationEngine`, `PolicyEngine`, `AuthProvider`, `ApiSecurityConfig`, concurrency semaphore, `CustodyLedger`, and a bounded case-scoped in-memory report cache.
- **`auth.rs` & `oidc.rs`:** Standards-based external OIDC/JWT bearer authentication (`OidcJwtAuthenticator` + `BoundedJwksCache`), failing closed via `ProductionUnconfiguredAuthProvider` until OIDC is configured.
- **`security.rs`:** Request ID propagation (`X-Request-Id`), HTTP security headers, strict CORS allowlisting (no `*` wildcard), bounded concurrency, per-request timeouts, and body size caps.
- **`routes.rs` & `dto.rs`:** Versioned `/api/v1/*` handlers with strict JSON deserialization (`#[serde(deny_unknown_fields)]`) and PII-redacting `Debug`.
- **`error.rs`:** Standardized JSON response envelopes masking internal database/filesystem details.
- **`openapi.rs`:** Live OpenAPI 3.1 JSON specification served at `GET /api/v1/openapi.json`.

---

## 2. Authentication, OIDC Setup & Identity Mapping

### Authentication Flow (`OidcJwtAuthenticator`)
1. Extracts `Authorization: Bearer <token>` (never printed or logged; rejects tokens > 8 KiB).
2. Validates the JWT header:
   - Enforces configured asymmetric `allowed_algorithms` (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`); **rejects `alg: none` and untrusted symmetric algorithms**.
   - **Rejects `jku`, `x5u`, and embedded `jwk` header parameters** so tokens can never redirect key lookups.
   - Requires `kid` matching a cached key in the statically configured trusted JWKS (`BoundedJwksCache`, bounded by `jwks_max_keys`, `jwks_cache_ttl_secs`, and `jwks_min_refresh_secs`).
3. Verifies signature, `iss`, `aud`, `exp`, `nbf`, and non-empty `sub` using configurable clock skew (`clock_skew_secs`).
4. Resolves `(issuer, subject)` strictly through `investigator_oidc_mappings` joined with `investigators` (`IdentityMappingRepository`). Unknown, unmapped, cross-issuer mismatched, or disabled (`is_active = false`) investigators are denied (`401 UNAUTHORIZED`).
5. Loads `role` and `case_memberships` strictly from the ANVIKSHA database — external JWT role claims are ignored, and Admin accounts are never auto-provisioned.
6. Records secret-free `AuthenticationSucceeded`, `AuthenticationFailed`, and `AuthenticationDeniedDisabledOrUnknown` audit events via `AuditRepository`.

### Required Environment Variables (`ANVIKSHA_OIDC_*`)
- `ANVIKSHA_OIDC_ISSUER_URL` (**https:// required in production**)
- `ANVIKSHA_OIDC_AUDIENCE`
- `ANVIKSHA_OIDC_JWKS_URL` (**https:// required in production**)
- Optional: `ANVIKSHA_OIDC_DISCOVERY_URL`, `ANVIKSHA_OIDC_ALLOWED_ALGS` (default `RS256,ES256`), `ANVIKSHA_OIDC_CLOCK_SKEW_SECS` (default `30`), `ANVIKSHA_OIDC_JWKS_CACHE_TTL_SECS` (`300`), `ANVIKSHA_OIDC_JWKS_MAX_KEYS` (`32`), `ANVIKSHA_OIDC_JWKS_MIN_REFRESH_SECS` (`30`).

### Token Expiration vs. Logout & Revocation
`OidcJwtAuthenticator` performs stateless JWT verification against cached JWKS public keys:
- **Expiration (`exp`):** Actively enforced per request (with bounded `clock_skew_secs`).
- **Logout / Server-Side Revocation:** Token introspection/blocklisting and OP back-channel logout are **not** yet implemented; keep IdP access-token TTLs short and disable compromised investigators via `investigators.is_active = false`.

---

## 3. Implemented Endpoints & RBAC

| Method | Path | Auth | Required Permissions | Possible Status Codes |
|---|---|---|---|---|
| `GET` | `/health`, `/api/v1/health` | None | None | `200`, `503` |
| `GET` | `/api/v1/openapi.json` | None | None | `200` |
| `GET` | `/api/v1/auth/session` | Bearer | Authenticated principal | `200`, `401` |
| `POST` | `/api/v1/cases` | Bearer | `CASE_CREATE` | `201`, `400`, `401`, `403`, `409`, `413` |
| `GET` | `/api/v1/cases` | Bearer | `CASE_VIEW` (filtered per case) | `200`, `401` |
| `GET` | `/api/v1/cases/{case_id}` | Bearer | `CASE_VIEW` (case-scoped) | `200`, `400`, `401`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/investigations` | Bearer | `INVESTIGATION_MANAGE` (case-scoped) | `201`, `400`, `401`, `403`, `404`, `413` |
| `GET` | `/api/v1/deep-investigations/capabilities` | Bearer | Authenticated principal | `200`, `401` (includes safe connector `diagnostics`: status, reachability, success/failure/429/timeout/partial counters, capability note) |
| `POST` | `/api/v1/cases/{case_id}/deep-investigations` | Bearer | `INVESTIGATION_MANAGE` (case-scoped) | `201`, `400`, `401`, `403`, `404`, `501` (surfaces `partial_collection` & `incomplete_reasons`) |
| `GET` | `/api/v1/cases/{case_id}/investigations` | Bearer | `INVESTIGATION_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/investigations/{investigation_id}` | Bearer | `INVESTIGATION_VIEW`, `FINDING_VIEW` | `200`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/findings` | Bearer | `FINDING_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/intel/correlate` | Bearer | `FINDING_MANAGE`, `EVIDENCE_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/entities` | Bearer | `FINDING_VIEW` (case-scoped) | `200`, `400`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/entities/{entity_id}` | Bearer | `FINDING_VIEW`, `EVIDENCE_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/relationships` | Bearer | `FINDING_VIEW` (case-scoped) | `200`, `400`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/relationships/{relationship_id}` | Bearer | `FINDING_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/intel/relationships/{relationship_id}/review` | Bearer | `FINDING_MANAGE` (case-scoped) | `200`, `400`, `401`, `403`, `404`, `409` (`VERSION_CONFLICT`) |
| `GET` | `/api/v1/cases/{case_id}/intel/query` | Bearer | `FINDING_VIEW` (case-scoped) | `200`, `400`, `401`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/timeline` | Bearer | `FINDING_VIEW`, `EVIDENCE_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/reports` | Bearer | `CASE_VIEW`, `INVESTIGATION_VIEW`, `FINDING_VIEW`, `REPORT_VIEW`, `REPORT_EXPORT` | `201`, `400`, `401`, `403`, `404`, `413` |
| `GET` | `/api/v1/cases/{case_id}/reports/{report_id}` | Bearer | `REPORT_VIEW` (case-scoped) | `200`, `401`, `403`, `404` |

---

## 4. Testing & Known Limitations

Run authentication and API tests in WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):

```bash
cargo test -p anviksha-api
```

Tests use ephemeral `ring` Ed25519 keys, in-memory `MockJwksSource`, loopback mock Bluesky XRPC, Mastodon REST, and Reddit OAuth2 servers, and temporary SQLite databases (no live IdP or external OSINT calls).
Note that `POST /api/v1/cases/{case_id}/investigations` explicitly rejects `mode = "deep_search"` (`400 DEEP_SEARCH_ROUTE_REQUIRED`) so callers use the capability-checked `POST /api/v1/cases/{case_id}/deep-investigations` endpoint, which routes compatible targets across `BlueskyConnector`, `MastodonConnector` (using `ANVIKSHA_MASTODON_INSTANCE` / `ANVIKSHA_MASTODON_ALLOWED_INSTANCES`), `RedditConnector` (requiring `ANVIKSHA_REDDIT_ENABLED=true`, `ANVIKSHA_REDDIT_CLIENT_ID`, `ANVIKSHA_REDDIT_CLIENT_SECRET`, and `ANVIKSHA_REDDIT_USER_AGENT`), and `EvidenceImportConnector`.

**Known Limitations:**
- Audit events are append-oriented in `audit_events`; cryptographic audit hash-chaining is not yet implemented.
- Generated reports from `POST /api/v1/cases/{case_id}/reports` are cached case-scoped in memory (`BoundedReportCache`, max 256 entries) rather than persisted in a dedicated table.
- Token revocation / back-channel logout requires a future revocation store or introspection endpoint.
