# `anviksha-api`

Versioned Axum REST API foundation for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Architecture Overview

- **`state.rs` (`ApiState`):** Shared state holding `DatabasePool`, `InvestigationEngine`, `PolicyEngine`, `ApiSecurityConfig`, concurrency semaphore, `CustodyLedger`, and a bounded case-scoped in-memory report cache. Ensures deterministic seeding of local workstation operator `inv-local-operator` so relational foreign keys and append-only audit trails remain valid without login.
- **`security.rs`:** Request ID propagation (`X-Request-Id`), HTTP security headers, strict CORS allowlisting (never `*`), bounded concurrency, per-request timeouts, and body size caps.
- **`routes.rs` & `dto.rs`:** Versioned `/api/v1/*` handlers with strict JSON deserialization (`#[serde(deny_unknown_fields)]`) and PII-redacting `Debug`.
- **`error.rs`:** Standardized JSON response envelopes masking internal database/filesystem details.
- **`openapi.rs`:** Live OpenAPI 3.1 JSON specification served at `GET /api/v1/openapi.json`.

---

## 2. Local Workstation Security Model

1. **Loopback-Only Server Binding:** `ServerConfig` accepts only loopback bind hosts (`127.0.0.1`, `::1`, or `localhost`). Non-loopback bindings (`0.0.0.0`, `::`, LAN IPs) are rejected at startup because the API runs without authentication.
2. **Case Isolation & Audit Integrity:** Every case mutation, investigation run, correlation pass, and relationship review decision still passes through internal `PolicyEngine` validation under `inv-local-operator` and appends immutable records to `audit_events`.
3. **CORS & Transport Controls:** Cross-origin requests from untrusted `Origin` headers fail with `403 CORS_ORIGIN_DENIED`; HTTP `Authorization` is not required or processed.

---

## 3. Implemented Endpoints

| Method | Path | Access | Possible Status Codes |
|---|---|---|---|
| `GET` | `/health`, `/api/v1/health` | Local Loopback | `200`, `503` |
| `GET` | `/api/v1/openapi.json` | Local Loopback | `200` |
| `POST` | `/api/v1/cases` | Local Loopback | `201`, `400`, `403`, `409`, `413` |
| `GET` | `/api/v1/cases` | Local Loopback | `200` |
| `GET` | `/api/v1/cases/{case_id}` | Local Loopback | `200`, `400`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/investigations` | Local Loopback | `201`, `400`, `403`, `404`, `413` |
| `GET` | `/api/v1/deep-investigations/capabilities` | Local Loopback | `200` |
| `POST` | `/api/v1/cases/{case_id}/deep-investigations` | Local Loopback | `201`, `400`, `403`, `404`, `501` |
| `GET` | `/api/v1/cases/{case_id}/investigations` | Local Loopback | `200`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/investigations/{investigation_id}` | Local Loopback | `200`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/findings` | Local Loopback | `200`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/intel/correlate` | Local Loopback | `200`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/entities` | Local Loopback | `200`, `400`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/entities/{entity_id}` | Local Loopback | `200`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/relationships` | Local Loopback | `200`, `400`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/intel/relationships/{relationship_id}` | Local Loopback | `200`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/intel/relationships/{relationship_id}/review` | Local Loopback | `200`, `400`, `403`, `404`, `409` (`VERSION_CONFLICT`) |
| `GET` | `/api/v1/cases/{case_id}/intel/query` | Local Loopback | `200`, `400`, `403`, `404` |
| `GET` | `/api/v1/cases/{case_id}/timeline` | Local Loopback | `200`, `403`, `404` |
| `POST` | `/api/v1/cases/{case_id}/reports` | Local Loopback | `201`, `400`, `403`, `404`, `413` |
| `GET` | `/api/v1/cases/{case_id}/reports/{report_id}` | Local Loopback | `200`, `403`, `404` |

*(Former `/api/v1/auth/session` route has been removed and returns `404`.)*

---

## 4. Testing & Known Limitations

Run API tests in WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):

```bash
cargo test -p anviksha-api
```

**Known Limitations:**
- Unauthenticated workstation design assumes trusted local host execution bound strictly to `127.0.0.1` / `::1`; remote multi-user deployment should place a reverse-proxy authentication boundary in front of loopback if ever exposed externally.
- Audit events are append-oriented in `audit_events`; cryptographic audit hash-chaining is not yet implemented.
- Generated reports from `POST /api/v1/cases/{case_id}/reports` are cached case-scoped in memory (`BoundedReportCache`, max 256 entries) rather than persisted in a dedicated table.
