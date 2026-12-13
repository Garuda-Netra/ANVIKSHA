# `anviksha-engine`

Central asynchronous Investigation Orchestration Engine for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Engine Architecture

`InvestigationEngine` (`engine.rs`) coordinates all foundational backend crates into a single reusable pipeline shared by future CLI and Web API frontends:

- **`anviksha-core`:** Domain types (`InvestigationIdentity`, `Finding`, `FindingStatus`, `SourceTimestamp`, `DataOrigin`).
- **`anviksha-security`:** `PolicyEngine` RBAC + case-isolation enforcement and `AuditEvent` emission.
- **`anviksha-storage`:** Persistence via `InvestigationRepository`, `EvidenceMetadataRepository`, `FindingRepository`, and `AuditRepository`.
- **`anviksha-evidence`:** Streams canonical normalized observation snapshots (including full serialized Deep Search `CollectionSnapshot` / `HistoricalActivity` structured payloads and `completeness` metadata) into `EvidenceVault` (`SHA-256` + `CustodyLedger`, retaining `collection_status=COMPLETE|PARTIAL` summary notes in custody metadata) for `VERIFIED`/`OBSERVED` results without storing raw bytes in arbitrary DB fields.
- **`anviksha-connectors`:** Selects and runs compatible `Connector` and `DeepSearchConnector` implementations from `ConnectorRegistry` (including `BlueskyConnector`, `MastodonConnector`, `RedditConnector`, and `EvidenceImportConnector`) using `DeepSearchConnector::accepts_target(&SearchInput)` routing so platform-specific queries only dispatch to compatible connectors. `InvestigationEngine::execute_deep` verifies explicit Deep Search capability support, enforces `media_download_permitted` permissions, supports immediate `watch::Receiver<bool>` cancellation across Deep Search tasks, isolates partial secondary API failures and incomplete `CollectionSnapshot` captures (`!completeness.completed`) into `CompletedWithRestrictions` with explicit `partial_collection` + `incomplete_reasons`, and returns `EngineError::UnsupportedCapability` rather than silently downgrading to Normal Search.
- **Operational Diagnostics:** `InvestigationEngine::connector_diagnostics_listing()` exposes safe connector metrics from `ConnectorRegistry::list_diagnostics()` without exposing credentials or search inputs.
- **Persistent Intelligence & Timeline (`intel_service.rs`):** `correlate_case_intelligence`, `review_relationship`, `list_case_entities`, `get_case_entity_detail`, `list_case_relationships`, `get_case_relationship_detail`, `build_unified_case_timeline`, and `query_cross_platform` enforce `PolicyEngine` (`FindingManage` / `FindingView` / `EvidenceView`), verify vaulted evidence integrity via `EvidenceVault::open_controlled_read` (failing closed on `IntegrityMismatch`), persist entities/relationships/history transactionally in `IntelGraphRepository`, preserve `REJECTED` decisions, and emit `AuditEvent` records.

---

## 2. Investigation Lifecycle

1. **Request Validation (`request.rs`):** Validates `CollectionLimits` (`max_concurrency` `1..=16`, `max_connectors` `1..=64`, non-zero timeouts) and scope invariants.
2. **Authorization & SSRF Guard:** Enforces `PolicyEngine`, verifies `request.investigator_id == AccessContext::actor().id()`, emits an initial `AuditEvent`, and validates URL/IP targets against `OutboundNetworkPolicy`.
3. **Job Creation:** Persists `InvestigationIdentity` (`Pending` → `Running`).
4. **Connector Selection:** Matches registered connectors supporting `request.input.kind()`, filters by `scope.allowed_connectors`, and skips non-runnable connectors (`API_REQUIRED` / `UNAVAILABLE`) in `skipped_connectors`.
5. **Bounded Concurrent Execution:** Runs selected connectors via `tokio::sync::Semaphore` + `tokio::task::JoinSet` with per-connector timeouts and `watch::Receiver<bool>` cancellation. Individual connector errors are isolated in `ConnectorExecutionReport` without discarding successful sibling results.
6. **Evidence & Finding Persistence:** Sorts connector outcomes deterministically by `SourceId`, captures evidence snapshots or `NoPayloadCaptured` metadata, constructs validated `Finding` records, and persists them.
7. **Finalization:** Transitions the investigation to `Completed`, `CompletedWithRestrictions`, `Failed`, or `Cancelled` and emits a completion `AuditEvent`.

---

## 3. Authorization Boundaries & Permission Review

- **Execution (`InvestigationEngine::execute`):** Requires `Permission::InvestigationManage` on `ResourceScope::Case(case_id)`. Because executing a search creates `investigations`, `evidence_metadata`, `findings`, and `audit_events` rows, read-only `Auditor` accounts are intentionally denied execution.
- **Read-Only Queries (`InvestigationEngine::get_investigation_results`):** Uses the narrower `Permission::InvestigationView` and `Permission::FindingView` permissions on `ResourceScope::Case(case_id)` so `Auditor` accounts can inspect assigned case outcomes without mutation privileges.

---

## 4. Outbound Endpoint & SSRF Policy (`ssrf.rs`)

`OutboundNetworkPolicy` validates `ProfileUrl`, `PostUrl`, and `IpAddress` targets before dispatch:
- Enforces `http://` / `https://` (or `https://`-only in `public_internet_strict()`).
- Blocks literal loopback, RFC 1918 private, link-local (`169.254.0.0/16`), CGNAT, ULA (`fc00::/7`), unspecified, multicast, IPv4-mapped private IPv6 (`::ffff:127.0.0.1`), `localhost`, and `.internal`/`.local` hostnames unless explicitly permitted by both engine policy and `scope.allow_private_network_targets`.
- Redirects remain disabled in `anviksha-connectors::ResilientHttpClient`.
- **Honest Limitations:** Pre-flight DNS checks do not prevent TOCTOU DNS rebinding without socket-level IP pinning in the HTTP client, and outbound proxies resolve hostnames on the proxy side.

---

## 5. Result Normalization & Error Handling

- Preserves `VERIFIED`, `OBSERVED`, `NOT_FOUND` (never treated as proof of non-existence), `RESTRICTED`, and `UNAVAILABLE`.
- Keeps `collected_at` distinct from `source_timestamp` (`Available` with timezone vs. `Unavailable`) and preserves `PublicOsint` vs. `AuthorizedPrivate` classifications.
- `EngineError` and `InvestigationRequest::Debug` redact personal identifiers and never reflect secrets.

---

## 6. Testing & Known Limitations

Run engine tests inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-engine
```

**Known Limitations:**
- Automated tests use deterministic in-process `MockConnector` / loopback HTTP mock servers and temporary SQLite databases rather than live external APIs.
- Public attack-surface scanning (Shodan/Censys), automated live DNS/RDAP crawling, and Web UI components belong to separate stages.
