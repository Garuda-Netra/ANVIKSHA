# `anviksha-storage`

Asynchronous database connectivity, schema migrations, transaction support, and typed repositories for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Storage Architecture

`anviksha-storage` implements persistence over SQLx + Tokio using `DatabaseConfig` from `anviksha-config`, domain models from `anviksha-core`, and `AuditEvent` models from `anviksha-security`.

- **Pool Management (`pool.rs`):** `DatabasePool` wraps either `sqlx::PgPool` or `sqlx::SqlitePool` behind a credential-safe abstraction (`Debug` never prints URLs or passwords) with configurable connection limits, timeouts, health checks (`SELECT 1`), and graceful shutdown (`close()`).
- **Transactions (`tx.rs`):** `StorageTransaction` wraps backend transactions with explicit `commit()` / `rollback()` and automatic rollback on drop.
- **Parameterized Repositories (`repos/`):** Every SQL statement binds parameters via `.bind(...)` with zero string interpolation of user data.

---

## 2. Supported Backends & Configuration

| Backend | Intended Mode | Notes |
|---|---|---|
| **PostgreSQL** (`postgres://`, `postgresql://`) | Production & multi-investigator | Native `TIMESTAMPTZ`, `JSONB`, `BOOLEAN`, connection pooling (`max_connections=16` default). No silent fallback to SQLite. |
| **SQLite** (`sqlite://...`) | Local development & isolated tests | Enforces `PRAGMA foreign_keys = ON`, `WAL` journal mode, `busy_timeout`, and single-writer pooling (`max_connections=1` default). In-memory SQLite (`:memory:`) is prohibited in production. |

---

## 3. Migrations & Schema Differences

Versioned SQL migrations live in:
- `migrations/sqlite/0001_initial_schema.sql`, `0002_oidc_identity_and_case_memberships.sql`, `0003_intelligence_graph.sql`, `0004_audit_immutability.sql`
- `migrations/postgres/0001_initial_schema.sql`, `0002_oidc_identity_and_case_memberships.sql`, `0003_intelligence_graph.sql`, `0004_audit_immutability.sql`

Tables created: `investigators`, `cases`, `investigations`, `evidence_metadata`, `findings`, `audit_events`, `investigator_oidc_mappings` *(legacy schema table preserved for migration continuity)*, `case_memberships`, `intel_entities`, `intel_entity_evidence`, `intel_relationships`, `intel_relationship_evidence`, `intel_correlation_history`, and `intel_relationship_decisions`.

Key differences between PostgreSQL and SQLite migrations:
- **Timestamps:** PostgreSQL uses native `TIMESTAMPTZ` (decoded in UTC via `to_char(... AT TIME ZONE 'UTC', ...)`), whereas SQLite stores canonical UTC RFC 3339 `TEXT`.
- **Structured Payloads & Metadata:** PostgreSQL uses `JSONB` for `findings.payload_json` and `audit_events.metadata_json`; SQLite uses `TEXT` containing validated JSON.
- **Booleans:** PostgreSQL uses `BOOLEAN`; SQLite uses `INTEGER` (`CHECK (is_active IN (0, 1))`).
- **Foreign Keys:** Both enforce `ON DELETE RESTRICT` across relations; SQLite connections explicitly enable `PRAGMA foreign_keys = ON` on pool creation.

---

## 4. Evidence Metadata vs. Evidence File Storage

- **`anviksha-storage` (`evidence_metadata` table):** Persists only evidence references (`id`, `case_id`, `capture_state`, `sha256_hex`, `byte_len`, `media_type`, `no_payload_reason`, `parent_evidence_id`, `data_origin`, `created_at`).
- **Future `anviksha-evidence` vault:** Will manage immutable raw file bytes on disk, SHA-256 hashing during capture, and cryptographic Chain-of-Custody verification.

---

## 5. Repository Responsibilities & Audit Persistence

- **`InvestigatorRepository`:** `create`, `get_by_id`, `get_by_username` (never stores passwords or tokens).
- **`CaseRepository`:** `create`, `get_by_id`, `list_all`, `update_status`.
- **`InvestigationRepository`:** `create`, `get_by_id`, `list_by_case`, `update_status`.
- **`EvidenceMetadataRepository` & `FindingRepository`:** Persist evidence metadata and findings while preserving separate `collected_at` vs. `source_timestamp` (`Available` with timezone/raw text vs. explicit `Unavailable` reason) and `PublicOsint` vs. `AuthorizedPrivate` origin.
- **`AuditRepository`:** Strictly append-oriented (`append`, `get_by_id`, `list_by_case`). No update or delete methods exist on the repository API, duplicate `event_id` inserts fail with `DuplicateRecord`, and persistence failures return `StorageError` rather than discarding events.
- **`IntelGraphRepository`:** Persists `intel_entities`, `intel_entity_evidence`, `intel_relationships`, `intel_relationship_evidence`, `intel_correlation_history`, and `intel_relationship_decisions` inside atomic transactions (`QueryExecutor::Tx` / `begin_tx()`). Composite foreign keys (`(entity_id, case_id)`, `(evidence_id, case_id)`) enforce case isolation in SQL, `upsert_relationship` never resurrects `REJECTED` edges or auto-promotes `SUGGESTED` to `ACCEPTED`, and `apply_review_decision` enforces optimistic `version` concurrency (`StorageError::VersionConflict`).

---

## 6. Testing & Known Limitations

Run storage tests inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-storage
```

**Known Limitations:**
- PostgreSQL integration tests have **not** been runtime-executed in this environment because no PostgreSQL server is installed or running locally (`0003_intelligence_graph.sql` PostgreSQL DDL syntax and constraint coverage are validated structurally in tests).
- Audit event persistence is currently append-oriented in SQL; cryptographic hash-chaining and tamper-evident custody signatures are deferred to future stages.
