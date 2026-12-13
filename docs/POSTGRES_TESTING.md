# ANVIKSHA — PostgreSQL Runtime & Migration Verification Guide

**Project:** ANVIKSHA (अन्वीक्षा) — *The Eye of Intelligence*  
**Motto:** *॥ सत्यस्य अन्वेषणम् ॥* — *The Pursuit of Truth.*

This guide documents how to run real-database PostgreSQL verification and migration parity tests against ANVIKSHA's database backend (`anviksha-storage`).

---

## 1. Schema Parity & Append-Only Hardening (`0001`–`0004`)

ANVIKSHA embeds parallel SQLx migrations in:
- `backend/crates/anviksha-storage/migrations/sqlite/`
- `backend/crates/anviksha-storage/migrations/postgres/`

Migration summary:
1. `0001_initial_schema.sql`: `investigators`, `cases`, `investigations`, `findings`, `evidence_metadata`, `audit_events`.
2. `0002_oidc_identity_and_case_memberships.sql`: legacy `investigator_oidc_mappings` and `case_memberships` tables preserved for forward schema compatibility.
3. `0003_intel_graph.sql`: `intel_entities`, `intel_relationships` (with optimistic-lock `version` and composite cross-case `evidence_metadata` constraints), `intel_evidence_links`, `intel_correlation_history`, `intel_relationship_decisions`.
4. `0004_audit_immutability.sql`: Database-level `BEFORE UPDATE` and `BEFORE DELETE` triggers enforcing append-only immutability on `audit_events`, `intel_correlation_history`, and `intel_relationship_decisions` (raising SQLSTATE `45000` in PostgreSQL and `ABORT` in SQLite).

---

## 2. Shared Dual-Backend Contract Suite

`backend/crates/anviksha-storage/tests/postgres_integration.rs` executes the same contract verifier (`verify_dual_backend_contract`) against whichever backend connects:
- Fresh `DatabasePool::migrate()` execution and idempotent re-execution.
- Foreign key enforcement, cross-case composite constraint rejection, and duplicate conflict reporting.
- Transaction rollback discarding staged records vs transaction commit persistence.
- Append-only protection verified with direct SQL `UPDATE` and `DELETE` mutation attempts against `audit_events`.
- Concurrent `tokio::join!` intelligence-graph review updates validating PostgreSQL/SQLite optimistic-lock conflict behavior (`version` check + audit trail integrity).

SQLite executes automatically in `cargo test -p anviksha-storage --all-targets`:
- `sqlite_dual_backend_contract_passes`

PostgreSQL executes when `ANVIKSHA_TEST_POSTGRES_URL` is exported:
- `postgres_runtime_suite` (`#[ignore]` unless targeted explicitly with `-- --include-ignored`)

---

## 3. Running PostgreSQL Verification

### Option A — Using an Existing PostgreSQL Instance (Local or Remote CI)

```bash
cd /mnt/d/ANVIKSHA   # or repo root on Linux
export ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha_test:change_me_test@127.0.0.1:5432/anviksha_test"
./scripts/verify-postgres.sh
```

Or run the Cargo test target directly:

```bash
cd backend
ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha_test:change_me_test@127.0.0.1:5432/anviksha_test" \
  cargo test -p anviksha-storage --test postgres_integration -- --include-ignored --nocapture
```

### Option B — Ephemeral Local Docker PostgreSQL 16 (No Permanent State)

```bash
./scripts/verify-postgres.sh --ephemeral-docker
```

### Option C — Native PostgreSQL on Ubuntu / Debian / Kali Linux

```bash
sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib
sudo systemctl start postgresql
sudo -u postgres psql -c "CREATE USER anviksha_test WITH PASSWORD 'replace_local_only_pw';"
sudo -u postgres psql -c "CREATE DATABASE anviksha_test OWNER anviksha_test;"
export ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha_test:replace_local_only_pw@127.0.0.1:5432/anviksha_test"
./scripts/verify-postgres.sh
```

### Sample CI Job (GitHub Actions)

```yaml
postgres-integration:
  runs-on: ubuntu-latest
  services:
    postgres:
      image: postgres:16-alpine
      env:
        POSTGRES_USER: anviksha_test
        POSTGRES_PASSWORD: ci_ephemeral_password
        POSTGRES_DB: anviksha_ci
      ports: ["5432:5432"]
      options: >-
        --health-cmd pg_isready
        --health-interval 5s
        --health-timeout 5s
        --health-retries 10
  steps:
    - uses: actions/checkout@v4
    - run: |
        cd backend
        export ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha_test:ci_ephemeral_password@127.0.0.1:5432/anviksha_ci"
        cargo test -p anviksha-storage --test postgres_integration -- --include-ignored --nocapture
```
