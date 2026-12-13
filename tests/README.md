# ANVIKSHA Integration & End-to-End Tests

Cross-crate integration and verification harnesses reside alongside the workspace crates and `scripts/`:

- **Dual-Database Contract & PostgreSQL Verification Suite:** [postgres_integration.rs](../backend/crates/anviksha-storage/tests/postgres_integration.rs) — runs unconditionally against SQLite (`sqlite_dual_backend_contract_passes`) and against live PostgreSQL (`postgres_runtime_suite` when `ANVIKSHA_TEST_POSTGRES_URL` is configured).
- **Unauthenticated CLI-API End-to-End Workflow Suite:** [api_workflows_e2e.rs](../backend/crates/anviksha-cli/tests/api_workflows_e2e.rs) — boots a real loopback `anviksha-api` Axum HTTP server (`127.0.0.1`) backed by SQLite, `EvidenceVault`, `BlueskyConnector` loopback mock, `InvestigationEngine`, and `AuditRepository`, proving that Case Management, Normal Search, Deep Search, Cross-Platform Correlation & Review, Timeline, SHA-256 Evidence Metadata, Reports, CORS deny-on-untrusted-origin, and Outbound SSRF blocking work end-to-end without authentication.
- **Documentation:** See [PostgreSQL Runtime Testing Guide](../docs/POSTGRES_TESTING.md).
