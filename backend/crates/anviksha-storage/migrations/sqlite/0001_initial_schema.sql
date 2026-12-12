-- ANVIKSHA Initial Storage Schema (SQLite)
-- Foreign keys must also be enabled per connection (`PRAGMA foreign_keys = ON`).

CREATE TABLE IF NOT EXISTS investigators (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'LEAD_INVESTIGATOR', 'ANALYST', 'AUDITOR')),
    is_active INTEGER NOT NULL CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY NOT NULL,
    case_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    lead_investigator_id TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'ACTIVE', 'PAUSED', 'CLOSED', 'ARCHIVED')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_lead_investigator ON cases(lead_investigator_id);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    mode TEXT NOT NULL CHECK (mode IN ('NORMAL_SEARCH', 'DEEP_SEARCH', 'ADVANCED_DEEP_SEARCH')),
    initiated_by TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (
        status IN ('PENDING', 'RUNNING', 'COMPLETED', 'COMPLETED_WITH_RESTRICTIONS', 'FAILED', 'CANCELLED')
    ),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investigations_case_id ON investigations(case_id);
CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(status);

CREATE TABLE IF NOT EXISTS evidence_metadata (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    capture_state TEXT NOT NULL CHECK (capture_state IN ('CAPTURED', 'NO_PAYLOAD')),
    sha256_hex TEXT NULL,
    byte_len INTEGER NULL,
    media_type TEXT NULL,
    no_payload_reason TEXT NULL,
    parent_evidence_id TEXT NULL REFERENCES evidence_metadata(id) ON DELETE RESTRICT,
    data_origin TEXT NOT NULL CHECK (
        data_origin IN ('PUBLIC_WEB', 'PUBLIC_REGISTRY', 'AUTHORIZED_API', 'ACCOUNT_OWNER_EXPORT', 'LEGAL_SUBMISSION')
    ),
    created_at TEXT NOT NULL,
    CHECK (
        (capture_state = 'CAPTURED' AND sha256_hex IS NOT NULL AND byte_len IS NOT NULL)
        OR (capture_state = 'NO_PAYLOAD' AND sha256_hex IS NULL AND no_payload_reason IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_evidence_metadata_case_id ON evidence_metadata(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_metadata_sha256 ON evidence_metadata(sha256_hex);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE RESTRICT,
    collected_by TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    evidence_id TEXT NOT NULL REFERENCES evidence_metadata(id) ON DELETE RESTRICT,
    finding_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_locator_kind TEXT NOT NULL CHECK (source_locator_kind IN ('URL', 'IDENTIFIER', 'ARCHIVE_ENTRY')),
    source_locator_value TEXT NOT NULL,
    data_origin TEXT NOT NULL CHECK (
        data_origin IN ('PUBLIC_WEB', 'PUBLIC_REGISTRY', 'AUTHORIZED_API', 'ACCOUNT_OWNER_EXPORT', 'LEGAL_SUBMISSION')
    ),
    status TEXT NOT NULL CHECK (status IN ('VERIFIED', 'OBSERVED', 'NOT_FOUND', 'RESTRICTED', 'UNAVAILABLE')),
    confidence_level TEXT NOT NULL CHECK (confidence_level IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH')),
    confidence_rationale TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK (
        severity_level IN ('UNKNOWN', 'INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
    ),
    collected_at TEXT NOT NULL,
    source_timestamp_state TEXT NOT NULL CHECK (source_timestamp_state IN ('AVAILABLE', 'UNAVAILABLE')),
    source_timestamp TEXT NULL,
    source_timezone_kind TEXT NULL CHECK (source_timezone_kind IN ('UTC', 'FIXED_OFFSET', 'NAMED', 'UNKNOWN')),
    source_timezone_value TEXT NULL,
    source_raw_timestamp TEXT NULL,
    source_ts_unavailable_reason TEXT NULL CHECK (
        source_ts_unavailable_reason IN ('NOT_EXPOSED_BY_SOURCE', 'RESTRICTED_BY_SOURCE', 'UNPARSEABLE_ORIGINAL_FORMAT')
    ),
    collector_version TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_case_id ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_investigation_id ON findings(investigation_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_collected_at ON findings(collected_at);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    actor_id TEXT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NULL,
    case_id TEXT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOWED', 'DENIED')),
    occurred_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('CLI', 'API', 'INTERNAL_SYSTEM')),
    metadata_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_case_id ON audit_events(case_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor_id ON audit_events(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_occurred_at ON audit_events(occurred_at);
