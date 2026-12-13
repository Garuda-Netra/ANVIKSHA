-- ANVIKSHA Database-Enforced Append-Only Audit & Decision Immutability (SQLite)

CREATE TRIGGER IF NOT EXISTS prevent_audit_events_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events are append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_events_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events are append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_intel_correlation_history_update
BEFORE UPDATE ON intel_correlation_history
BEGIN
    SELECT RAISE(ABORT, 'intel_correlation_history entries are append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_intel_correlation_history_delete
BEFORE DELETE ON intel_correlation_history
BEGIN
    SELECT RAISE(ABORT, 'intel_correlation_history entries are append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_intel_relationship_decisions_update
BEFORE UPDATE ON intel_relationship_decisions
BEGIN
    SELECT RAISE(ABORT, 'intel_relationship_decisions entries are append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_intel_relationship_decisions_delete
BEFORE DELETE ON intel_relationship_decisions
BEGIN
    SELECT RAISE(ABORT, 'intel_relationship_decisions entries are append-only and immutable');
END;
