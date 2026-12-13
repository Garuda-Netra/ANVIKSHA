-- ANVIKSHA Database-Enforced Append-Only Audit & Decision Immutability (PostgreSQL)

CREATE OR REPLACE FUNCTION anviksha_prevent_append_only_mutation()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only and immutable', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS prevent_audit_events_mutation ON audit_events;
CREATE TRIGGER prevent_audit_events_mutation
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION anviksha_prevent_append_only_mutation();

DROP TRIGGER IF EXISTS prevent_intel_correlation_history_mutation ON intel_correlation_history;
CREATE TRIGGER prevent_intel_correlation_history_mutation
    BEFORE UPDATE OR DELETE ON intel_correlation_history
    FOR EACH ROW
    EXECUTE FUNCTION anviksha_prevent_append_only_mutation();

DROP TRIGGER IF EXISTS prevent_intel_relationship_decisions_mutation ON intel_relationship_decisions;
CREATE TRIGGER prevent_intel_relationship_decisions_mutation
    BEFORE UPDATE OR DELETE ON intel_relationship_decisions
    FOR EACH ROW
    EXECUTE FUNCTION anviksha_prevent_append_only_mutation();
