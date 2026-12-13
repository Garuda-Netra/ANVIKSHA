-- ANVIKSHA Persistent Intelligence Graph & Review Schema (SQLite)

CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_metadata_id_case
    ON evidence_metadata(id, case_id);

CREATE TABLE IF NOT EXISTS intel_entities (
    entity_id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    entity_type TEXT NOT NULL CHECK (
        entity_type IN (
            'PERSON_REFERENCE',
            'USERNAME',
            'EMAIL',
            'PHONE_NUMBER',
            'SOCIAL_PROFILE',
            'DOMAIN',
            'IP_ADDRESS',
            'ORGANIZATION',
            'CONTENT_REFERENCE',
            'EVIDENCE_REFERENCE'
        )
    ),
    redacted_label TEXT NOT NULL,
    value_json TEXT NOT NULL,
    source_platforms_json TEXT NOT NULL,
    source_locators_json TEXT NOT NULL,
    public_identifiers_json TEXT NOT NULL,
    organizations_json TEXT NOT NULL,
    data_origin TEXT NOT NULL CHECK (
        data_origin IN ('PUBLIC_WEB', 'PUBLIC_REGISTRY', 'AUTHORIZED_API', 'ACCOUNT_OWNER_EXPORT', 'LEGAL_SUBMISSION')
    ),
    classification TEXT NOT NULL CHECK (
        classification IN ('PUBLIC_OSINT', 'AUTHORIZED_PRIVATE')
    ),
    confidence_level TEXT NOT NULL CHECK (confidence_level IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH')),
    confidence_rationale TEXT NOT NULL,
    first_observed TEXT NULL,
    last_observed TEXT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (entity_id, case_id)
);

CREATE INDEX IF NOT EXISTS idx_intel_entities_case_id ON intel_entities(case_id);
CREATE INDEX IF NOT EXISTS idx_intel_entities_case_type ON intel_entities(case_id, entity_type);

CREATE TABLE IF NOT EXISTS intel_entity_evidence (
    entity_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (entity_id, evidence_id),
    FOREIGN KEY (entity_id, case_id) REFERENCES intel_entities(entity_id, case_id) ON DELETE RESTRICT,
    FOREIGN KEY (evidence_id, case_id) REFERENCES evidence_metadata(id, case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_intel_entity_evidence_case_id ON intel_entity_evidence(case_id);

CREATE TABLE IF NOT EXISTS intel_relationships (
    relationship_id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    relationship_type TEXT NOT NULL,
    source_entity_id TEXT NOT NULL,
    target_entity_id TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (
        classification IN (
            'STRONG_EVIDENCE',
            'MODERATE_EVIDENCE',
            'WEAK_INDICATOR',
            'INSUFFICIENT_EVIDENCE',
            'CONFLICTING_EVIDENCE'
        )
    ),
    score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
    confidence_level TEXT NOT NULL CHECK (confidence_level IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH')),
    confidence_rationale TEXT NOT NULL,
    observed_at_json TEXT NOT NULL,
    collection_timestamp TEXT NULL,
    data_origins_json TEXT NOT NULL,
    source_platforms_json TEXT NOT NULL,
    source_references_json TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    conflicts_json TEXT NOT NULL,
    has_conflicts INTEGER NOT NULL CHECK (has_conflicts IN (0, 1)),
    explanation TEXT NOT NULL,
    review_state TEXT NOT NULL CHECK (
        review_state IN ('SUGGESTED', 'ACCEPTED', 'REJECTED', 'NEEDS_REVIEW')
    ),
    version INTEGER NOT NULL CHECK (version >= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (source_entity_id <> target_entity_id),
    UNIQUE (relationship_id, case_id),
    UNIQUE (case_id, relationship_type, source_entity_id, target_entity_id),
    FOREIGN KEY (source_entity_id, case_id) REFERENCES intel_entities(entity_id, case_id) ON DELETE RESTRICT,
    FOREIGN KEY (target_entity_id, case_id) REFERENCES intel_entities(entity_id, case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_intel_relationships_case_id ON intel_relationships(case_id);
CREATE INDEX IF NOT EXISTS idx_intel_relationships_review ON intel_relationships(case_id, review_state);
CREATE INDEX IF NOT EXISTS idx_intel_relationships_src ON intel_relationships(case_id, source_entity_id);
CREATE INDEX IF NOT EXISTS idx_intel_relationships_dst ON intel_relationships(case_id, target_entity_id);
CREATE INDEX IF NOT EXISTS idx_intel_relationships_conflicts ON intel_relationships(case_id, has_conflicts);

CREATE TABLE IF NOT EXISTS intel_relationship_evidence (
    relationship_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (relationship_id, evidence_id),
    FOREIGN KEY (relationship_id, case_id) REFERENCES intel_relationships(relationship_id, case_id) ON DELETE RESTRICT,
    FOREIGN KEY (evidence_id, case_id) REFERENCES evidence_metadata(id, case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_intel_rel_evidence_case_id ON intel_relationship_evidence(case_id);

CREATE TABLE IF NOT EXISTS intel_correlation_history (
    history_id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    relationship_id TEXT NOT NULL,
    assessed_at TEXT NOT NULL,
    score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
    classification TEXT NOT NULL CHECK (
        classification IN (
            'STRONG_EVIDENCE',
            'MODERATE_EVIDENCE',
            'WEAK_INDICATOR',
            'INSUFFICIENT_EVIDENCE',
            'CONFLICTING_EVIDENCE'
        )
    ),
    independent_evidence_count INTEGER NOT NULL CHECK (independent_evidence_count >= 0),
    signals_json TEXT NOT NULL,
    conflicts_json TEXT NOT NULL,
    note TEXT NOT NULL,
    FOREIGN KEY (relationship_id, case_id) REFERENCES intel_relationships(relationship_id, case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_intel_corr_hist_rel ON intel_correlation_history(case_id, relationship_id, assessed_at);

CREATE TABLE IF NOT EXISTS intel_relationship_decisions (
    decision_id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    relationship_id TEXT NOT NULL,
    previous_state TEXT NOT NULL CHECK (
        previous_state IN ('SUGGESTED', 'ACCEPTED', 'REJECTED', 'NEEDS_REVIEW')
    ),
    new_state TEXT NOT NULL CHECK (
        new_state IN ('SUGGESTED', 'ACCEPTED', 'REJECTED', 'NEEDS_REVIEW')
    ),
    investigator_id TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    decided_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    FOREIGN KEY (relationship_id, case_id) REFERENCES intel_relationships(relationship_id, case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_intel_rel_decisions_rel ON intel_relationship_decisions(case_id, relationship_id, decided_at);
