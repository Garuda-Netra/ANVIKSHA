-- ANVIKSHA OIDC Identity Mappings & Case Memberships (PostgreSQL)

CREATE TABLE IF NOT EXISTS investigator_oidc_mappings (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    investigator_id TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_oidc_mappings_investigator_id
    ON investigator_oidc_mappings(investigator_id);

CREATE TABLE IF NOT EXISTS case_memberships (
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    investigator_id TEXT NOT NULL REFERENCES investigators(id) ON DELETE RESTRICT,
    granted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (case_id, investigator_id)
);

CREATE INDEX IF NOT EXISTS idx_case_memberships_investigator_id
    ON case_memberships(investigator_id);
