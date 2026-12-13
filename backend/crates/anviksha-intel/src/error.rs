//! Secret-safe and PII-safe error types for `anviksha-intel`.

use std::fmt;

use anviksha_core::CoreError;
use anviksha_security::SecurityError;

/// Result alias for intelligence and identity correlation operations.
pub type IntelResult<T> = Result<T, IntelError>;

/// Structured errors for `anviksha-intel`.
///
/// Never embeds raw emails, phone numbers, usernames, tokens, or evidence payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntelError {
    InvalidInput {
        entity: &'static str,
        field: &'static str,
        reason: &'static str,
    },
    MissingEvidence {
        entity: &'static str,
        reason: &'static str,
    },
    DuplicateEntity {
        entity_id: String,
    },
    DuplicateRelationship {
        relationship_id: String,
    },
    EntityNotFound {
        entity_id: String,
    },
    RelationshipNotFound {
        relationship_id: String,
    },
    CrossCaseBoundaryViolation {
        expected_case: String,
        actual_case: String,
    },
    ReviewStateConflict {
        relationship_id: String,
        reason: &'static str,
    },
    AuthorizationDenied(SecurityError),
    DomainViolation(CoreError),
}

impl fmt::Display for IntelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput {
                entity,
                field,
                reason,
            } => {
                write!(f, "invalid {entity}.{field}: {reason}")
            }
            Self::MissingEvidence { entity, reason } => {
                write!(f, "missing supporting evidence for {entity}: {reason}")
            }
            Self::DuplicateEntity { entity_id } => {
                write!(f, "duplicate entity ID `{entity_id}` in case graph")
            }
            Self::DuplicateRelationship { relationship_id } => {
                write!(
                    f,
                    "duplicate relationship ID `{relationship_id}` in case graph"
                )
            }
            Self::EntityNotFound { entity_id } => {
                write!(f, "entity `{entity_id}` not found in case graph")
            }
            Self::RelationshipNotFound { relationship_id } => {
                write!(
                    f,
                    "relationship `{relationship_id}` not found in case graph"
                )
            }
            Self::CrossCaseBoundaryViolation {
                expected_case,
                actual_case,
            } => write!(
                f,
                "cross-case boundary violation: expected case `{expected_case}`, found `{actual_case}`"
            ),
            Self::ReviewStateConflict {
                relationship_id,
                reason,
            } => write!(
                f,
                "review state conflict for relationship `{relationship_id}`: {reason}"
            ),
            Self::AuthorizationDenied(err) => write!(f, "intelligence access denied: {err}"),
            Self::DomainViolation(err) => write!(f, "core domain invariant error: {err}"),
        }
    }
}

impl std::error::Error for IntelError {}
