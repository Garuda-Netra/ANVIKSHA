//! Consistent, non-leaking error definitions for `anviksha-core`.

use std::fmt;

/// Result alias for `anviksha-core` operations.
pub type CoreResult<T> = Result<T, CoreError>;

/// Canonical domain error model for ANVIKSHA core invariants.
///
/// Errors are structured to describe validation and lifecycle failures clearly
/// without reflecting raw secrets or sensitive payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// An identifier failed format, length, or safety validation.
    InvalidIdentifier {
        kind: &'static str,
        reason: &'static str,
    },
    /// A domain value violated structural or epistemic constraints.
    InvalidDomainData {
        field: &'static str,
        reason: &'static str,
    },
    /// A required field was missing or empty after trimming.
    MissingRequiredField {
        entity: &'static str,
        field: &'static str,
    },
    /// The requested operation is unsupported in this domain or context.
    UnsupportedOperation {
        operation: &'static str,
        reason: &'static str,
    },
    /// A lifecycle entity attempted an illegal state transition.
    InvalidStateTransition {
        entity: &'static str,
        from: &'static str,
        to: &'static str,
    },
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { kind, reason } => {
                write!(f, "invalid {kind} identifier: {reason}")
            }
            Self::InvalidDomainData { field, reason } => {
                write!(f, "invalid domain data for `{field}`: {reason}")
            }
            Self::MissingRequiredField { entity, field } => {
                write!(f, "missing required field `{field}` on {entity}")
            }
            Self::UnsupportedOperation { operation, reason } => {
                write!(f, "unsupported operation `{operation}`: {reason}")
            }
            Self::InvalidStateTransition { entity, from, to } => {
                write!(
                    f,
                    "invalid state transition for {entity}: cannot transition from `{from}` to `{to}`"
                )
            }
        }
    }
}

impl std::error::Error for CoreError {}
