//! Safe, non-leaking error definitions for `anviksha-reports`.

use std::fmt;

use anviksha_core::CoreError;
use anviksha_security::SecurityError;

/// Result alias for report construction, validation, and export operations.
pub type ReportResult<T> = Result<T, ReportError>;

/// Structured reporting errors that never reveal credentials or sensitive payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    InvalidInput {
        entity: &'static str,
        field: &'static str,
        reason: &'static str,
    },
    AuthorizationDenied(SecurityError),
    CrossCaseBoundaryViolation {
        expected_case: String,
        actual_case: String,
    },
    IntegrityVerificationFailed {
        expected_sha256: String,
        actual_sha256: String,
    },
    SerializationFailed {
        format: &'static str,
        reason: &'static str,
    },
    DomainViolation(CoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput {
                entity,
                field,
                reason,
            } => write!(f, "invalid {entity}.{field}: {reason}"),
            Self::AuthorizationDenied(err) => write!(f, "report authorization denied: {err}"),
            Self::CrossCaseBoundaryViolation {
                expected_case,
                actual_case,
            } => write!(
                f,
                "cross-case boundary violation: expected case `{expected_case}`, found `{actual_case}`"
            ),
            Self::IntegrityVerificationFailed {
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "report SHA-256 integrity verification failed (expected {expected_sha256}, computed {actual_sha256})"
            ),
            Self::SerializationFailed { format, reason } => {
                write!(f, "failed to serialize {format} report: {reason}")
            }
            Self::DomainViolation(err) => write!(f, "core domain invariant error: {err}"),
        }
    }
}

impl std::error::Error for ReportError {}
