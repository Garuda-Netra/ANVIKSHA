//! Typed, non-leaking evidence vault error definitions.

use std::fmt;
use std::path::PathBuf;

use anviksha_core::EvidenceId;
use anviksha_security::SecurityError;

/// Result alias for evidence vault and custody operations.
pub type EvidenceResult<T> = Result<T, EvidenceError>;

/// Disposition of an ingested file when database metadata persistence fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDisposition {
    /// Unindexed file was safely moved to the vault quarantine directory.
    Quarantined { quarantine_path: PathBuf },
    /// Unindexed file remained at its object path because quarantine move also failed.
    RetainedAtObjectPath { object_path: PathBuf },
}

/// Safe evidence error categories (never reveals raw evidence bytes or secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },
    OversizedPayload {
        max_bytes: u64,
        observed_bytes: u64,
    },
    PathSecurityViolation {
        reason: &'static str,
    },
    AlreadyExists {
        entity: &'static str,
    },
    IntegrityMismatch {
        evidence_id: EvidenceId,
    },
    VerificationUnavailable {
        evidence_id: EvidenceId,
        reason: &'static str,
    },
    StoragePersistenceFailed {
        reason: &'static str,
        file_disposition: FileDisposition,
    },
    NotFound {
        entity: &'static str,
    },
    AuthorizationDenied(SecurityError),
    CustodyViolation {
        reason: &'static str,
    },
    IoFailure {
        operation: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field, reason } => {
                write!(f, "invalid evidence input for `{field}`: {reason}")
            }
            Self::OversizedPayload {
                max_bytes,
                observed_bytes,
            } => write!(
                f,
                "evidence payload exceeds limit ({observed_bytes} bytes > {max_bytes} max bytes)"
            ),
            Self::PathSecurityViolation { reason } => {
                write!(f, "evidence path security check failed: {reason}")
            }
            Self::AlreadyExists { entity } => {
                write!(
                    f,
                    "evidence resource `{entity}` already exists (overwrite refused)"
                )
            }
            Self::IntegrityMismatch { evidence_id } => {
                write!(
                    f,
                    "SHA-256 integrity verification failed for evidence `{evidence_id}`"
                )
            }
            Self::VerificationUnavailable {
                evidence_id,
                reason,
            } => write!(
                f,
                "integrity verification unavailable for evidence `{evidence_id}`: {reason}"
            ),
            Self::StoragePersistenceFailed {
                reason,
                file_disposition,
            } => match file_disposition {
                FileDisposition::Quarantined { .. } => write!(
                    f,
                    "evidence metadata persistence failed ({reason}); file moved to quarantine"
                ),
                FileDisposition::RetainedAtObjectPath { .. } => write!(
                    f,
                    "evidence metadata persistence failed ({reason}); file retained unindexed"
                ),
            },
            Self::NotFound { entity } => write!(f, "evidence record `{entity}` not found"),
            Self::AuthorizationDenied(err) => write!(f, "evidence authorization denied: {err}"),
            Self::CustodyViolation { reason } => {
                write!(f, "chain-of-custody constraint violated: {reason}")
            }
            Self::IoFailure { operation, reason } => {
                write!(f, "evidence I/O failure during `{operation}`: {reason}")
            }
        }
    }
}

impl std::error::Error for EvidenceError {}
