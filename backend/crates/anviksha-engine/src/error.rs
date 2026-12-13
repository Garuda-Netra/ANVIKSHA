//! Safe, non-leaking error definitions for `anviksha-engine`.

use std::fmt;

use anviksha_connectors::ConnectorError;
use anviksha_core::CoreError;
use anviksha_evidence::EvidenceError;
use anviksha_security::SecurityError;
use anviksha_storage::StorageError;

/// Result alias for investigation engine operations.
pub type EngineResult<T> = Result<T, EngineError>;

/// Structured orchestration errors that never expose sensitive search inputs or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    InvalidRequest {
        field: &'static str,
        reason: &'static str,
    },
    AuthorizationDenied(SecurityError),
    NetworkPolicyBlocked {
        reason: &'static str,
    },
    Cancelled,
    DomainViolation(CoreError),
    StorageFailed(StorageError),
    EvidenceFailed(EvidenceError),
    ConnectorFailed(ConnectorError),
    IntelFailed(anviksha_intel::IntelError),
    NotFound {
        entity: &'static str,
    },
    UnsupportedCapability {
        capability: &'static str,
        reason: String,
    },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { field, reason } => {
                write!(f, "invalid investigation request for `{field}`: {reason}")
            }
            Self::AuthorizationDenied(err) => {
                write!(f, "investigation authorization denied: {err}")
            }
            Self::NetworkPolicyBlocked { reason } => {
                write!(f, "outbound network target blocked by policy: {reason}")
            }
            Self::Cancelled => write!(f, "investigation execution was cancelled"),
            Self::DomainViolation(err) => write!(f, "domain invariant error: {err}"),
            Self::StorageFailed(err) => write!(f, "storage operation failed: {err}"),
            Self::EvidenceFailed(err) => write!(f, "evidence operation failed: {err}"),
            Self::ConnectorFailed(err) => write!(f, "connector error: {err}"),
            Self::IntelFailed(err) => write!(f, "intelligence operation failed: {err}"),
            Self::NotFound { entity } => write!(f, "requested {entity} was not found"),
            Self::UnsupportedCapability { capability, reason } => {
                write!(
                    f,
                    "unsupported Deep Search capability `{capability}`: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for EngineError {}
