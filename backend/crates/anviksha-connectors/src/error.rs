//! Safe, non-leaking error definitions for the ANVIKSHA connector framework.

use std::fmt;

use anviksha_core::SourceId;
use anviksha_evidence::EvidenceError;
use anviksha_security::SecurityError;

use crate::input::SearchInputKind;

/// Result alias for connector registration, validation, and execution.
pub type ConnectorResult<T> = Result<T, ConnectorError>;

/// Structured connector errors that never echo API keys, tokens, or raw provider payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorError {
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },
    UnsupportedInput {
        connector_id: SourceId,
        input_kind: SearchInputKind,
    },
    MissingCredential {
        connector_id: SourceId,
        provider: &'static str,
    },
    InvalidConfiguration {
        connector_id: SourceId,
        reason: &'static str,
    },
    DuplicateConnector {
        connector_id: SourceId,
    },
    ConnectorNotFound {
        connector_id: SourceId,
    },
    RateLimited {
        connector_id: SourceId,
        retry_after_secs: Option<u64>,
    },
    Timeout {
        connector_id: SourceId,
    },
    ProviderRestricted {
        connector_id: SourceId,
        reason: &'static str,
    },
    ProviderUnavailable {
        connector_id: SourceId,
        reason: &'static str,
    },
    HttpTransport {
        connector_id: SourceId,
        reason: &'static str,
    },
    AuthorizationDenied(SecurityError),
    EvidenceCaptureFailed(EvidenceError),
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field, reason } => {
                write!(f, "invalid search input for `{field}`: {reason}")
            }
            Self::UnsupportedInput {
                connector_id,
                input_kind,
            } => write!(
                f,
                "connector `{connector_id}` does not support input kind `{}`",
                input_kind.as_str()
            ),
            Self::MissingCredential {
                connector_id,
                provider,
            } => write!(
                f,
                "connector `{connector_id}` requires API credentials for `{provider}`"
            ),
            Self::InvalidConfiguration {
                connector_id,
                reason,
            } => write!(
                f,
                "invalid configuration for connector `{connector_id}`: {reason}"
            ),
            Self::DuplicateConnector { connector_id } => {
                write!(f, "connector `{connector_id}` is already registered")
            }
            Self::ConnectorNotFound { connector_id } => {
                write!(f, "connector `{connector_id}` is not registered")
            }
            Self::RateLimited {
                connector_id,
                retry_after_secs: Some(secs),
            } => write!(
                f,
                "connector `{connector_id}` rate-limited by provider (retry after {secs}s)"
            ),
            Self::RateLimited {
                connector_id,
                retry_after_secs: None,
            } => write!(f, "connector `{connector_id}` rate-limited by provider"),
            Self::Timeout { connector_id } => {
                write!(f, "connector `{connector_id}` request timed out")
            }
            Self::ProviderRestricted {
                connector_id,
                reason,
            } => write!(
                f,
                "connector `{connector_id}` access restricted by provider: {reason}"
            ),
            Self::ProviderUnavailable {
                connector_id,
                reason,
            } => write!(f, "connector `{connector_id}` is unavailable: {reason}"),
            Self::HttpTransport {
                connector_id,
                reason,
            } => write!(
                f,
                "HTTP transport error in connector `{connector_id}`: {reason}"
            ),
            Self::AuthorizationDenied(err) => write!(f, "connector authorization denied: {err}"),
            Self::EvidenceCaptureFailed(err) => {
                write!(f, "connector evidence capture failed: {err}")
            }
        }
    }
}

impl std::error::Error for ConnectorError {}
