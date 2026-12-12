//! Safe, non-leaking security error definitions for `anviksha-security`.

use std::fmt;

use crate::rbac::Permission;

/// Result alias for security policy and audit-event operations.
pub type SecurityResult<T> = Result<T, SecurityError>;

/// Canonical security errors for authorization, access context, and audit validation.
///
/// All variants emit only structural identifiers and static reasons. Never include
/// passwords, tokens, API keys, raw evidence bytes, or personal payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    /// Request lacked an authenticated access context.
    MissingAccessContext,
    /// Provided access context was inactive, unauthenticated, or malformed.
    InvalidAccessContext { reason: &'static str },
    /// Actor lacked the required permission or case authorization.
    AuthorizationDenied {
        permission: Permission,
        reason: &'static str,
    },
    /// Audit event metadata or fields violated security hygiene constraints.
    InvalidAuditData {
        field: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingAccessContext => {
                write!(f, "access denied: missing authenticated access context")
            }
            Self::InvalidAccessContext { reason } => {
                write!(f, "access denied: invalid access context ({reason})")
            }
            Self::AuthorizationDenied { permission, reason } => {
                write!(
                    f,
                    "access denied for permission `{}`: {reason}",
                    permission.as_str()
                )
            }
            Self::InvalidAuditData { field, reason } => {
                write!(f, "invalid audit event field `{field}`: {reason}")
            }
        }
    }
}

impl std::error::Error for SecurityError {}
