//! Structured, secret-safe error definitions for `anviksha-cli`.

use std::fmt;

use anviksha_config::ConfigError;

/// Result alias for CLI workflows, menu navigation, and validation.
pub type CliResult<T> = Result<T, CliError>;

/// Non-leaking error categories surfaced by `anviksha-cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// Session interrupted gracefully (Ctrl+C or clean EOF).
    Interrupted,
    /// User chose an unrecognized menu entry or invalid command choice.
    InvalidSelection { reason: String },
    /// Input failed domain validation (never echoes secret values).
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },
    /// Configuration error from `anviksha-config` or CLI API/OIDC config (secret-redacted).
    ConfigFailure(String),
    /// Investigation backend / authenticated API client is unavailable or unconfigured.
    BackendUnavailable { reason: String },
    /// Protected workflow requires authenticated principal / valid non-expired session.
    AuthorizationRequired { reason: &'static str },
    /// API returned 401 or local OIDC/PKCE authentication failed/expired.
    AuthenticationRequired { reason: String },
    /// Authenticated principal lacks RBAC permission or case membership (403).
    PermissionDenied {
        reason: String,
        request_id: Option<String>,
    },
    /// Requested API case, investigation, or report resource does not exist (HTTP 404).
    ResourceNotFound {
        resource: String,
        request_id: Option<String>,
    },
    /// API or provider enforced rate limiting (HTTP 429).
    RateLimited {
        reason: String,
        request_id: Option<String>,
    },
    /// Connection or request exceeded configured timeout (or HTTP 408).
    RequestTimeout { reason: String },
    /// Requested Deep Search or Advanced Search scope is not supported by backend API.
    UnsupportedCapability { scope: &'static str, reason: String },
    /// OS credential store is unavailable; plaintext token fallback is refused.
    SecureStorageUnavailable { reason: String },
    /// API returned HTTP error, invalid envelope, blocked redirect, or oversized body.
    ApiRequestFailed {
        status_code: Option<u16>,
        error_code: String,
        message: String,
        request_id: Option<String>,
    },
    /// Terminal IO failure without stack trace or internal paths.
    IoFailure { operation: &'static str },
}

impl CliError {
    pub fn from_config(err: &ConfigError) -> Self {
        Self::ConfigFailure(err.to_string())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interrupted => f.write_str("session interrupted cleanly"),
            Self::InvalidSelection { reason } => write!(f, "invalid selection: {reason}"),
            Self::InvalidInput { field, reason } => {
                write!(f, "invalid `{field}` input: {reason}")
            }
            Self::ConfigFailure(msg) => write!(f, "configuration error: {msg}"),
            Self::BackendUnavailable { reason } => {
                write!(f, "investigation service unavailable: {reason}")
            }
            Self::AuthorizationRequired { reason } => {
                write!(f, "authorization required: {reason}")
            }
            Self::AuthenticationRequired { reason } => {
                write!(f, "authentication required: {reason}")
            }
            Self::PermissionDenied { reason, request_id } => match request_id {
                Some(rid) => write!(f, "permission denied ({rid}): {reason}"),
                None => write!(f, "permission denied: {reason}"),
            },
            Self::ResourceNotFound {
                resource,
                request_id,
            } => match request_id {
                Some(rid) => write!(f, "resource not found ({rid}): {resource}"),
                None => write!(f, "resource not found: {resource}"),
            },
            Self::RateLimited { reason, request_id } => match request_id {
                Some(rid) => write!(f, "rate limited ({rid}): {reason}"),
                None => write!(f, "rate limited: {reason}"),
            },
            Self::RequestTimeout { reason } => write!(f, "request timed out: {reason}"),
            Self::UnsupportedCapability { scope, reason } => {
                write!(f, "unsupported capability `{scope}`: {reason}")
            }
            Self::SecureStorageUnavailable { reason } => {
                write!(f, "secure credential storage unavailable: {reason}")
            }
            Self::ApiRequestFailed {
                status_code,
                error_code,
                message,
                request_id,
            } => {
                let st = status_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "transport".to_owned());
                match request_id {
                    Some(rid) => write!(f, "API error [{st}/{error_code}] ({rid}): {message}"),
                    None => write!(f, "API error [{st}/{error_code}]: {message}"),
                }
            }
            Self::IoFailure { operation } => {
                write!(f, "terminal I/O error during `{operation}`")
            }
        }
    }
}

impl std::error::Error for CliError {}
