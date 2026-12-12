//! Configuration error definitions that never leak secret values.

use std::fmt;

/// Result alias for configuration loading and validation operations.
pub type ConfigResult<T> = Result<T, ConfigError>;

/// Errors returned while parsing or validating ANVIKSHA configuration.
///
/// Raw secret values and raw connection strings are intentionally omitted from
/// all variants and `Display` output to avoid credential exposure in logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A required setting was absent in the current environment mode.
    MissingRequired {
        field: &'static str,
        env_var: &'static str,
        context: &'static str,
    },
    /// A configuration value failed syntax or range parsing.
    InvalidValue {
        field: &'static str,
        env_var: Option<&'static str>,
        reason: &'static str,
    },
    /// Cross-field or environment-policy validation failed.
    ValidationFailed {
        field: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRequired {
                field,
                env_var,
                context,
            } => write!(
                f,
                "missing required configuration `{field}` ({env_var}) for {context}"
            ),
            Self::InvalidValue {
                field,
                env_var: Some(var),
                reason,
            } => write!(f, "invalid configuration for `{field}` ({var}): {reason}"),
            Self::InvalidValue {
                field,
                env_var: None,
                reason,
            } => write!(f, "invalid configuration for `{field}`: {reason}"),
            Self::ValidationFailed { field, reason } => {
                write!(f, "configuration validation failed for `{field}`: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}
