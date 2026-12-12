//! Database backend configuration and DSN validation.

use std::fmt;

use crate::error::{ConfigError, ConfigResult};
use crate::secrets::SecretString;

/// Default local SQLite connection URL used strictly in non-production environments.
pub const DEFAULT_DEV_DATABASE_URL: &str = "sqlite://./data/anviksha.db";

/// Supported persistence engines for ANVIKSHA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackend {
    Sqlite,
    Postgres,
}

impl DatabaseBackend {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// Validated database configuration preserving credential redaction.
#[derive(Clone, PartialEq, Eq)]
pub struct DatabaseConfig {
    backend: DatabaseBackend,
    url: SecretString,
    explicitly_configured: bool,
}

impl DatabaseConfig {
    /// Builds a development SQLite default configuration.
    pub fn development_default() -> ConfigResult<Self> {
        Ok(Self {
            backend: DatabaseBackend::Sqlite,
            url: SecretString::new(DEFAULT_DEV_DATABASE_URL)?,
            explicitly_configured: false,
        })
    }

    /// Parses and validates a database connection URL (`sqlite://...` or `postgres://...`).
    pub fn from_url(raw_url: &str, env_var: Option<&'static str>) -> ConfigResult<Self> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "database URL cannot be empty",
            });
        }
        if trimmed.chars().any(char::is_whitespace) || trimmed.contains('\0') {
            return Err(ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "database URL cannot contain whitespace or control characters",
            });
        }

        let backend = if let Some(rest) = trimmed.strip_prefix("sqlite://") {
            if rest.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "database.url",
                    env_var,
                    reason: "SQLite URL must specify a file path after sqlite://",
                });
            }
            DatabaseBackend::Sqlite
        } else if let Some(rest) = trimmed
            .strip_prefix("postgres://")
            .or_else(|| trimmed.strip_prefix("postgresql://"))
        {
            validate_postgres_authority(rest, env_var)?;
            DatabaseBackend::Postgres
        } else if trimmed.starts_with("sqlite:") {
            let rest = trimmed.trim_start_matches("sqlite:");
            if rest.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "database.url",
                    env_var,
                    reason: "SQLite URL must include a path or :memory:",
                });
            }
            DatabaseBackend::Sqlite
        } else {
            return Err(ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "database URL must start with sqlite://, postgres://, or postgresql://",
            });
        };

        Ok(Self {
            backend,
            url: SecretString::new(trimmed)?,
            explicitly_configured: true,
        })
    }

    pub const fn backend(&self) -> DatabaseBackend {
        self.backend
    }

    /// Returns true if the URL was supplied explicitly rather than defaulted.
    pub const fn is_explicitly_configured(&self) -> bool {
        self.explicitly_configured
    }

    /// Exposes the raw database URL for authorized storage initialization only.
    pub fn expose_url(&self) -> &str {
        self.url.expose_secret()
    }

    /// Returns a redacted representation safe for summaries and diagnostics.
    pub fn redacted_url(&self) -> String {
        redact_url_credentials(self.url.expose_secret())
    }

    /// Validates database settings, including strict production policies.
    pub fn validate(&self, is_production: bool) -> ConfigResult<()> {
        let raw = self.url.expose_secret();
        if is_production {
            if !self.explicitly_configured {
                return Err(ConfigError::MissingRequired {
                    field: "database.url",
                    env_var: "ANVIKSHA_DATABASE_URL",
                    context: "production environment",
                });
            }
            if raw == "sqlite::memory:" || raw.ends_with(":memory:") {
                return Err(ConfigError::ValidationFailed {
                    field: "database.url",
                    reason: "in-memory SQLite database is not permitted in production",
                });
            }
            if raw.contains("CHANGE_ME") {
                return Err(ConfigError::ValidationFailed {
                    field: "database.url",
                    reason: "placeholder credentials are not permitted in production database URL",
                });
            }
        }
        Ok(())
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("backend", &self.backend)
            .field("url", &self.redacted_url())
            .field("explicitly_configured", &self.explicitly_configured)
            .finish()
    }
}

fn validate_postgres_authority(rest: &str, env_var: Option<&'static str>) -> ConfigResult<()> {
    let authority_and_path = rest.split('?').next().unwrap_or(rest);
    let (authority, db_path) =
        authority_and_path
            .split_once('/')
            .ok_or(ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "PostgreSQL URL must include a database name path",
            })?;
    if db_path.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "database.url",
            env_var,
            reason: "PostgreSQL URL database name cannot be empty",
        });
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "database.url",
            env_var,
            reason: "PostgreSQL URL must specify a host",
        });
    }
    if let Some((host, port_str)) = split_host_optional_port(host_port, env_var)? {
        if host.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "PostgreSQL URL host cannot be empty",
            });
        }
        if let Some(port_s) = port_str {
            let port: u16 = port_s.parse().map_err(|_| ConfigError::InvalidValue {
                field: "database.url",
                env_var,
                reason: "PostgreSQL URL port must be an integer between 1 and 65535",
            })?;
            if port == 0 {
                return Err(ConfigError::InvalidValue {
                    field: "database.url",
                    env_var,
                    reason: "PostgreSQL URL port cannot be 0",
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn split_host_optional_port<'a>(
    host_port: &'a str,
    env_var: Option<&'static str>,
) -> ConfigResult<Option<(&'a str, Option<&'a str>)>> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']').ok_or(ConfigError::InvalidValue {
            field: "host",
            env_var,
            reason: "unclosed IPv6 bracket in host",
        })?;
        if after.is_empty() {
            return Ok(Some((ipv6, None)));
        }
        let port = after.strip_prefix(':').ok_or(ConfigError::InvalidValue {
            field: "host",
            env_var,
            reason: "invalid suffix after IPv6 address",
        })?;
        return Ok(Some((ipv6, Some(port))));
    }
    if let Some((host, port)) = host_port.rsplit_once(':') {
        Ok(Some((host, Some(port))))
    } else {
        Ok(Some((host_port, None)))
    }
}

pub(crate) fn redact_url_credentials(raw: &str) -> String {
    if let Some((scheme, rest)) = raw.split_once("://") {
        if let Some((userinfo, after_at)) = rest.split_once('@') {
            if let Some((user, _pass)) = userinfo.split_once(':') {
                return format!("{scheme}://{user}:[REDACTED]@{after_at}");
            }
            return format!("{scheme}://[REDACTED]@{after_at}");
        }
    }
    raw.to_owned()
}
