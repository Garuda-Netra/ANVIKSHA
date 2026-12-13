//! HTTP API server bind host and port configuration.

use std::net::IpAddr;

use crate::error::{ConfigError, ConfigResult};

pub const DEFAULT_SERVER_HOST: &str = "127.0.0.1";
pub const DEFAULT_SERVER_PORT: u16 = 8080;

/// Validated API server network binding settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    host: String,
    port: u16,
}

impl ServerConfig {
    /// Creates a validated `ServerConfig`.
    pub fn new(host: impl AsRef<str>, port: u16) -> ConfigResult<Self> {
        let host_trimmed = validate_host(host.as_ref(), Some("ANVIKSHA_SERVER_HOST"))?;
        if port == 0 {
            return Err(ConfigError::InvalidValue {
                field: "server.port",
                env_var: Some("ANVIKSHA_SERVER_PORT"),
                reason: "server port must be between 1 and 65535",
            });
        }
        Ok(Self {
            host: host_trimmed,
            port,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Formats the host and port for display (bracketing IPv6 literals).
    pub fn bind_display(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn validate(&self) -> ConfigResult<()> {
        validate_host(&self.host, Some("ANVIKSHA_SERVER_HOST"))?;
        if self.port == 0 {
            return Err(ConfigError::ValidationFailed {
                field: "server.port",
                reason: "server port cannot be 0",
            });
        }
        Ok(())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_SERVER_HOST.to_owned(),
            port: DEFAULT_SERVER_PORT,
        }
    }
}

fn validate_host(raw: &str, env_var: Option<&'static str>) -> ConfigResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "server.host",
            env_var,
            reason: "server host cannot be empty",
        });
    }
    if trimmed.len() > 253 {
        return Err(ConfigError::InvalidValue {
            field: "server.host",
            env_var,
            reason: "server host exceeds maximum length of 253 characters",
        });
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(ConfigError::InvalidValue {
            field: "server.host",
            env_var,
            reason:
                "server host must be a loopback IP or localhost without scheme, path, or whitespace",
        });
    }
    let ip_candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Ok(trimmed.to_owned());
        }
        return Err(ConfigError::InvalidValue {
            field: "server.host",
            env_var,
            reason:
                "unauthenticated ANVIKSHA API server must bind strictly to a loopback address (127.0.0.1 or ::1)",
        });
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(trimmed.to_owned());
    }
    if trimmed.contains(':') {
        return Err(ConfigError::InvalidValue {
            field: "server.host",
            env_var,
            reason: "host must not include a port; set ANVIKSHA_SERVER_PORT separately",
        });
    }
    Err(ConfigError::InvalidValue {
        field: "server.host",
        env_var,
        reason:
            "unauthenticated ANVIKSHA API server must bind strictly to 127.0.0.1, ::1, or localhost",
    })
}
