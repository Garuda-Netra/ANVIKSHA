//! Top-level application configuration, environment modes, and outbound proxy settings.

use std::fmt;

use anviksha_core::{PLATFORM_NAME, PLATFORM_TAGLINE};

use crate::database::{redact_url_credentials, split_host_optional_port, DatabaseConfig};
use crate::error::{ConfigError, ConfigResult};
use crate::logging::LoggingConfig;
use crate::oidc::OidcConfig;
use crate::secrets::{ConnectorCredentials, SecretString};
use crate::server::ServerConfig;
use crate::storage::EvidenceStorageConfig;

/// Runtime deployment mode for ANVIKSHA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnvironment {
    Development,
    Test,
    Staging,
    Production,
}

impl AppEnvironment {
    /// Parses an environment name case-insensitively.
    pub fn parse(raw: &str) -> ConfigResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev" | "development" => Ok(Self::Development),
            "test" | "testing" => Ok(Self::Test),
            "stage" | "staging" => Ok(Self::Staging),
            "prod" | "production" => Ok(Self::Production),
            _ => Err(ConfigError::InvalidValue {
                field: "app.environment",
                env_var: Some("ANVIKSHA_ENV"),
                reason: "supported environments are development, test, staging, production",
            }),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Test => "test",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }

    pub const fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

impl fmt::Display for AppEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Application identity and runtime mode metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMetadata {
    pub name: String,
    pub tagline: &'static str,
    pub environment: AppEnvironment,
}

impl AppMetadata {
    pub fn new(environment: AppEnvironment) -> Self {
        Self {
            name: PLATFORM_NAME.to_owned(),
            tagline: PLATFORM_TAGLINE,
            environment,
        }
    }
}

/// Validated outbound HTTP/HTTPS/SOCKS5 proxy configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    url: SecretString,
}

impl ProxyConfig {
    /// Validates a proxy URL (`http://`, `https://`, `socks5://`, or `socks5h://`).
    pub fn parse(raw: &str) -> ConfigResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) || trimmed.contains('\0')
        {
            return Err(ConfigError::InvalidValue {
                field: "proxy.url",
                env_var: Some("ANVIKSHA_PROXY_URL"),
                reason: "proxy URL cannot be empty or contain whitespace",
            });
        }

        let rest = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .or_else(|| trimmed.strip_prefix("socks5://"))
            .or_else(|| trimmed.strip_prefix("socks5h://"))
            .ok_or(ConfigError::InvalidValue {
                field: "proxy.url",
                env_var: Some("ANVIKSHA_PROXY_URL"),
                reason: "proxy URL must use http://, https://, socks5://, or socks5h://",
            })?;

        let authority = rest.split('/').next().unwrap_or(rest);
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        if host_port.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "proxy.url",
                env_var: Some("ANVIKSHA_PROXY_URL"),
                reason: "proxy URL must specify a host",
            });
        }

        if let Some((host, port_opt)) =
            split_host_optional_port(host_port, Some("ANVIKSHA_PROXY_URL"))?
        {
            if host.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "proxy.url",
                    env_var: Some("ANVIKSHA_PROXY_URL"),
                    reason: "proxy host cannot be empty",
                });
            }
            if let Some(port_s) = port_opt {
                let port: u16 = port_s.parse().map_err(|_| ConfigError::InvalidValue {
                    field: "proxy.url",
                    env_var: Some("ANVIKSHA_PROXY_URL"),
                    reason: "proxy port must be an integer between 1 and 65535",
                })?;
                if port == 0 {
                    return Err(ConfigError::InvalidValue {
                        field: "proxy.url",
                        env_var: Some("ANVIKSHA_PROXY_URL"),
                        reason: "proxy port cannot be 0",
                    });
                }
            }
        }

        Ok(Self {
            url: SecretString::new(trimmed)?,
        })
    }

    /// Narrowly scoped raw proxy URL accessor (may contain proxy auth credentials).
    pub fn expose_url(&self) -> &str {
        self.url.expose_secret()
    }

    /// Returns a credential-redacted proxy URL safe for summaries and logs.
    pub fn redacted_url(&self) -> String {
        redact_url_credentials(self.url.expose_secret())
    }
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("url", &self.redacted_url())
            .finish()
    }
}

/// Complete validated runtime configuration for ANVIKSHA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub app: AppMetadata,
    pub database: DatabaseConfig,
    pub server: ServerConfig,
    pub storage: EvidenceStorageConfig,
    pub logging: LoggingConfig,
    pub proxy: Option<ProxyConfig>,
    pub credentials: ConnectorCredentials,
    pub oidc: Option<OidcConfig>,
}

impl AppConfig {
    /// Constructs a validated development default configuration.
    pub fn development_default() -> ConfigResult<Self> {
        let cfg = Self {
            app: AppMetadata::new(AppEnvironment::Development),
            database: DatabaseConfig::development_default()?,
            server: ServerConfig::default(),
            storage: EvidenceStorageConfig::development_default(),
            logging: LoggingConfig::default(),
            proxy: None,
            credentials: ConnectorCredentials::default(),
            oidc: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all subsystems and production-mode requirements.
    pub fn validate(&self) -> ConfigResult<()> {
        if self.app.name.trim().is_empty() {
            return Err(ConfigError::MissingRequired {
                field: "app.name",
                env_var: "ANVIKSHA_ENV",
                context: "application metadata",
            });
        }
        let is_prod = self.app.environment.is_production();
        self.database.validate(is_prod)?;
        self.server.validate()?;
        self.storage.validate(is_prod)?;
        self.credentials.validate()?;
        if let Some(ref oidc) = self.oidc {
            oidc.validate(self.app.environment)?;
        }
        Ok(())
    }

    /// Returns a human-readable, secret-safe summary of the active configuration.
    pub fn redacted_summary(&self) -> String {
        let configured_keys = self.credentials.configured_connectors();
        let connectors_label = if configured_keys.is_empty() {
            "none".to_owned()
        } else {
            configured_keys.join(", ")
        };
        let proxy_label = self
            .proxy
            .as_ref()
            .map(ProxyConfig::redacted_url)
            .unwrap_or_else(|| "disabled".to_owned());

        let oidc_label = self
            .oidc
            .as_ref()
            .map(|o| format!("enabled(issuer={})", o.issuer_url()))
            .unwrap_or_else(|| "disabled(fail-closed)".to_owned());

        format!(
            "app={} env={} server={} db={} ({}) storage={} max_capture={}B log={}/{} proxy={} oidc={} connector_credentials=[{}]",
            self.app.name,
            self.app.environment,
            self.server.bind_display(),
            self.database.backend().as_str(),
            self.database.redacted_url(),
            self.storage.root_path().display(),
            self.storage.max_capture_bytes(),
            self.logging.level,
            self.logging.format.as_str(),
            proxy_label,
            oidc_label,
            connectors_label
        )
    }
}
