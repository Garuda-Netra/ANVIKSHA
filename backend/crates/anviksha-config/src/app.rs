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

/// Explicit validated federated Mastodon instance configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MastodonConfig {
    pub default_instance: Option<String>,
    pub allowed_instances: Vec<String>,
}

impl MastodonConfig {
    /// Normalizes and validates instance hostnames (`example.social` without scheme, port, or IP literals).
    pub fn validate(&self) -> ConfigResult<()> {
        if let Some(ref def) = self.default_instance {
            validate_mastodon_instance_host(def, "mastodon.default_instance", None)?;
        }
        for inst in &self.allowed_instances {
            validate_mastodon_instance_host(inst, "mastodon.allowed_instances", None)?;
        }
        if let Some(ref def) = self.default_instance {
            if !self
                .allowed_instances
                .iter()
                .any(|h| h.eq_ignore_ascii_case(def))
            {
                return Err(ConfigError::ValidationFailed {
                    field: "mastodon.allowed_instances",
                    reason: "default Mastodon instance must be included in allowed_instances",
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_mastodon_instance_host(
    raw: &str,
    field: &'static str,
    env_var: Option<&'static str>,
) -> ConfigResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
        || trimmed.ends_with('.')
    {
        return Err(ConfigError::InvalidValue {
            field,
            env_var,
            reason: "Mastodon instance must be a clean DNS hostname without scheme, port, path, or credentials",
        });
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Err(ConfigError::InvalidValue {
            field,
            env_var,
            reason: "Mastodon instance hostname cannot be an IP address literal",
        });
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".arpa")
    {
        return Err(ConfigError::InvalidValue {
            field,
            env_var,
            reason: "Mastodon instance cannot target loopback or internal/reserved domain suffixes",
        });
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2
        || !labels.iter().all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ConfigError::InvalidValue {
            field,
            env_var,
            reason: "Mastodon instance hostname must contain valid DNS domain labels",
        });
    }
    Ok(trimmed)
}

/// Explicit validated configuration for the Reddit Data API connector (`reddit-public`).
///
/// Reddit requires OAuth2 authentication (`client_credentials` app-only flow) and a
/// descriptive custom `User-Agent` header on every token and API request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedditConfig {
    pub enabled: bool,
    pub user_agent: String,
    pub redirect_uri: Option<String>,
}

impl RedditConfig {
    /// Validates User-Agent formatting and optional OAuth redirect URI safety.
    pub fn validate(&self, is_prod: bool) -> ConfigResult<()> {
        let ua = self.user_agent.trim();
        if self.enabled {
            if ua.is_empty() {
                return Err(ConfigError::MissingRequired {
                    field: "reddit.user_agent",
                    env_var: "ANVIKSHA_REDDIT_USER_AGENT",
                    context: "enabled Reddit connector requires a descriptive User-Agent per Reddit API policy",
                });
            }
            if ua.len() < 5
                || ua.len() > 256
                || ua.chars().any(char::is_control)
                || ua.contains('\r')
                || ua.contains('\n')
            {
                return Err(ConfigError::InvalidValue {
                    field: "reddit.user_agent",
                    env_var: Some("ANVIKSHA_REDDIT_USER_AGENT"),
                    reason: "Reddit User-Agent must be 5..=256 printable single-line characters",
                });
            }
        } else if !ua.is_empty()
            && (ua.len() > 256 || ua.chars().any(char::is_control) || ua.contains('\n'))
        {
            return Err(ConfigError::InvalidValue {
                field: "reddit.user_agent",
                env_var: Some("ANVIKSHA_REDDIT_USER_AGENT"),
                reason: "Reddit User-Agent must be <= 256 printable single-line characters",
            });
        }

        if let Some(ref redir) = self.redirect_uri {
            validate_reddit_redirect_uri(redir, is_prod)?;
        }
        Ok(())
    }
}

pub(crate) fn validate_reddit_redirect_uri(raw: &str, is_prod: bool) -> ConfigResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('#')
    {
        return Err(ConfigError::InvalidValue {
            field: "reddit.redirect_uri",
            env_var: Some("ANVIKSHA_REDDIT_REDIRECT_URI"),
            reason: "Reddit redirect URI cannot be empty, contain whitespace, control chars, or fragments",
        });
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if is_prod {
            return Err(ConfigError::InvalidValue {
                field: "reddit.redirect_uri",
                env_var: Some("ANVIKSHA_REDDIT_REDIRECT_URI"),
                reason: "production Reddit redirect URI must use https://",
            });
        }
        let authority = r.split('/').next().unwrap_or(r);
        let host = authority.split(':').next().unwrap_or(authority);
        if !matches!(host, "localhost" | "127.0.0.1") {
            return Err(ConfigError::InvalidValue {
                field: "reddit.redirect_uri",
                env_var: Some("ANVIKSHA_REDDIT_REDIRECT_URI"),
                reason: "http:// Reddit redirect URI is allowed only on localhost/127.0.0.1 in non-production",
            });
        }
        r
    } else {
        return Err(ConfigError::InvalidValue {
            field: "reddit.redirect_uri",
            env_var: Some("ANVIKSHA_REDDIT_REDIRECT_URI"),
            reason: "Reddit redirect URI must use https:// (or http://localhost in development)",
        });
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return Err(ConfigError::InvalidValue {
            field: "reddit.redirect_uri",
            env_var: Some("ANVIKSHA_REDDIT_REDIRECT_URI"),
            reason: "Reddit redirect URI must include a host and must not embed credentials",
        });
    }
    Ok(trimmed.to_owned())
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
    pub mastodon: Option<MastodonConfig>,
    pub reddit: Option<RedditConfig>,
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
            mastodon: None,
            reddit: None,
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
        if let Some(ref mastodon) = self.mastodon {
            mastodon.validate()?;
        }
        if let Some(ref reddit) = self.reddit {
            reddit.validate(is_prod)?;
            if reddit.enabled {
                if self.credentials.reddit_client_id.is_none() {
                    return Err(ConfigError::MissingRequired {
                        field: "credentials.reddit_client_id",
                        env_var: "ANVIKSHA_REDDIT_CLIENT_ID",
                        context: "enabled Reddit connector requires OAuth client credentials",
                    });
                }
                if self.credentials.reddit_client_secret.is_none() {
                    return Err(ConfigError::MissingRequired {
                        field: "credentials.reddit_client_secret",
                        env_var: "ANVIKSHA_REDDIT_CLIENT_SECRET",
                        context: "enabled Reddit connector requires OAuth client credentials",
                    });
                }
            }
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

        let reddit_label = match &self.reddit {
            Some(r) if r.enabled => "enabled",
            Some(_) => "disabled",
            None => "unconfigured",
        };

        format!(
            "app={} env={} server={} db={} ({}) storage={} max_capture={}B log={}/{} proxy={} oidc={} reddit={} connector_credentials=[{}]",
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
            reddit_label,
            connectors_label
        )
    }
}
