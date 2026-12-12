//! Typed, secret-safe OIDC / JWT authentication configuration.
//!
//! Never embeds hardcoded keys or credentials and enforces HTTPS endpoints in production.

use std::fmt;

use crate::app::AppEnvironment;
use crate::error::{ConfigError, ConfigResult};

pub const DEFAULT_OIDC_CLOCK_SKEW_SECS: u64 = 30;
pub const MAX_OIDC_CLOCK_SKEW_SECS: u64 = 300;
pub const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 300;
pub const MIN_JWKS_CACHE_TTL_SECS: u64 = 30;
pub const MAX_JWKS_CACHE_TTL_SECS: u64 = 86_400;
pub const DEFAULT_JWKS_MAX_KEYS: usize = 32;
pub const MAX_JWKS_MAX_KEYS: usize = 256;
pub const DEFAULT_JWKS_MIN_REFRESH_SECS: u64 = 30;
pub const MIN_JWKS_REFRESH_SECS: u64 = 5;
pub const MAX_JWKS_REFRESH_SECS: u64 = 3_600;

/// Explicitly permitted asymmetric JWT verification algorithms (never `none` or `HS*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OidcSigningAlgorithm {
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    EdDsa,
}

impl OidcSigningAlgorithm {
    pub fn parse(raw: &str) -> ConfigResult<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "EDDSA" => Ok(Self::EdDsa),
            _ => Err(ConfigError::InvalidValue {
                field: "oidc.allowed_algorithms",
                env_var: Some("ANVIKSHA_OIDC_ALLOWED_ALGS"),
                reason: "supported JWT algorithms are RS256, RS384, RS512, ES256, ES384, EdDSA",
            }),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }
}

impl fmt::Display for OidcSigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Specification for constructing a validated [`OidcConfig`].
#[derive(Debug, Clone)]
pub struct OidcConfigSpec {
    pub issuer_url: String,
    pub audience: String,
    pub jwks_url: String,
    pub discovery_url: Option<String>,
    pub allowed_algorithms: Vec<OidcSigningAlgorithm>,
    pub clock_skew_secs: u64,
    pub jwks_cache_ttl_secs: u64,
    pub jwks_max_keys: usize,
    pub jwks_min_refresh_secs: u64,
}

/// Validated OIDC identity-provider configuration for JWT bearer verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    issuer_url: String,
    audience: String,
    jwks_url: String,
    discovery_url: Option<String>,
    allowed_algorithms: Vec<OidcSigningAlgorithm>,
    clock_skew_secs: u64,
    jwks_cache_ttl_secs: u64,
    jwks_max_keys: usize,
    jwks_min_refresh_secs: u64,
}

impl OidcConfig {
    pub fn try_new(spec: OidcConfigSpec, env: AppEnvironment) -> ConfigResult<Self> {
        let issuer = validate_endpoint_url(
            &spec.issuer_url,
            "oidc.issuer_url",
            "ANVIKSHA_OIDC_ISSUER_URL",
            env,
        )?;
        let jwks = validate_endpoint_url(
            &spec.jwks_url,
            "oidc.jwks_url",
            "ANVIKSHA_OIDC_JWKS_URL",
            env,
        )?;
        let discovery = match spec.discovery_url {
            Some(ref url) if !url.trim().is_empty() => Some(validate_endpoint_url(
                url,
                "oidc.discovery_url",
                "ANVIKSHA_OIDC_DISCOVERY_URL",
                env,
            )?),
            _ => None,
        };

        let aud = spec.audience.trim();
        if aud.is_empty() || aud.chars().any(char::is_whitespace) || aud.len() > 256 {
            return Err(ConfigError::InvalidValue {
                field: "oidc.audience",
                env_var: Some("ANVIKSHA_OIDC_AUDIENCE"),
                reason: "audience must be 1..=256 non-whitespace characters",
            });
        }

        if spec.allowed_algorithms.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "oidc.allowed_algorithms",
                env_var: Some("ANVIKSHA_OIDC_ALLOWED_ALGS"),
                reason: "at least one asymmetric signing algorithm must be allowed",
            });
        }

        let mut dedup_algs = Vec::with_capacity(spec.allowed_algorithms.len());
        for alg in spec.allowed_algorithms {
            if !dedup_algs.contains(&alg) {
                dedup_algs.push(alg);
            }
        }

        if spec.clock_skew_secs > MAX_OIDC_CLOCK_SKEW_SECS {
            return Err(ConfigError::InvalidValue {
                field: "oidc.clock_skew_secs",
                env_var: Some("ANVIKSHA_OIDC_CLOCK_SKEW_SECS"),
                reason: "clock skew must be between 0 and 300 seconds",
            });
        }

        if !(MIN_JWKS_CACHE_TTL_SECS..=MAX_JWKS_CACHE_TTL_SECS).contains(&spec.jwks_cache_ttl_secs)
        {
            return Err(ConfigError::InvalidValue {
                field: "oidc.jwks_cache_ttl_secs",
                env_var: Some("ANVIKSHA_OIDC_JWKS_CACHE_TTL_SECS"),
                reason: "JWKS cache TTL must be between 30 and 86400 seconds",
            });
        }

        if spec.jwks_max_keys == 0 || spec.jwks_max_keys > MAX_JWKS_MAX_KEYS {
            return Err(ConfigError::InvalidValue {
                field: "oidc.jwks_max_keys",
                env_var: Some("ANVIKSHA_OIDC_JWKS_MAX_KEYS"),
                reason: "JWKS max keys must be between 1 and 256",
            });
        }

        if !(MIN_JWKS_REFRESH_SECS..=MAX_JWKS_REFRESH_SECS).contains(&spec.jwks_min_refresh_secs) {
            return Err(ConfigError::InvalidValue {
                field: "oidc.jwks_min_refresh_secs",
                env_var: Some("ANVIKSHA_OIDC_JWKS_MIN_REFRESH_SECS"),
                reason: "JWKS minimum refresh interval must be between 5 and 3600 seconds",
            });
        }

        Ok(Self {
            issuer_url: issuer,
            audience: aud.to_owned(),
            jwks_url: jwks,
            discovery_url: discovery,
            allowed_algorithms: dedup_algs,
            clock_skew_secs: spec.clock_skew_secs,
            jwks_cache_ttl_secs: spec.jwks_cache_ttl_secs,
            jwks_max_keys: spec.jwks_max_keys,
            jwks_min_refresh_secs: spec.jwks_min_refresh_secs,
        })
    }

    pub fn validate(&self, env: AppEnvironment) -> ConfigResult<()> {
        let _ = validate_endpoint_url(
            &self.issuer_url,
            "oidc.issuer_url",
            "ANVIKSHA_OIDC_ISSUER_URL",
            env,
        )?;
        let _ = validate_endpoint_url(
            &self.jwks_url,
            "oidc.jwks_url",
            "ANVIKSHA_OIDC_JWKS_URL",
            env,
        )?;
        if let Some(ref disc) = self.discovery_url {
            let _ = validate_endpoint_url(
                disc,
                "oidc.discovery_url",
                "ANVIKSHA_OIDC_DISCOVERY_URL",
                env,
            )?;
        }
        Ok(())
    }

    pub fn issuer_url(&self) -> &str {
        &self.issuer_url
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn jwks_url(&self) -> &str {
        &self.jwks_url
    }

    pub fn discovery_url(&self) -> Option<&str> {
        self.discovery_url.as_deref()
    }

    pub fn allowed_algorithms(&self) -> &[OidcSigningAlgorithm] {
        &self.allowed_algorithms
    }

    pub const fn clock_skew_secs(&self) -> u64 {
        self.clock_skew_secs
    }

    pub const fn jwks_cache_ttl_secs(&self) -> u64 {
        self.jwks_cache_ttl_secs
    }

    pub const fn jwks_max_keys(&self) -> usize {
        self.jwks_max_keys
    }

    pub const fn jwks_min_refresh_secs(&self) -> usize {
        self.jwks_min_refresh_secs as usize
    }

    pub const fn jwks_min_refresh_duration_secs(&self) -> u64 {
        self.jwks_min_refresh_secs
    }
}

fn validate_endpoint_url(
    raw: &str,
    field: &'static str,
    env_var: &'static str,
    env: AppEnvironment,
) -> ConfigResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err(ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "OIDC URL cannot be empty or contain whitespace",
        });
    }
    if trimmed.contains('@') {
        return Err(ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "OIDC URL must not embed credentials",
        });
    }
    let is_https = trimmed.starts_with("https://");
    let is_http = trimmed.starts_with("http://");
    if !is_https && !is_http {
        return Err(ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "OIDC URL must use https:// (or http:// in non-production testing)",
        });
    }
    if env.is_production() && !is_https {
        return Err(ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "production OIDC endpoints must use https://",
        });
    }
    Ok(trimmed.to_owned())
}
