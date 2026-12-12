//! Runtime environment variable loading and parsing.
//!
//! ANVIKSHA reads configuration from environment variables supplied by the host
//! runtime or process manager (`systemd`, shell, container). No `.env` file parser
//! is implemented here; `.env` files are never read automatically.

use std::collections::BTreeMap;

use crate::app::{
    validate_mastodon_instance_host, validate_reddit_redirect_uri, AppConfig, AppEnvironment,
    AppMetadata, MastodonConfig, ProxyConfig, RedditConfig,
};
use crate::database::DatabaseConfig;
use crate::error::{ConfigError, ConfigResult};
use crate::logging::{LogFormat, LogLevel, LoggingConfig};
use crate::oidc::{
    OidcConfig, OidcConfigSpec, OidcSigningAlgorithm, DEFAULT_JWKS_CACHE_TTL_SECS,
    DEFAULT_JWKS_MAX_KEYS, DEFAULT_JWKS_MIN_REFRESH_SECS, DEFAULT_OIDC_CLOCK_SKEW_SECS,
};
use crate::secrets::{ConnectorCredentials, SecretString};
use crate::server::{ServerConfig, DEFAULT_SERVER_HOST, DEFAULT_SERVER_PORT};
use crate::storage::{EvidenceStorageConfig, DEFAULT_MAX_CAPTURE_BYTES};

pub const ENV_PREFIX: &str = "ANVIKSHA_";

pub const ENV_APP_ENV: &str = "ANVIKSHA_ENV";
pub const ENV_LOG_LEVEL: &str = "ANVIKSHA_LOG_LEVEL";
pub const ENV_LOG_FORMAT: &str = "ANVIKSHA_LOG_FORMAT";
pub const ENV_SERVER_HOST: &str = "ANVIKSHA_SERVER_HOST";
pub const ENV_SERVER_PORT: &str = "ANVIKSHA_SERVER_PORT";
pub const ENV_DATABASE_URL: &str = "ANVIKSHA_DATABASE_URL";
pub const ENV_EVIDENCE_STORAGE_PATH: &str = "ANVIKSHA_EVIDENCE_STORAGE_PATH";
pub const ENV_EVIDENCE_MAX_CAPTURE_BYTES: &str = "ANVIKSHA_EVIDENCE_MAX_CAPTURE_BYTES";
pub const ENV_PROXY_URL: &str = "ANVIKSHA_PROXY_URL";

pub const ENV_GITHUB_TOKEN: &str = "ANVIKSHA_GITHUB_TOKEN";
pub const ENV_YOUTUBE_API_KEY: &str = "ANVIKSHA_YOUTUBE_API_KEY";
pub const ENV_SHODAN_API_KEY: &str = "ANVIKSHA_SHODAN_API_KEY";
pub const ENV_CENSYS_API_ID: &str = "ANVIKSHA_CENSYS_API_ID";
pub const ENV_CENSYS_API_SECRET: &str = "ANVIKSHA_CENSYS_API_SECRET";
pub const ENV_VIRUSTOTAL_API_KEY: &str = "ANVIKSHA_VIRUSTOTAL_API_KEY";
pub const ENV_HIBP_API_KEY: &str = "ANVIKSHA_HIBP_API_KEY";
pub const ENV_NVD_API_KEY: &str = "ANVIKSHA_NVD_API_KEY";
pub const ENV_MASTODON_INSTANCE: &str = "ANVIKSHA_MASTODON_INSTANCE";
pub const ENV_MASTODON_ALLOWED_INSTANCES: &str = "ANVIKSHA_MASTODON_ALLOWED_INSTANCES";
pub const ENV_MASTODON_ACCESS_TOKEN: &str = "ANVIKSHA_MASTODON_ACCESS_TOKEN";
pub const ENV_REDDIT_ENABLED: &str = "ANVIKSHA_REDDIT_ENABLED";
pub const ENV_REDDIT_CLIENT_ID: &str = "ANVIKSHA_REDDIT_CLIENT_ID";
pub const ENV_REDDIT_CLIENT_SECRET: &str = "ANVIKSHA_REDDIT_CLIENT_SECRET";
pub const ENV_REDDIT_USER_AGENT: &str = "ANVIKSHA_REDDIT_USER_AGENT";
pub const ENV_REDDIT_REDIRECT_URI: &str = "ANVIKSHA_REDDIT_REDIRECT_URI";

pub const ENV_OIDC_ISSUER_URL: &str = "ANVIKSHA_OIDC_ISSUER_URL";
pub const ENV_OIDC_AUDIENCE: &str = "ANVIKSHA_OIDC_AUDIENCE";
pub const ENV_OIDC_JWKS_URL: &str = "ANVIKSHA_OIDC_JWKS_URL";
pub const ENV_OIDC_DISCOVERY_URL: &str = "ANVIKSHA_OIDC_DISCOVERY_URL";
pub const ENV_OIDC_ALLOWED_ALGS: &str = "ANVIKSHA_OIDC_ALLOWED_ALGS";
pub const ENV_OIDC_CLOCK_SKEW_SECS: &str = "ANVIKSHA_OIDC_CLOCK_SKEW_SECS";
pub const ENV_OIDC_JWKS_CACHE_TTL_SECS: &str = "ANVIKSHA_OIDC_JWKS_CACHE_TTL_SECS";
pub const ENV_OIDC_JWKS_MAX_KEYS: &str = "ANVIKSHA_OIDC_JWKS_MAX_KEYS";
pub const ENV_OIDC_JWKS_MIN_REFRESH_SECS: &str = "ANVIKSHA_OIDC_JWKS_MIN_REFRESH_SECS";

/// Loads and validates `AppConfig` from the current process environment (`std::env::vars`).
pub fn load_from_process_env() -> ConfigResult<AppConfig> {
    load_from_pairs(std::env::vars())
}

/// Pure key-value parser for `AppConfig`, enabling deterministic, flake-free testing.
pub fn load_from_pairs<I, K, V>(pairs: I) -> ConfigResult<AppConfig>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let mut vars = BTreeMap::new();
    for (k, v) in pairs {
        let key: String = k.into();
        if key.starts_with(ENV_PREFIX) {
            vars.insert(key, v.into());
        }
    }
    parse_map(&vars)
}

fn parse_map(vars: &BTreeMap<String, String>) -> ConfigResult<AppConfig> {
    let environment = match vars.get(ENV_APP_ENV) {
        Some(raw) => AppEnvironment::parse(raw)?,
        None => AppEnvironment::Development,
    };

    let log_level = match vars.get(ENV_LOG_LEVEL) {
        Some(raw) => LogLevel::parse(raw)?,
        None => LogLevel::Info,
    };

    let log_format = match vars.get(ENV_LOG_FORMAT) {
        Some(raw) => LogFormat::parse(raw)?,
        None if environment.is_production() => LogFormat::Json,
        None => LogFormat::Pretty,
    };

    let server_host = match vars.get(ENV_SERVER_HOST) {
        Some(raw) => raw.as_str(),
        None => DEFAULT_SERVER_HOST,
    };

    let server_port = match vars.get(ENV_SERVER_PORT) {
        Some(raw) => parse_port(raw)?,
        None => DEFAULT_SERVER_PORT,
    };

    let server = ServerConfig::new(server_host, server_port)?;

    let database = match vars.get(ENV_DATABASE_URL) {
        Some(raw) => DatabaseConfig::from_url(raw, Some(ENV_DATABASE_URL))?,
        None if environment.is_production() => {
            return Err(ConfigError::MissingRequired {
                field: "database.url",
                env_var: ENV_DATABASE_URL,
                context: "production environment",
            });
        }
        None => DatabaseConfig::development_default()?,
    };

    let max_capture_bytes = match vars.get(ENV_EVIDENCE_MAX_CAPTURE_BYTES) {
        Some(raw) => parse_u64(
            raw,
            "storage.max_capture_bytes",
            ENV_EVIDENCE_MAX_CAPTURE_BYTES,
        )?,
        None => DEFAULT_MAX_CAPTURE_BYTES,
    };

    let storage = match vars.get(ENV_EVIDENCE_STORAGE_PATH) {
        Some(raw) => EvidenceStorageConfig::new(raw, max_capture_bytes)?,
        None if environment.is_production() => {
            return Err(ConfigError::MissingRequired {
                field: "storage.root_path",
                env_var: ENV_EVIDENCE_STORAGE_PATH,
                context: "production environment",
            });
        }
        None => {
            let mut cfg = EvidenceStorageConfig::development_default();
            if max_capture_bytes != DEFAULT_MAX_CAPTURE_BYTES {
                cfg = EvidenceStorageConfig::new(
                    cfg.root_path().to_string_lossy(),
                    max_capture_bytes,
                )?;
            }
            cfg
        }
    };

    let proxy = match vars.get(ENV_PROXY_URL) {
        Some(raw) if raw.is_empty() => None,
        Some(raw) => Some(ProxyConfig::parse(raw)?),
        None => None,
    };

    let credentials = ConnectorCredentials {
        github_token: parse_optional_secret(vars, ENV_GITHUB_TOKEN)?,
        youtube_api_key: parse_optional_secret(vars, ENV_YOUTUBE_API_KEY)?,
        shodan_api_key: parse_optional_secret(vars, ENV_SHODAN_API_KEY)?,
        censys_api_id: parse_optional_secret(vars, ENV_CENSYS_API_ID)?,
        censys_api_secret: parse_optional_secret(vars, ENV_CENSYS_API_SECRET)?,
        virustotal_api_key: parse_optional_secret(vars, ENV_VIRUSTOTAL_API_KEY)?,
        hibp_api_key: parse_optional_secret(vars, ENV_HIBP_API_KEY)?,
        nvd_api_key: parse_optional_secret(vars, ENV_NVD_API_KEY)?,
        mastodon_access_token: parse_optional_secret(vars, ENV_MASTODON_ACCESS_TOKEN)?,
        reddit_client_id: parse_optional_secret(vars, ENV_REDDIT_CLIENT_ID)?,
        reddit_client_secret: parse_optional_secret(vars, ENV_REDDIT_CLIENT_SECRET)?,
        custom: BTreeMap::new(),
    };

    let oidc = parse_optional_oidc(vars, environment)?;
    let mastodon = parse_optional_mastodon(vars)?;
    let reddit = parse_optional_reddit(vars, environment, &credentials)?;

    let config = AppConfig {
        app: AppMetadata::new(environment),
        database,
        server,
        storage,
        logging: LoggingConfig {
            level: log_level,
            format: log_format,
        },
        proxy,
        credentials,
        oidc,
        mastodon,
        reddit,
    };
    config.validate()?;
    Ok(config)
}

fn parse_port(raw: &str) -> ConfigResult<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "server.port",
            env_var: Some(ENV_SERVER_PORT),
            reason: "server port cannot be empty",
        });
    }
    let port: u16 = trimmed.parse().map_err(|_| ConfigError::InvalidValue {
        field: "server.port",
        env_var: Some(ENV_SERVER_PORT),
        reason: "server port must be a valid integer between 1 and 65535",
    })?;
    if port == 0 {
        return Err(ConfigError::InvalidValue {
            field: "server.port",
            env_var: Some(ENV_SERVER_PORT),
            reason: "server port cannot be 0",
        });
    }
    Ok(port)
}

fn parse_u64(raw: &str, field: &'static str, env_var: &'static str) -> ConfigResult<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "numeric setting cannot be empty",
        });
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| ConfigError::InvalidValue {
            field,
            env_var: Some(env_var),
            reason: "value must be a positive unsigned integer",
        })
}

/// Optional credentials treat unset (`None`) or empty (`""`) as unconfigured,
/// while rejecting whitespace-only strings (`"   "`) as invalid values.
fn parse_optional_secret(
    vars: &BTreeMap<String, String>,
    env_var: &'static str,
) -> ConfigResult<Option<SecretString>> {
    match vars.get(env_var) {
        None => Ok(None),
        Some(raw) if raw.is_empty() => Ok(None),
        Some(raw) if raw.trim().is_empty() => Err(ConfigError::InvalidValue {
            field: "credentials",
            env_var: Some(env_var),
            reason: "optional credential cannot be whitespace-only when set",
        }),
        Some(raw) => SecretString::new(raw.trim().to_owned()).map(Some),
    }
}

fn non_empty_var<'a>(vars: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn parse_optional_oidc(
    vars: &BTreeMap<String, String>,
    env: AppEnvironment,
) -> ConfigResult<Option<OidcConfig>> {
    let issuer = non_empty_var(vars, ENV_OIDC_ISSUER_URL);
    let audience = non_empty_var(vars, ENV_OIDC_AUDIENCE);
    let jwks = non_empty_var(vars, ENV_OIDC_JWKS_URL);
    let discovery = non_empty_var(vars, ENV_OIDC_DISCOVERY_URL);

    if issuer.is_none() && audience.is_none() && jwks.is_none() && discovery.is_none() {
        return Ok(None);
    }

    let issuer_url = issuer
        .ok_or(ConfigError::MissingRequired {
            field: "oidc.issuer_url",
            env_var: ENV_OIDC_ISSUER_URL,
            context: "partial OIDC authentication configuration",
        })?
        .to_owned();
    let audience_val = audience
        .ok_or(ConfigError::MissingRequired {
            field: "oidc.audience",
            env_var: ENV_OIDC_AUDIENCE,
            context: "partial OIDC authentication configuration",
        })?
        .to_owned();
    let jwks_url = jwks
        .ok_or(ConfigError::MissingRequired {
            field: "oidc.jwks_url",
            env_var: ENV_OIDC_JWKS_URL,
            context: "partial OIDC authentication configuration",
        })?
        .to_owned();

    let allowed_algorithms = match non_empty_var(vars, ENV_OIDC_ALLOWED_ALGS) {
        Some(raw) => raw
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(OidcSigningAlgorithm::parse)
            .collect::<ConfigResult<Vec<_>>>()?,
        None => vec![OidcSigningAlgorithm::Rs256, OidcSigningAlgorithm::Es256],
    };

    let clock_skew_secs = match non_empty_var(vars, ENV_OIDC_CLOCK_SKEW_SECS) {
        Some(raw) => parse_u64(raw, "oidc.clock_skew_secs", ENV_OIDC_CLOCK_SKEW_SECS)?,
        None => DEFAULT_OIDC_CLOCK_SKEW_SECS,
    };
    let jwks_cache_ttl_secs = match non_empty_var(vars, ENV_OIDC_JWKS_CACHE_TTL_SECS) {
        Some(raw) => parse_u64(
            raw,
            "oidc.jwks_cache_ttl_secs",
            ENV_OIDC_JWKS_CACHE_TTL_SECS,
        )?,
        None => DEFAULT_JWKS_CACHE_TTL_SECS,
    };
    let jwks_max_keys = match non_empty_var(vars, ENV_OIDC_JWKS_MAX_KEYS) {
        Some(raw) => usize::try_from(parse_u64(
            raw,
            "oidc.jwks_max_keys",
            ENV_OIDC_JWKS_MAX_KEYS,
        )?)
        .map_err(|_| ConfigError::InvalidValue {
            field: "oidc.jwks_max_keys",
            env_var: Some(ENV_OIDC_JWKS_MAX_KEYS),
            reason: "value overflows usize",
        })?,
        None => DEFAULT_JWKS_MAX_KEYS,
    };
    let jwks_min_refresh_secs = match non_empty_var(vars, ENV_OIDC_JWKS_MIN_REFRESH_SECS) {
        Some(raw) => parse_u64(
            raw,
            "oidc.jwks_min_refresh_secs",
            ENV_OIDC_JWKS_MIN_REFRESH_SECS,
        )?,
        None => DEFAULT_JWKS_MIN_REFRESH_SECS,
    };

    OidcConfig::try_new(
        OidcConfigSpec {
            issuer_url,
            audience: audience_val,
            jwks_url,
            discovery_url: discovery.map(ToOwned::to_owned),
            allowed_algorithms,
            clock_skew_secs,
            jwks_cache_ttl_secs,
            jwks_max_keys,
            jwks_min_refresh_secs,
        },
        env,
    )
    .map(Some)
}

fn parse_optional_mastodon(
    vars: &BTreeMap<String, String>,
) -> ConfigResult<Option<MastodonConfig>> {
    let default_inst = match non_empty_var(vars, ENV_MASTODON_INSTANCE) {
        Some(raw) => Some(validate_mastodon_instance_host(
            raw,
            "mastodon.default_instance",
            Some(ENV_MASTODON_INSTANCE),
        )?),
        None => None,
    };
    let mut allowed: Vec<String> = match non_empty_var(vars, ENV_MASTODON_ALLOWED_INSTANCES) {
        Some(raw) => {
            let mut list = Vec::new();
            for part in raw.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                let clean = validate_mastodon_instance_host(
                    p,
                    "mastodon.allowed_instances",
                    Some(ENV_MASTODON_ALLOWED_INSTANCES),
                )?;
                if !list.contains(&clean) {
                    list.push(clean);
                }
            }
            list
        }
        None => Vec::new(),
    };

    if default_inst.is_none() && allowed.is_empty() {
        return Ok(None);
    }
    if let Some(ref def) = default_inst {
        if !allowed.contains(def) {
            allowed.push(def.clone());
        }
    }
    Ok(Some(MastodonConfig {
        default_instance: default_inst,
        allowed_instances: allowed,
    }))
}

fn parse_optional_reddit(
    vars: &BTreeMap<String, String>,
    env: AppEnvironment,
    creds: &ConnectorCredentials,
) -> ConfigResult<Option<RedditConfig>> {
    let raw_enabled = non_empty_var(vars, ENV_REDDIT_ENABLED);
    let raw_ua = non_empty_var(vars, ENV_REDDIT_USER_AGENT);
    let raw_redir = non_empty_var(vars, ENV_REDDIT_REDIRECT_URI);

    if raw_enabled.is_none()
        && raw_ua.is_none()
        && raw_redir.is_none()
        && creds.reddit_client_id.is_none()
        && creds.reddit_client_secret.is_none()
    {
        return Ok(None);
    }

    let enabled = match raw_enabled {
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: "reddit.enabled",
                    env_var: Some(ENV_REDDIT_ENABLED),
                    reason: "must be true or false",
                });
            }
        },
        None => false,
    };

    let redirect_uri = match raw_redir {
        Some(r) => Some(validate_reddit_redirect_uri(r, env.is_production())?),
        None => None,
    };

    let cfg = RedditConfig {
        enabled,
        user_agent: raw_ua.unwrap_or("").to_owned(),
        redirect_uri,
    };
    cfg.validate(env.is_production())?;
    Ok(Some(cfg))
}
