//! Typed CLI API client configuration parsed from `ANVIKSHA_*` variables.
//!
//! Enforces HTTPS for remote and production endpoints, allows localhost HTTP only in
//! explicit development mode, and keeps all configuration summaries free of secrets.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use anviksha_config::AppEnvironment;
use http::Uri;

use crate::error::{CliError, CliResult};

pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

/// Validated REST API client configuration for `anviksha-cli`.
#[derive(Clone, PartialEq, Eq)]
pub struct CliApiConfig {
    environment: AppEnvironment,
    api_base_url: Option<String>,
    allow_insecure_localhost_http: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for CliApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliApiConfig")
            .field("environment", &self.environment)
            .field("api_base_url", &self.api_base_url)
            .field(
                "allow_insecure_localhost_http",
                &self.allow_insecure_localhost_http,
            )
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// Construction input for [`CliApiConfig::try_new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliApiConfigSpec {
    pub environment: AppEnvironment,
    pub api_base_url: Option<String>,
    pub allow_insecure_localhost_http: bool,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub max_response_bytes: usize,
}

impl Default for CliApiConfigSpec {
    fn default() -> Self {
        Self {
            environment: AppEnvironment::Development,
            api_base_url: None,
            allow_insecure_localhost_http: false,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl CliApiConfig {
    /// Validates and builds a [`CliApiConfig`].
    pub fn try_new(spec: CliApiConfigSpec) -> CliResult<Self> {
        if spec.allow_insecure_localhost_http && spec.environment != AppEnvironment::Development {
            return Err(CliError::ConfigFailure(
                "ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP is prohibited outside development environment"
                    .to_owned(),
            ));
        }

        if spec.connect_timeout_secs == 0 || spec.connect_timeout_secs > 60 {
            return Err(CliError::ConfigFailure(
                "ANVIKSHA_API_CONNECT_TIMEOUT_SECS must be between 1 and 60".to_owned(),
            ));
        }

        if spec.request_timeout_secs == 0
            || spec.request_timeout_secs > 300
            || spec.request_timeout_secs < spec.connect_timeout_secs
        {
            return Err(CliError::ConfigFailure(
                "ANVIKSHA_API_REQUEST_TIMEOUT_SECS must be between connect_timeout and 300 seconds"
                    .to_owned(),
            ));
        }

        if spec.max_response_bytes < 1024 || spec.max_response_bytes > 16 * 1024 * 1024 {
            return Err(CliError::ConfigFailure(
                "ANVIKSHA_API_MAX_RESPONSE_BYTES must be between 1024 and 16777216 bytes"
                    .to_owned(),
            ));
        }

        let api_base_url = match spec.api_base_url {
            Some(raw) if !raw.trim().is_empty() => Some(validate_endpoint_url(
                "ANVIKSHA_API_URL",
                &raw,
                spec.environment,
                spec.allow_insecure_localhost_http,
            )?),
            _ => None,
        };

        Ok(Self {
            environment: spec.environment,
            api_base_url,
            allow_insecure_localhost_http: spec.allow_insecure_localhost_http,
            connect_timeout: Duration::from_secs(spec.connect_timeout_secs),
            request_timeout: Duration::from_secs(spec.request_timeout_secs),
            max_response_bytes: spec.max_response_bytes,
        })
    }

    /// Parses CLI client settings cleanly from an arbitrary `ANVIKSHA_*` map (test-safe).
    pub fn from_env_map(map: &BTreeMap<String, String>) -> CliResult<Self> {
        let environment = match map.get("ANVIKSHA_ENV") {
            Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "development" | "dev" => AppEnvironment::Development,
                "staging" => AppEnvironment::Staging,
                "production" | "prod" => AppEnvironment::Production,
                _ => {
                    return Err(CliError::ConfigFailure(
                        "ANVIKSHA_ENV must be development, staging, or production".to_owned(),
                    ));
                }
            },
            None => AppEnvironment::Development,
        };

        let allow_insecure_localhost_http = match map.get("ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP")
        {
            Some(v) => parse_bool_strict("ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP", v)?,
            None => false,
        };

        let connect_timeout_secs = match map.get("ANVIKSHA_API_CONNECT_TIMEOUT_SECS") {
            Some(v) => v.trim().parse::<u64>().map_err(|_| {
                CliError::ConfigFailure(
                    "ANVIKSHA_API_CONNECT_TIMEOUT_SECS must be an integer".to_owned(),
                )
            })?,
            None => DEFAULT_CONNECT_TIMEOUT_SECS,
        };

        let request_timeout_secs = match map.get("ANVIKSHA_API_REQUEST_TIMEOUT_SECS") {
            Some(v) => v.trim().parse::<u64>().map_err(|_| {
                CliError::ConfigFailure(
                    "ANVIKSHA_API_REQUEST_TIMEOUT_SECS must be an integer".to_owned(),
                )
            })?,
            None => DEFAULT_REQUEST_TIMEOUT_SECS,
        };

        let max_response_bytes = match map.get("ANVIKSHA_API_MAX_RESPONSE_BYTES") {
            Some(v) => v.trim().parse::<usize>().map_err(|_| {
                CliError::ConfigFailure(
                    "ANVIKSHA_API_MAX_RESPONSE_BYTES must be an integer".to_owned(),
                )
            })?,
            None => DEFAULT_MAX_RESPONSE_BYTES,
        };

        Self::try_new(CliApiConfigSpec {
            environment,
            api_base_url: map.get("ANVIKSHA_API_URL").cloned(),
            allow_insecure_localhost_http,
            connect_timeout_secs,
            request_timeout_secs,
            max_response_bytes,
        })
    }

    /// Loads CLI client settings from OS process environment variables.
    pub fn from_process_env() -> CliResult<Self> {
        let map: BTreeMap<String, String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("ANVIKSHA_"))
            .collect();
        Self::from_env_map(&map)
    }

    pub const fn environment(&self) -> AppEnvironment {
        self.environment
    }

    pub fn api_base_url(&self) -> Option<&str> {
        self.api_base_url.as_deref()
    }

    pub const fn allow_insecure_localhost_http(&self) -> bool {
        self.allow_insecure_localhost_http
    }

    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub fn redacted_summary(&self) -> String {
        format!(
            "env={}, api_url={}, connect={}s, request={}s",
            self.environment.as_str(),
            self.api_base_url.as_deref().unwrap_or("UNSET"),
            self.connect_timeout.as_secs(),
            self.request_timeout.as_secs(),
        )
    }
}

/// Validates an external/remote API base URL.
///
/// Rejects userinfo (`user:pass@`), fragments, queries, non-HTTP schemes,
/// and enforces HTTPS everywhere except explicit development localhost URLs.
pub fn validate_endpoint_url(
    field_name: &'static str,
    raw: &str,
    env: AppEnvironment,
    allow_insecure_localhost_http: bool,
) -> CliResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_whitespace) {
        return Err(CliError::ConfigFailure(format!(
            "{field_name} must be a compact non-empty URL"
        )));
    }

    if trimmed.contains('#') || trimmed.contains('?') {
        return Err(CliError::ConfigFailure(format!(
            "{field_name} must not contain query parameters or URL fragments"
        )));
    }

    let uri: Uri = trimmed.parse().map_err(|_| {
        CliError::ConfigFailure(format!("{field_name} is not a syntactically valid URL"))
    })?;

    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| CliError::ConfigFailure(format!("{field_name} is missing URL scheme")))?;

    let authority = uri
        .authority()
        .ok_or_else(|| CliError::ConfigFailure(format!("{field_name} must include host")))?;

    if authority.as_str().contains('@') {
        return Err(CliError::ConfigFailure(format!(
            "{field_name} must not embed credentials in URL"
        )));
    }

    let host = uri.host().unwrap_or_default().to_ascii_lowercase();
    if host.is_empty() {
        return Err(CliError::ConfigFailure(format!(
            "{field_name} must include a non-empty host"
        )));
    }

    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");

    match scheme.as_str() {
        "https" => Ok(trimmed.to_owned()),
        "http" => {
            if env == AppEnvironment::Development && allow_insecure_localhost_http && is_loopback {
                Ok(trimmed.to_owned())
            } else {
                Err(CliError::ConfigFailure(format!(
                    "{field_name} requires https:// (http:// is allowed only for localhost in development with ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP=true)"
                )))
            }
        }
        _ => Err(CliError::ConfigFailure(format!(
            "{field_name} uses unsupported URL scheme; only https:// (or dev localhost http://) is permitted"
        ))),
    }
}

fn parse_bool_strict(field: &'static str, raw: &str) -> CliResult<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(CliError::ConfigFailure(format!(
            "{field} must be true/false or 1/0"
        ))),
    }
}
