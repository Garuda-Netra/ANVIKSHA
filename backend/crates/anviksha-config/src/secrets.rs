//! Secret handling primitives that prevent accidental exposure in logs and Debug output.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{ConfigError, ConfigResult};

/// Wrapper around sensitive credential material.
///
/// - `Debug` always prints `SecretString([REDACTED])`.
/// - `Display` is intentionally not implemented to prevent accidental formatting.
/// - Access to the raw string is explicit via [`SecretString::expose_secret`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a non-empty secret value.
    pub fn new(raw: impl Into<String>) -> ConfigResult<Self> {
        let value = raw.into();
        if value.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "secret",
                env_var: None,
                reason: "secret value cannot be empty or whitespace",
            });
        }
        Ok(Self(value))
    }

    /// Narrowly scoped accessor for authorized runtime consumers.
    ///
    /// Callers must never log, print, or serialize the returned slice in plaintext.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Optional credentials for external OSINT and threat-intelligence connectors.
///
/// Missing credentials are expected and valid; connectors without credentials
/// will report `UNAVAILABLE` at runtime rather than fabricating data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectorCredentials {
    pub github_token: Option<SecretString>,
    pub youtube_api_key: Option<SecretString>,
    pub shodan_api_key: Option<SecretString>,
    pub censys_api_id: Option<SecretString>,
    pub censys_api_secret: Option<SecretString>,
    pub virustotal_api_key: Option<SecretString>,
    pub hibp_api_key: Option<SecretString>,
    pub nvd_api_key: Option<SecretString>,
    pub mastodon_access_token: Option<SecretString>,
    pub reddit_client_id: Option<SecretString>,
    pub reddit_client_secret: Option<SecretString>,
    pub custom: BTreeMap<String, SecretString>,
}

impl ConnectorCredentials {
    /// Returns the names of connectors that currently have credentials configured.
    ///
    /// Safe for diagnostics and summaries; never exposes secret values.
    pub fn configured_connectors(&self) -> Vec<String> {
        let mut names = Vec::new();
        if self.github_token.is_some() {
            names.push("github".to_owned());
        }
        if self.youtube_api_key.is_some() {
            names.push("youtube".to_owned());
        }
        if self.shodan_api_key.is_some() {
            names.push("shodan".to_owned());
        }
        if self.censys_api_id.is_some() && self.censys_api_secret.is_some() {
            names.push("censys".to_owned());
        }
        if self.virustotal_api_key.is_some() {
            names.push("virustotal".to_owned());
        }
        if self.hibp_api_key.is_some() {
            names.push("hibp".to_owned());
        }
        if self.nvd_api_key.is_some() {
            names.push("nvd".to_owned());
        }
        if self.mastodon_access_token.is_some() {
            names.push("mastodon".to_owned());
        }
        if self.reddit_client_id.is_some() && self.reddit_client_secret.is_some() {
            names.push("reddit".to_owned());
        }
        for key in self.custom.keys() {
            names.push(format!("custom:{key}"));
        }
        names
    }

    /// Validates credential pairing invariants (such as Censys and Reddit ID/Secret pairs).
    pub fn validate(&self) -> ConfigResult<()> {
        match (&self.censys_api_id, &self.censys_api_secret) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(ConfigError::ValidationFailed {
                    field: "credentials.censys",
                    reason: "both ANVIKSHA_CENSYS_API_ID and ANVIKSHA_CENSYS_API_SECRET must be set together",
                });
            }
            _ => {}
        }
        match (&self.reddit_client_id, &self.reddit_client_secret) {
            (Some(_), None) | (None, Some(_)) => Err(ConfigError::ValidationFailed {
                field: "credentials.reddit",
                reason: "both ANVIKSHA_REDDIT_CLIENT_ID and ANVIKSHA_REDDIT_CLIENT_SECRET must be set together",
            }),
            _ => Ok(()),
        }
    }
}
