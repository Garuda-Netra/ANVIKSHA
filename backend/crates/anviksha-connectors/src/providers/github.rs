//! GitHub public REST API connector (optional personal access token).

use std::sync::RwLock;

use anviksha_config::{ProxyConfig, SecretString};
use anviksha_core::{
    ConfidenceAssessment, ConfidenceLevel, DataOrigin, FindingStatus, FindingType, SeverityLevel,
    SourceId, SourceLocator, SourceReference, SourceTimestamp, Timestamp,
    TimestampUnavailableReason, TimezoneInfo,
};
use async_trait::async_trait;
use serde::Deserialize;

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::reliability::{HttpOutcome, HttpRequestConfig, ResilientHttpClient};
use crate::result::{ConnectorSearchOutcome, NormalizedPayload, NormalizedResult, ProfileSummary};
use crate::status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
use crate::traits::{Connector, ConnectorExecutionContext};

pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Deserialize)]
struct GitHubUserDto {
    login: Option<String>,
    id: Option<u64>,
    name: Option<String>,
    html_url: Option<String>,
    bio: Option<String>,
    followers: Option<u64>,
    following: Option<u64>,
    public_repos: Option<u64>,
    created_at: Option<String>,
}

/// Connector for GitHub's public REST API (`/users/{username}`).
///
/// Starts in `LIMITED` status (never `ACTIVE` solely from config) and updates to
/// `ACTIVE` only after a successful authenticated `health_check()` or stays `LIMITED`
/// under unauthenticated rate caps.
pub struct GitHubConnector {
    metadata: ConnectorMetadata,
    base_url: String,
    token: Option<SecretString>,
    http: ResilientHttpClient,
    status: RwLock<ConnectorStatus>,
}

impl GitHubConnector {
    pub fn new(
        base_url: impl Into<String>,
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        token: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        let id = SourceId::new("github-public").map_err(|_| ConnectorError::InvalidInput {
            field: "source_id",
            reason: "failed constructing static connector id",
        })?;
        let base = base_url.into().trim().trim_end_matches('/').to_owned();
        validate_base_url(&id, &base)?;

        let http = ResilientHttpClient::new(&id, http_config, proxy)?;
        let metadata = ConnectorMetadata {
            id,
            name: "GitHub Public API",
            description: "Queries public GitHub user profile metadata via REST API v3",
            provider_id: "github",
            version: "0.1.0",
            requires_credentials: false,
            capabilities: vec![
                ConnectorCapability {
                    input_kind: SearchInputKind::Username,
                    finding_types: vec![FindingType::Profile, FindingType::UsernameMatch],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public GitHub user profile lookup by handle",
                },
                ConnectorCapability {
                    input_kind: SearchInputKind::ProfileUrl,
                    finding_types: vec![FindingType::Profile],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public GitHub profile lookup from github.com/<username> URL",
                },
            ],
        };

        Ok(Self {
            metadata,
            base_url: base,
            token,
            http,
            status: RwLock::new(ConnectorStatus::Limited),
        })
    }

    pub fn set_unavailable(&self) {
        if let Ok(mut guard) = self.status.write() {
            *guard = ConnectorStatus::Unavailable;
        }
    }

    fn auth_headers(&self) -> Vec<(&'static str, String)> {
        let mut h = vec![
            ("Accept", "application/vnd.github+json".to_owned()),
            ("X-GitHub-Api-Version", "2022-11-28".to_owned()),
        ];
        if let Some(ref tok) = self.token {
            h.push(("Authorization", format!("Bearer {}", tok.expose_secret())));
        }
        h
    }
}

#[async_trait]
impl Connector for GitHubConnector {
    fn metadata(&self) -> &ConnectorMetadata {
        &self.metadata
    }

    fn status(&self) -> ConnectorStatus {
        self.status
            .read()
            .map(|g| *g)
            .unwrap_or(ConnectorStatus::Unavailable)
    }

    fn validate_config(&self) -> ConnectorResult<()> {
        validate_base_url(&self.metadata.id, &self.base_url)
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;
        let url = format!("{}/rate_limit", self.base_url);
        let owned_headers = self.auth_headers();
        let header_refs: Vec<(&str, &str)> = owned_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let (new_status, detail) = match self
            .http
            .get(&self.metadata.id, &url, &header_refs, None)
            .await
        {
            Ok(HttpOutcome::Success { .. }) => {
                if self.token.is_some() {
                    (
                        ConnectorStatus::Active,
                        "GitHub API authenticated rate_limit verified".to_owned(),
                    )
                } else {
                    (
                        ConnectorStatus::Limited,
                        "GitHub public API reachable (unauthenticated rate limits apply)"
                            .to_owned(),
                    )
                }
            }
            Ok(HttpOutcome::Restricted { reason, .. }) => {
                (ConnectorStatus::Unavailable, reason.to_owned())
            }
            Ok(HttpOutcome::NotFound) => (
                ConnectorStatus::Unavailable,
                "GitHub rate_limit endpoint returned 404".to_owned(),
            ),
            Err(_) => (
                ConnectorStatus::Unavailable,
                "GitHub API endpoint unreachable or timed out".to_owned(),
            ),
        };

        if let Ok(mut guard) = self.status.write() {
            *guard = new_status;
        }

        Ok(HealthCheckResult {
            connector_id: self.metadata.id.clone(),
            status: new_status,
            detail,
            checked_at,
        })
    }

    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome> {
        if !self.status().can_execute() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "connector is currently unavailable",
            });
        }

        let username = match input {
            SearchInput::Username { raw, .. } => validate_github_login(&self.metadata.id, raw)?,
            SearchInput::ProfileUrl(url) => extract_github_username(&self.metadata.id, url)?,
            _ => {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: input.kind(),
                })
            }
        };

        let request_url = format!("{}/users/{username}", self.base_url);
        let owned_headers = self.auth_headers();
        let header_refs: Vec<(&str, &str)> = owned_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let outcome = self
            .http
            .get(
                &self.metadata.id,
                &request_url,
                &header_refs,
                ctx.cancel.as_ref(),
            )
            .await?;

        let source_locator =
            SourceLocator::url(format!("https://github.com/{username}")).map_err(|_| {
                ConnectorError::InvalidInput {
                    field: "username",
                    reason: "cannot build valid GitHub profile URL",
                }
            })?;
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            source_locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid source reference",
        })?;

        let result = match outcome {
            HttpOutcome::NotFound => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::Profile,
                status: FindingStatus::NotFound,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "GitHub API returned 404 Not Found for username",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Informational,
                source,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::NotExposedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Absent {
                    query_target: username,
                },
            },
            HttpOutcome::Restricted { reason, .. } => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::Profile,
                status: FindingStatus::Restricted,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Provider restricted request (invalid token or rate limit)",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Informational,
                source,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::RestrictedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Restricted {
                    reason: reason.to_owned(),
                    required_authorization: Some("Valid GitHub API Token".to_owned()),
                },
            },
            HttpOutcome::Success { body, .. } => {
                let dto: GitHubUserDto = serde_json::from_slice(&body).map_err(|_| {
                    ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed JSON returned by GitHub API",
                    }
                })?;

                let account_created_at = match dto.created_at.as_deref() {
                    Some(raw_ts) => match Timestamp::parse_utc_rfc3339(raw_ts) {
                        Ok(ts) => SourceTimestamp::available(ts, TimezoneInfo::Utc, Some(raw_ts))
                            .unwrap_or_else(|_| {
                                SourceTimestamp::unavailable(
                                    TimestampUnavailableReason::UnparseableOriginalFormat,
                                )
                            }),
                        Err(_) => SourceTimestamp::unavailable(
                            TimestampUnavailableReason::UnparseableOriginalFormat,
                        ),
                    },
                    None => {
                        SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                    }
                };

                let profile_url = dto
                    .html_url
                    .as_deref()
                    .and_then(|u| SourceLocator::url(u).ok());

                let profile = ProfileSummary {
                    display_name: dto.name,
                    handle: dto.login,
                    profile_url,
                    account_id: dto.id.map(|v| v.to_string()),
                    bio: dto.bio,
                    followers_count: dto.followers,
                    following_count: dto.following,
                    public_items_count: dto.public_repos,
                    account_created_at: account_created_at.clone(),
                };

                NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::Profile,
                    status: FindingStatus::Observed,
                    confidence: ConfidenceAssessment::new(
                        ConfidenceLevel::High,
                        "Observed directly from GitHub public REST API user object",
                    )
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "invalid confidence",
                    })?,
                    severity: SeverityLevel::Informational,
                    source,
                    collected_at: ctx.collected_at,
                    source_timestamp: account_created_at,
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::Profile(profile),
                }
            }
        };

        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec![
                "Queried GitHub public user endpoint without guessing missing fields.".to_owned(),
            ],
        })
    }
}

fn validate_base_url(id: &SourceId, base: &str) -> ConnectorResult<()> {
    let parsed = reqwest::Url::parse(base).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: id.clone(),
        reason: "invalid GitHub API base URL",
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "GitHub API base URL must use http:// or https://",
        });
    }
    Ok(())
}

fn validate_github_login(id: &SourceId, raw: &str) -> ConnectorResult<String> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 39
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid {
        return Err(ConnectorError::InvalidInput {
            field: "username",
            reason: "invalid GitHub username format",
        });
    }
    let _ = id;
    Ok(trimmed.to_owned())
}

fn extract_github_username(id: &SourceId, raw_url: &str) -> ConnectorResult<String> {
    let parsed = reqwest::Url::parse(raw_url).map_err(|_| ConnectorError::InvalidInput {
        field: "profile_url",
        reason: "invalid profile URL",
    })?;
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return Err(ConnectorError::UnsupportedInput {
            connector_id: id.clone(),
            input_kind: SearchInputKind::ProfileUrl,
        });
    }
    let mut segs = parsed
        .path_segments()
        .ok_or(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "profile URL missing username path",
        })?
        .filter(|s| !s.is_empty());
    let first = segs.next().ok_or(ConnectorError::InvalidInput {
        field: "profile_url",
        reason: "GitHub profile URL missing username segment",
    })?;
    if segs.next().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "GitHub profile URL must point to a root user path",
        });
    }
    validate_github_login(id, first)
}
