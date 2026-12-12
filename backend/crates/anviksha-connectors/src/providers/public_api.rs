//! Generic public HTTP/JSON API connector foundation.

use std::sync::RwLock;

use anviksha_config::{ProxyConfig, SecretString};
use anviksha_core::{
    ConfidenceAssessment, ConfidenceLevel, DataOrigin, FindingStatus, FindingType, SeverityLevel,
    SourceId, SourceLocator, SourceReference, SourceTimestamp, Timestamp,
    TimestampUnavailableReason,
};
use async_trait::async_trait;

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::reliability::{HttpOutcome, HttpRequestConfig, ResilientHttpClient};
use crate::result::{
    ConnectorSearchOutcome, InfrastructureSummary, NormalizedPayload, NormalizedResult,
};
use crate::status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
use crate::traits::{Connector, ConnectorExecutionContext};

/// Configuration descriptor for a generic public HTTP/JSON API endpoint.
#[derive(Debug, Clone)]
pub struct PublicApiConfig {
    pub id: SourceId,
    pub name: &'static str,
    pub description: &'static str,
    pub provider_id: &'static str,
    pub base_url: String,
    pub query_path_prefix: String,
    pub supported_input: SearchInputKind,
    pub data_origin: DataOrigin,
    pub api_key_header: Option<&'static str>,
    pub requires_api_key: bool,
}

/// Reusable generic HTTP/JSON public API foundation connector.
///
/// Enforces explicit credential requirements (`API_REQUIRED` when a required key is missing),
/// safe timeouts/retries, and truthful `NOT_FOUND` / `RESTRICTED` / `UNAVAILABLE` mapping.
pub struct PublicJsonApiConnector {
    metadata: ConnectorMetadata,
    cfg: PublicApiConfig,
    api_key: Option<SecretString>,
    http: ResilientHttpClient,
    status: RwLock<ConnectorStatus>,
}

impl PublicJsonApiConnector {
    pub fn new(
        cfg: PublicApiConfig,
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        api_key: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        let parsed = reqwest::Url::parse(&cfg.base_url).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: cfg.id.clone(),
                reason: "invalid base_url for public API connector",
            }
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: cfg.id.clone(),
                reason: "base_url must use http:// or https://",
            });
        }

        let http = ResilientHttpClient::new(&cfg.id, http_config, proxy)?;
        let initial_status = if cfg.requires_api_key && api_key.is_none() {
            ConnectorStatus::ApiRequired
        } else {
            ConnectorStatus::Limited
        };

        let metadata = ConnectorMetadata {
            id: cfg.id.clone(),
            name: cfg.name,
            description: cfg.description,
            provider_id: cfg.provider_id,
            version: "0.1.0",
            requires_credentials: cfg.requires_api_key,
            capabilities: vec![ConnectorCapability {
                input_kind: cfg.supported_input,
                finding_types: vec![FindingType::InfrastructureService],
                data_origin: cfg.data_origin,
                summary: "Generic public HTTP/JSON lookup foundation",
            }],
        };

        Ok(Self {
            metadata,
            cfg,
            api_key,
            http,
            status: RwLock::new(initial_status),
        })
    }

    pub fn set_unavailable(&self) {
        if let Ok(mut guard) = self.status.write() {
            *guard = ConnectorStatus::Unavailable;
        }
    }
}

#[async_trait]
impl Connector for PublicJsonApiConnector {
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
        if self.cfg.requires_api_key && self.api_key.is_none() {
            return Err(ConnectorError::MissingCredential {
                connector_id: self.metadata.id.clone(),
                provider: self.cfg.provider_id,
            });
        }
        Ok(())
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;
        if self.cfg.requires_api_key && self.api_key.is_none() {
            return Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::ApiRequired,
                detail: "required API credential missing".to_owned(),
                checked_at,
            });
        }
        Ok(HealthCheckResult {
            connector_id: self.metadata.id.clone(),
            status: self.status(),
            detail: "configuration valid; live probe deferred to query".to_owned(),
            checked_at,
        })
    }

    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome> {
        if self.status() == ConnectorStatus::ApiRequired {
            return Err(ConnectorError::MissingCredential {
                connector_id: self.metadata.id.clone(),
                provider: self.cfg.provider_id,
            });
        }
        if !self.status().can_execute() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "connector is currently unavailable",
            });
        }
        if input.kind() != self.cfg.supported_input {
            return Err(ConnectorError::UnsupportedInput {
                connector_id: self.metadata.id.clone(),
                input_kind: input.kind(),
            });
        }

        let target_value = match input {
            SearchInput::Domain { normalized, .. } => normalized.clone(),
            SearchInput::IpAddress(ip) => ip.to_string(),
            SearchInput::CveId(cve) => cve.clone(),
            _ => {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: input.kind(),
                })
            }
        };

        let base = self.cfg.base_url.trim_end_matches('/');
        let prefix = self.cfg.query_path_prefix.trim_start_matches('/');
        let url = format!("{base}/{prefix}{target_value}");

        let mut headers = Vec::new();
        if let (Some(header_name), Some(ref key)) = (self.cfg.api_key_header, &self.api_key) {
            headers.push((header_name, key.expose_secret()));
        }

        let outcome = self
            .http
            .get(&self.metadata.id, &url, &headers, ctx.cancel.as_ref())
            .await?;

        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            SourceLocator::url(&url).map_err(|_| ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid target URL",
            })?,
            self.cfg.data_origin,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid source reference",
        })?;

        let result = match outcome {
            HttpOutcome::NotFound => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::InfrastructureService,
                status: FindingStatus::NotFound,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Provider returned 404 Not Found",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Unknown,
                source,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::NotExposedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Absent {
                    query_target: target_value,
                },
            },
            HttpOutcome::Restricted { reason, .. } => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::InfrastructureService,
                status: FindingStatus::Restricted,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Provider restricted access",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Unknown,
                source,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::RestrictedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Restricted {
                    reason: reason.to_owned(),
                    required_authorization: Some(self.cfg.provider_id.to_owned()),
                },
            },
            HttpOutcome::Success { body, .. } => {
                let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
                    ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed JSON returned by endpoint",
                    }
                })?;

                NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::InfrastructureService,
                    status: FindingStatus::Observed,
                    confidence: ConfidenceAssessment::new(
                        ConfidenceLevel::Medium,
                        "Observed valid JSON response from configured public API endpoint",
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
                    payload: NormalizedPayload::Infrastructure(InfrastructureSummary {
                        target: target_value,
                        cve_id: None,
                        cvss_base_score_tenths: None,
                        description: Some(format!(
                            "JSON object received (is_object={})",
                            parsed.is_object()
                        )),
                        published_at: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        last_modified_at: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        references: Vec::new(),
                    }),
                }
            }
        };

        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec!["Executed generic public JSON endpoint request.".to_owned()],
        })
    }
}
