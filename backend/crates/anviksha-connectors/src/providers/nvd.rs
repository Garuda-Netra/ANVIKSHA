//! NIST NVD API v2 CVE vulnerability intelligence connector.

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
use crate::result::{
    ConnectorSearchOutcome, InfrastructureSummary, NormalizedPayload, NormalizedResult,
};
use crate::status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
use crate::traits::{Connector, ConnectorExecutionContext};

pub const DEFAULT_NVD_API_BASE: &str = "https://services.nvd.nist.gov";

#[derive(Debug, Deserialize)]
struct NvdResponseDto {
    #[serde(default)]
    vulnerabilities: Vec<NvdVulnerabilityWrapperDto>,
}

#[derive(Debug, Deserialize)]
struct NvdVulnerabilityWrapperDto {
    cve: NvdCveDto,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCveDto {
    id: String,
    published: Option<String>,
    last_modified: Option<String>,
    #[serde(default)]
    descriptions: Vec<NvdLangTextDto>,
    metrics: Option<NvdMetricsDto>,
    #[serde(default)]
    references: Vec<NvdReferenceDto>,
}

#[derive(Debug, Deserialize)]
struct NvdLangTextDto {
    lang: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdMetricsDto {
    #[serde(default)]
    cvss_metric_v31: Vec<NvdCvssEntryDto>,
    #[serde(default)]
    cvss_metric_v30: Vec<NvdCvssEntryDto>,
    #[serde(default)]
    cvss_metric_v2: Vec<NvdCvssEntryDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssEntryDto {
    cvss_data: Option<NvdCvssDataDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssDataDto {
    base_score: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct NvdReferenceDto {
    url: String,
}

/// Connector for NIST NVD CVE API v2.0 (`/rest/json/cves/2.0`).
pub struct NvdConnector {
    metadata: ConnectorMetadata,
    base_url: String,
    api_key: Option<SecretString>,
    require_api_key: bool,
    http: ResilientHttpClient,
    status: RwLock<ConnectorStatus>,
}

impl NvdConnector {
    pub fn new(
        base_url: impl Into<String>,
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        api_key: Option<SecretString>,
        require_api_key: bool,
    ) -> ConnectorResult<Self> {
        let id = SourceId::new("nvd-cve").map_err(|_| ConnectorError::InvalidInput {
            field: "source_id",
            reason: "failed constructing static connector id",
        })?;
        let base = base_url.into().trim().trim_end_matches('/').to_owned();
        validate_base_url(&id, &base)?;

        let http = ResilientHttpClient::new(&id, http_config, proxy)?;
        let initial_status = if require_api_key && api_key.is_none() {
            ConnectorStatus::ApiRequired
        } else {
            ConnectorStatus::Limited
        };

        let metadata = ConnectorMetadata {
            id,
            name: "NIST NVD CVE API v2",
            description: "Queries public CVE vulnerability metadata from NIST NVD API v2.0",
            provider_id: "nist-nvd",
            version: "0.1.0",
            requires_credentials: require_api_key,
            capabilities: vec![ConnectorCapability {
                input_kind: SearchInputKind::CveId,
                finding_types: vec![FindingType::VulnerabilityMatch],
                data_origin: DataOrigin::PublicRegistry,
                summary: "Looks up CVE severity, timestamps, and references by CVE ID",
            }],
        };

        Ok(Self {
            metadata,
            base_url: base,
            api_key,
            require_api_key,
            http,
            status: RwLock::new(initial_status),
        })
    }

    fn auth_headers(&self) -> Vec<(&'static str, &str)> {
        match &self.api_key {
            Some(k) => vec![("apiKey", k.expose_secret())],
            None => Vec::new(),
        }
    }
}

#[async_trait]
impl Connector for NvdConnector {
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
        validate_base_url(&self.metadata.id, &self.base_url)?;
        if self.require_api_key && self.api_key.is_none() {
            return Err(ConnectorError::MissingCredential {
                connector_id: self.metadata.id.clone(),
                provider: "NIST NVD (ANVIKSHA_NVD_API_KEY)",
            });
        }
        Ok(())
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;

        if self.require_api_key && self.api_key.is_none() {
            return Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::ApiRequired,
                detail: "NVD API key required by connector policy".to_owned(),
                checked_at,
            });
        }

        let url = format!("{}/rest/json/cves/2.0?resultsPerPage=1", self.base_url);
        let headers = self.auth_headers();
        let (new_status, detail) =
            match self.http.get(&self.metadata.id, &url, &headers, None).await {
                Ok(HttpOutcome::Success { .. }) => {
                    if self.api_key.is_some() {
                        (
                            ConnectorStatus::Active,
                            "NVD API v2 reachable with configured API key".to_owned(),
                        )
                    } else {
                        (
                            ConnectorStatus::Limited,
                            "NVD API v2 reachable (public unauthenticated rate limits apply)"
                                .to_owned(),
                        )
                    }
                }
                Ok(HttpOutcome::Restricted { reason, .. }) => {
                    (ConnectorStatus::Unavailable, reason.to_owned())
                }
                Ok(HttpOutcome::NotFound) => (
                    ConnectorStatus::Unavailable,
                    "NVD endpoint returned 404".to_owned(),
                ),
                Err(_) => (
                    ConnectorStatus::Unavailable,
                    "NVD endpoint unreachable or timed out".to_owned(),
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
        if self.status() == ConnectorStatus::ApiRequired {
            return Err(ConnectorError::MissingCredential {
                connector_id: self.metadata.id.clone(),
                provider: "NIST NVD (ANVIKSHA_NVD_API_KEY)",
            });
        }
        if !self.status().can_execute() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "connector is currently unavailable",
            });
        }

        let cve_id = match input {
            SearchInput::CveId(cve) => cve,
            _ => {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: input.kind(),
                })
            }
        };

        let url = format!("{}/rest/json/cves/2.0?cveId={cve_id}", self.base_url);
        let headers = self.auth_headers();
        let outcome = self
            .http
            .get(&self.metadata.id, &url, &headers, ctx.cancel.as_ref())
            .await?;

        let locator = SourceLocator::url(format!("https://nvd.nist.gov/vuln/detail/{cve_id}"))
            .map_err(|_| ConnectorError::InvalidInput {
                field: "cve_id",
                reason: "invalid NVD detail URL",
            })?;
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            locator,
            DataOrigin::PublicRegistry,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid source reference",
        })?;

        let result = match outcome {
            HttpOutcome::NotFound => {
                build_absent(&self.metadata.id, source, ctx.collected_at, cve_id)?
            }
            HttpOutcome::Restricted { reason, .. } => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::VulnerabilityMatch,
                status: FindingStatus::Restricted,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "NVD API rejected credentials or access",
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
                    required_authorization: Some("Valid NIST NVD API Key".to_owned()),
                },
            },
            HttpOutcome::Success { body, .. } => {
                let dto: NvdResponseDto = serde_json::from_slice(&body).map_err(|_| {
                    ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed JSON returned by NVD API",
                    }
                })?;

                match dto.vulnerabilities.into_iter().next() {
                    None => build_absent(&self.metadata.id, source, ctx.collected_at, cve_id)?,
                    Some(wrapper) => {
                        let cve = wrapper.cve;
                        let description = cve
                            .descriptions
                            .iter()
                            .find(|d| d.lang == "en")
                            .or_else(|| cve.descriptions.first())
                            .map(|d| d.value.clone());

                        let score_f64 = extract_best_cvss_score(cve.metrics.as_ref());
                        let score_tenths = score_f64.map(|s| (s * 10.0).round() as u16);
                        let severity = severity_from_cvss(score_f64);

                        let published_at = parse_nvd_source_ts(cve.published.as_deref());
                        let last_modified_at = parse_nvd_source_ts(cve.last_modified.as_deref());

                        let references = cve
                            .references
                            .into_iter()
                            .filter_map(|r| SourceLocator::url(r.url).ok())
                            .collect();

                        let summary = InfrastructureSummary {
                            target: cve_id.clone(),
                            cve_id: Some(cve.id),
                            cvss_base_score_tenths: score_tenths,
                            description,
                            published_at: published_at.clone(),
                            last_modified_at,
                            references,
                        };

                        NormalizedResult {
                            connector_id: self.metadata.id.clone(),
                            finding_type: FindingType::VulnerabilityMatch,
                            status: FindingStatus::Verified,
                            confidence: ConfidenceAssessment::new(
                                ConfidenceLevel::High,
                                "Retrieved directly from official NIST NVD CVE 2.0 record",
                            )
                            .map_err(|_| {
                                ConnectorError::InvalidConfiguration {
                                    connector_id: self.metadata.id.clone(),
                                    reason: "invalid confidence",
                                }
                            })?,
                            severity,
                            source,
                            collected_at: ctx.collected_at,
                            source_timestamp: published_at,
                            evidence_id: None,
                            evidence_sha256: None,
                            payload: NormalizedPayload::Infrastructure(summary),
                        }
                    }
                }
            }
        };

        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec!["Queried NVD CVE 2.0 endpoint.".to_owned()],
        })
    }
}

fn build_absent(
    connector_id: &SourceId,
    source: SourceReference,
    collected_at: Timestamp,
    cve_id: &str,
) -> ConnectorResult<NormalizedResult> {
    Ok(NormalizedResult {
        connector_id: connector_id.clone(),
        finding_type: FindingType::VulnerabilityMatch,
        status: FindingStatus::NotFound,
        confidence: ConfidenceAssessment::new(
            ConfidenceLevel::High,
            "NVD CVE 2.0 query succeeded with zero matching CVE entries",
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "invalid confidence",
        })?,
        severity: SeverityLevel::Unknown,
        source,
        collected_at,
        source_timestamp: SourceTimestamp::unavailable(
            TimestampUnavailableReason::NotExposedBySource,
        ),
        evidence_id: None,
        evidence_sha256: None,
        payload: NormalizedPayload::Absent {
            query_target: cve_id.to_owned(),
        },
    })
}

fn validate_base_url(id: &SourceId, base: &str) -> ConnectorResult<()> {
    let parsed = reqwest::Url::parse(base).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: id.clone(),
        reason: "invalid NVD API base URL",
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "NVD API base URL must use http:// or https://",
        });
    }
    Ok(())
}

fn extract_best_cvss_score(metrics: Option<&NvdMetricsDto>) -> Option<f64> {
    let m = metrics?;
    m.cvss_metric_v31
        .first()
        .or_else(|| m.cvss_metric_v30.first())
        .or_else(|| m.cvss_metric_v2.first())
        .and_then(|entry| entry.cvss_data.as_ref())
        .and_then(|data| data.base_score)
}

fn severity_from_cvss(score: Option<f64>) -> SeverityLevel {
    match score {
        None => SeverityLevel::Unknown,
        Some(s) if s >= 9.0 => SeverityLevel::Critical,
        Some(s) if s >= 7.0 => SeverityLevel::High,
        Some(s) if s >= 4.0 => SeverityLevel::Medium,
        Some(s) if s > 0.0 => SeverityLevel::Low,
        Some(_) => SeverityLevel::Informational,
    }
}

/// Parses NVD API v2 timestamps (`YYYY-MM-DDTHH:MM:SS.fff` UTC, with or without trailing `Z`).
fn parse_nvd_source_ts(raw: Option<&str>) -> SourceTimestamp {
    let Some(text) = raw else {
        return SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    };
    let trimmed = text.trim();
    let candidate = if trimmed.ends_with('Z') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}Z")
    };
    match Timestamp::parse_utc_rfc3339(&candidate) {
        Ok(ts) => {
            SourceTimestamp::available(ts, TimezoneInfo::Utc, Some(trimmed)).unwrap_or_else(|_| {
                SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
            })
        }
        Err(_) => {
            SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
        }
    }
}
