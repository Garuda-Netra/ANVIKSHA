//! Request and response DTOs for `anviksha-api`.
//!
//! Avoids duplicating domain models while masking PII and never trusting client-supplied
//! investigator identities.

use std::fmt;

use serde::{Deserialize, Serialize};

use anviksha_connectors::{DeepSearchCapabilityKind, SearchInput};
use anviksha_core::{
    CaseId, CaseIdentity, CollectionSnapshot, EvidenceCaptureState, EvidenceId, Finding,
    FindingPayload, FindingStatus, InvestigationIdentity, InvestigationMode, SourceId,
    SourceTimestamp,
};
use anviksha_engine::InvestigationOutcome;
use anviksha_reports::{redact_sensitive_text, RedactionPolicy, ReportFormat};

use crate::error::ApiError;

#[derive(Debug, Clone, Serialize)]
pub struct HealthResponseDto {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub database_status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionIdentityResponseDto {
    pub investigator_id: String,
    pub username: String,
    pub role: &'static str,
    pub active: bool,
    pub authorized_case_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCaseRequestDto {
    pub id: String,
    pub case_code: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseResponseDto {
    pub id: String,
    pub case_code: String,
    pub title: String,
    pub lead_investigator_id: String,
    pub status: String,
    pub created_at: String,
}

impl From<&CaseIdentity> for CaseResponseDto {
    fn from(case: &CaseIdentity) -> Self {
        Self {
            id: case.id().as_str().to_owned(),
            case_code: case.case_code().to_owned(),
            title: case.title().to_owned(),
            lead_investigator_id: case.lead_investigator().as_str().to_owned(),
            status: case.status().as_str().to_owned(),
            created_at: case.created_at().to_rfc3339(),
        }
    }
}

/// Request payload to trigger a bounded investigation run.
///
/// `Debug` redacts `input_value` so usernames, emails, phones, and URLs are never logged.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartInvestigationRequestDto {
    pub investigation_id: String,
    pub mode: String,
    pub input_kind: String,
    pub input_value: String,
    pub allowed_connectors: Option<Vec<String>>,
}

impl fmt::Debug for StartInvestigationRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartInvestigationRequestDto")
            .field("investigation_id", &self.investigation_id)
            .field("mode", &self.mode)
            .field("input_kind", &self.input_kind)
            .field("input_value", &"[REDACTED]")
            .field("allowed_connectors", &self.allowed_connectors)
            .finish()
    }
}

impl StartInvestigationRequestDto {
    pub fn parse_mode(&self) -> Result<InvestigationMode, ApiError> {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "normal_search" | "normal" => Ok(InvestigationMode::NormalSearch),
            "deep_search" | "deep" => Ok(InvestigationMode::DeepSearch),
            "advanced_deep_search" | "advanced" => Ok(InvestigationMode::AdvancedDeepSearch),
            _ => Err(ApiError::BadRequest {
                code: "INVALID_INVESTIGATION_MODE",
                message: "mode must be normal_search, deep_search, or advanced_deep_search"
                    .to_owned(),
            }),
        }
    }

    pub fn parse_search_input(&self) -> Result<SearchInput, ApiError> {
        let val = &self.input_value;
        let res = match self.input_kind.trim().to_ascii_lowercase().as_str() {
            "username" => SearchInput::username(val),
            "email" => SearchInput::email(val),
            "phone" | "phone_number" => SearchInput::phone_number(val),
            "profile_url" => SearchInput::profile_url(val),
            "post_url" => SearchInput::post_url(val),
            "domain" => SearchInput::domain(val),
            "ip" | "ip_address" => SearchInput::ip_address(val),
            "cve" | "cve_id" => SearchInput::cve_id(val),
            _ => {
                return Err(ApiError::BadRequest {
                    code: "INVALID_INPUT_KIND",
                    message: "input_kind must be one of username, email, phone_number, profile_url, post_url, domain, ip_address, cve_id".to_owned(),
                });
            }
        };
        res.map_err(|_| ApiError::BadRequest {
            code: "INVALID_SEARCH_INPUT",
            message: "search input value failed domain validation for the specified input_kind"
                .to_owned(),
        })
    }

    pub fn parse_allowed_connectors(&self) -> Result<Option<Vec<SourceId>>, ApiError> {
        match &self.allowed_connectors {
            None => Ok(None),
            Some(ids) => {
                let mut parsed = Vec::with_capacity(ids.len());
                for raw in ids {
                    parsed.push(SourceId::new(raw)?);
                }
                Ok(Some(parsed))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InvestigationResponseDto {
    pub investigation_id: String,
    pub case_id: String,
    pub mode: String,
    pub initiated_by: String,
    pub status: String,
    pub created_at: String,
}

impl From<&InvestigationIdentity> for InvestigationResponseDto {
    fn from(inv: &InvestigationIdentity) -> Self {
        Self {
            investigation_id: inv.id().as_str().to_owned(),
            case_id: inv.case_id().as_str().to_owned(),
            mode: inv.mode().as_str().to_owned(),
            initiated_by: inv.initiated_by().as_str().to_owned(),
            status: inv.status().as_str().to_owned(),
            created_at: inv.created_at().to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectorReportSummaryDto {
    pub connector_id: String,
    pub status_at_dispatch: &'static str,
    pub state: &'static str,
    pub result_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvestigationDetailResponseDto {
    pub investigation: InvestigationResponseDto,
    pub findings: Vec<FindingResponseDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvestigationExecutionResponseDto {
    pub investigation: InvestigationResponseDto,
    pub connector_reports: Vec<ConnectorReportSummaryDto>,
    pub skipped_connectors: Vec<(String, &'static str)>,
    pub findings: Vec<FindingResponseDto>,
}

impl InvestigationExecutionResponseDto {
    fn convert_reports(outcome: &InvestigationOutcome) -> Vec<ConnectorReportSummaryDto> {
        outcome
            .connector_reports
            .iter()
            .map(|r| match &r.state {
                anviksha_engine::ConnectorRunState::Succeeded { result_count } => {
                    ConnectorReportSummaryDto {
                        connector_id: r.connector_id.as_str().to_owned(),
                        status_at_dispatch: r.status_at_dispatch.as_str(),
                        state: "SUCCEEDED",
                        result_count: Some(*result_count),
                    }
                }
                anviksha_engine::ConnectorRunState::Failed { .. } => ConnectorReportSummaryDto {
                    connector_id: r.connector_id.as_str().to_owned(),
                    status_at_dispatch: r.status_at_dispatch.as_str(),
                    state: "FAILED",
                    result_count: None,
                },
                anviksha_engine::ConnectorRunState::TimedOut => ConnectorReportSummaryDto {
                    connector_id: r.connector_id.as_str().to_owned(),
                    status_at_dispatch: r.status_at_dispatch.as_str(),
                    state: "TIMED_OUT",
                    result_count: None,
                },
                anviksha_engine::ConnectorRunState::Cancelled => ConnectorReportSummaryDto {
                    connector_id: r.connector_id.as_str().to_owned(),
                    status_at_dispatch: r.status_at_dispatch.as_str(),
                    state: "CANCELLED",
                    result_count: None,
                },
            })
            .collect()
    }
}

impl From<&InvestigationOutcome> for InvestigationExecutionResponseDto {
    fn from(outcome: &InvestigationOutcome) -> Self {
        let connector_reports = Self::convert_reports(outcome);

        let skipped_connectors = outcome
            .skipped_connectors
            .iter()
            .map(|(id, st)| (id.as_str().to_owned(), st.as_str()))
            .collect();

        let findings = outcome
            .findings
            .iter()
            .map(FindingResponseDto::from)
            .collect();

        Self {
            investigation: InvestigationResponseDto::from(&outcome.investigation),
            connector_reports,
            skipped_connectors,
            findings,
        }
    }
}

/// Request payload to trigger an explicit capability-checked Deep Search run.
///
/// `Debug` redacts `input_value` and snapshots so handles, URLs, and case evidence are never logged.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartDeepInvestigationRequestDto {
    pub investigation_id: String,
    pub capability: String,
    pub input_kind: String,
    pub input_value: String,
    #[serde(default)]
    pub allow_media_download: bool,
    pub allowed_connectors: Option<Vec<String>>,
    #[serde(default)]
    pub prior_snapshot: Option<CollectionSnapshot>,
    #[serde(default)]
    pub comparison_snapshot: Option<CollectionSnapshot>,
}

impl fmt::Debug for StartDeepInvestigationRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartDeepInvestigationRequestDto")
            .field("investigation_id", &self.investigation_id)
            .field("capability", &self.capability)
            .field("input_kind", &self.input_kind)
            .field("input_value", &"[REDACTED]")
            .field("allow_media_download", &self.allow_media_download)
            .field("allowed_connectors", &self.allowed_connectors)
            .field("has_prior_snapshot", &self.prior_snapshot.is_some())
            .field(
                "has_comparison_snapshot",
                &self.comparison_snapshot.is_some(),
            )
            .finish()
    }
}

impl StartDeepInvestigationRequestDto {
    pub fn parse_capability(&self) -> Result<DeepSearchCapabilityKind, ApiError> {
        match self.capability.trim().to_ascii_lowercase().as_str() {
            "public_post_discovery" | "posts" => Ok(DeepSearchCapabilityKind::PublicPostDiscovery),
            "public_comment_collection" | "comments" => {
                Ok(DeepSearchCapabilityKind::PublicCommentCollection)
            }
            "public_engagement_collection" | "engagement" => {
                Ok(DeepSearchCapabilityKind::PublicEngagementCollection)
            }
            "public_media_references" | "media" => {
                Ok(DeepSearchCapabilityKind::PublicMediaReferences)
            }
            "historical_snapshots" | "historical" => {
                Ok(DeepSearchCapabilityKind::HistoricalSnapshots)
            }
            "content_revision_comparison" | "revisions" => {
                Ok(DeepSearchCapabilityKind::ContentRevisionComparison)
            }
            _ => Err(ApiError::BadRequest {
                code: "INVALID_DEEP_CAPABILITY",
                message: "capability must be one of public_post_discovery, public_comment_collection, public_engagement_collection, public_media_references, historical_snapshots, content_revision_comparison".to_owned(),
            }),
        }
    }

    pub fn parse_search_input(&self, case_id: &CaseId) -> Result<SearchInput, ApiError> {
        let val = &self.input_value;
        let res = match self.input_kind.trim().to_ascii_lowercase().as_str() {
            "username" => SearchInput::username(val),
            "profile_url" => SearchInput::profile_url(val),
            "post_url" => SearchInput::post_url(val),
            "evidence_reference" => {
                let ev_id = EvidenceId::new(val)?;
                return Ok(SearchInput::evidence_reference(
                    ev_id,
                    Some(case_id.clone()),
                ));
            }
            _ => {
                return Err(ApiError::BadRequest {
                    code: "INVALID_INPUT_KIND",
                    message: "Deep Search input_kind must be one of username, profile_url, post_url, evidence_reference".to_owned(),
                });
            }
        };
        res.map_err(|_| ApiError::BadRequest {
            code: "INVALID_SEARCH_INPUT",
            message: "search input value failed domain validation for the specified input_kind"
                .to_owned(),
        })
    }

    pub fn parse_allowed_connectors(&self) -> Result<Option<Vec<SourceId>>, ApiError> {
        match &self.allowed_connectors {
            None => Ok(None),
            Some(ids) => {
                let mut parsed = Vec::with_capacity(ids.len());
                for raw in ids {
                    parsed.push(SourceId::new(raw)?);
                }
                Ok(Some(parsed))
            }
        }
    }

    pub fn validate_snapshots_for_case(&self, case_id: &CaseId) -> Result<(), ApiError> {
        for snap in self
            .prior_snapshot
            .iter()
            .chain(self.comparison_snapshot.iter())
        {
            snap.validate()?;
            if &snap.case_id != case_id {
                return Err(ApiError::Forbidden {
                    message: "supplied snapshot violates case isolation boundary",
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepCapabilityItemDto {
    pub capability: &'static str,
    pub supported: bool,
    pub media_download_permitted: bool,
    pub description: &'static str,
    pub limitation_note: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepConnectorDiagnosticsDto {
    pub status: &'static str,
    pub api_reachability: &'static str,
    pub last_successful_health_check: Option<String>,
    pub last_collection_attempt: Option<String>,
    pub last_successful_collection: Option<String>,
    pub request_success_total: u64,
    pub request_failure_total: u64,
    pub rate_limit_total: u64,
    pub timeout_total: u64,
    pub partial_collection_total: u64,
    pub capability_availability_note: &'static str,
}

impl From<&anviksha_connectors::ConnectorDiagnostics> for DeepConnectorDiagnosticsDto {
    fn from(d: &anviksha_connectors::ConnectorDiagnostics) -> Self {
        Self {
            status: d.status.as_str(),
            api_reachability: d.api_reachability,
            last_successful_health_check: d.last_successful_health_check.map(|ts| ts.to_rfc3339()),
            last_collection_attempt: d.last_collection_attempt.map(|ts| ts.to_rfc3339()),
            last_successful_collection: d.last_successful_collection.map(|ts| ts.to_rfc3339()),
            request_success_total: d.request_success_total,
            request_failure_total: d.request_failure_total,
            rate_limit_total: d.rate_limit_total,
            timeout_total: d.timeout_total,
            partial_collection_total: d.partial_collection_total,
            capability_availability_note: d.capability_availability_note,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepConnectorCapabilitiesDto {
    pub connector_id: String,
    pub connector_name: &'static str,
    pub provider_id: &'static str,
    pub status: &'static str,
    pub capabilities: Vec<DeepCapabilityItemDto>,
    pub diagnostics: Option<DeepConnectorDiagnosticsDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepInvestigationExecutionResponseDto {
    pub capability: &'static str,
    pub investigation: InvestigationResponseDto,
    pub connector_reports: Vec<ConnectorReportSummaryDto>,
    pub skipped_connectors: Vec<(String, &'static str)>,
    pub partial_collection: bool,
    pub incomplete_reasons: Vec<String>,
    pub findings: Vec<FindingResponseDto>,
}

impl DeepInvestigationExecutionResponseDto {
    pub fn from_outcome(
        capability: DeepSearchCapabilityKind,
        outcome: &InvestigationOutcome,
    ) -> Self {
        Self {
            capability: capability.as_str(),
            investigation: InvestigationResponseDto::from(&outcome.investigation),
            connector_reports: InvestigationExecutionResponseDto::convert_reports(outcome),
            skipped_connectors: outcome
                .skipped_connectors
                .iter()
                .map(|(id, st)| (id.as_str().to_owned(), st.as_str()))
                .collect(),
            partial_collection: outcome.partial_collection,
            incomplete_reasons: outcome.incomplete_reasons.clone(),
            findings: outcome
                .findings
                .iter()
                .map(FindingResponseDto::from)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingResponseDto {
    pub finding_id: String,
    pub case_id: String,
    pub investigation_id: String,
    pub finding_type: String,
    pub status: &'static str,
    pub severity: &'static str,
    pub source_id: String,
    pub source_name: String,
    pub source_locator: String,
    pub collected_at: String,
    pub source_timestamp_utc: Option<String>,
    pub source_timestamp_unavailable_reason: Option<String>,
    pub origin_classification: &'static str,
    pub confidence_level: &'static str,
    pub evidence_id: String,
    pub evidence_sha256: Option<String>,
    pub summary_or_status_detail: String,
}

impl From<&Finding> for FindingResponseDto {
    fn from(f: &Finding) -> Self {
        let (src_utc, src_unavail) = match f.collection().source_timestamp() {
            SourceTimestamp::Available { timestamp, .. } => (Some(timestamp.to_rfc3339()), None),
            SourceTimestamp::Unavailable { reason } => (None, Some(format!("{reason:?}"))),
        };

        let origin_class = match f.classification() {
            anviksha_core::EvidenceClassification::PublicOsint => "PUBLIC_OSINT",
            anviksha_core::EvidenceClassification::AuthorizedPrivate => "AUTHORIZED_PRIVATE",
        };

        let evidence_sha = match f.evidence().capture_state() {
            EvidenceCaptureState::Captured { sha256, .. } => Some(sha256.as_str().to_owned()),
            EvidenceCaptureState::NoPayloadCaptured { .. } => None,
        };

        let detail = match (f.status(), f.payload()) {
            (_, FindingPayload::Present { summary, .. }) => redact_sensitive_text(summary),
            (FindingStatus::NotFound, FindingPayload::Absent { .. }) => {
                "NOT_FOUND: queried source returned no match (does not prove non-existence)"
                    .to_owned()
            }
            (_, FindingPayload::Restricted { reason, .. }) => {
                format!("RESTRICTED: {}", redact_sensitive_text(reason))
            }
            (_, FindingPayload::Unavailable { reason }) => {
                format!("UNAVAILABLE: {}", redact_sensitive_text(reason))
            }
            _ => f.status().as_str().to_owned(),
        };

        Self {
            finding_id: f.id().as_str().to_owned(),
            case_id: f.case_id().as_str().to_owned(),
            investigation_id: f.collection().investigation_id().as_str().to_owned(),
            finding_type: format!("{:?}", f.finding_type()),
            status: f.status().as_str(),
            severity: f.severity().as_str(),
            source_id: f.source().source_id().as_str().to_owned(),
            source_name: redact_sensitive_text(f.source().source_name()),
            source_locator: redact_sensitive_text(f.source().locator().as_str()),
            collected_at: f.collection().collected_at().to_rfc3339(),
            source_timestamp_utc: src_utc,
            source_timestamp_unavailable_reason: src_unavail,
            origin_classification: origin_class,
            confidence_level: f.confidence().level().as_str(),
            evidence_id: f.evidence().evidence_id().as_str().to_owned(),
            evidence_sha256: evidence_sha,
            summary_or_status_detail: detail,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateReportRequestDto {
    pub report_id: String,
    pub investigation_id: String,
    pub format: String,
    pub redaction_policy: Option<String>,
    pub report_version: Option<u32>,
    pub notes: Option<Vec<String>>,
}

impl GenerateReportRequestDto {
    pub fn parse_format(&self) -> Result<ReportFormat, ApiError> {
        match self.format.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(ReportFormat::Json),
            "csv" => Ok(ReportFormat::Csv),
            "html" => Ok(ReportFormat::Html),
            _ => Err(ApiError::BadRequest {
                code: "INVALID_REPORT_FORMAT",
                message: "report format must be json, csv, or html".to_owned(),
            }),
        }
    }

    pub fn parse_redaction_policy(&self) -> Result<RedactionPolicy, ApiError> {
        match self
            .redaction_policy
            .as_deref()
            .unwrap_or("standard")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "standard" => Ok(RedactionPolicy::Standard),
            "strict" => Ok(RedactionPolicy::Strict),
            _ => Err(ApiError::BadRequest {
                code: "INVALID_REDACTION_POLICY",
                message: "redaction_policy must be standard or strict".to_owned(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedReportResponseDto {
    pub report_id: String,
    pub case_id: String,
    pub investigation_id: String,
    pub format: &'static str,
    pub schema_version: String,
    pub sha256: String,
    pub contains_public_osint: bool,
    pub contains_authorized_private: bool,
    pub integrity_disclaimer: &'static str,
    pub content_type: &'static str,
    pub body_text: String,
}
