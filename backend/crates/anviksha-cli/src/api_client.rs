//! Hardened REST client communicating with `anviksha-api` over HTTP/HTTPS.
//!
//! Enforces strict timeouts, disables automatic redirects on authenticated requests,
//! limits streamed response body sizes, propagates `X-Request-Id`, and never logs
//! `Authorization` headers or bearer access tokens.

use std::fmt;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use anviksha_core::CaseId;

use crate::config::CliApiConfig;
use crate::error::{CliError, CliResult};
use crate::token_store::TrustedInvestigatorIdentity;

#[derive(Debug, Deserialize)]
struct ApiSuccessEnvelope<T> {
    success: bool,
    data: T,
    request_id: String,
}

#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    success: bool,
    error_code: String,
    message: String,
    request_id: String,
}

/// Wrapper preserving the server/gateway `request_id` alongside any parsed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiReply<T> {
    pub data: T,
    pub request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiHealthView {
    pub status: String,
    pub service: String,
    pub version: String,
    pub database_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiCaseSummary {
    pub id: String,
    pub case_code: String,
    pub title: String,
    pub lead_investigator_id: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateCasePayload<'a> {
    pub id: &'a str,
    pub case_code: &'a str,
    pub title: &'a str,
}

#[derive(Clone, Serialize)]
pub struct StartInvestigationPayload<'a> {
    pub investigation_id: &'a str,
    pub mode: &'a str,
    pub input_kind: &'a str,
    pub input_value: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_connectors: Option<Vec<String>>,
}

impl fmt::Debug for StartInvestigationPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartInvestigationPayload")
            .field("investigation_id", &self.investigation_id)
            .field("mode", &self.mode)
            .field("input_kind", &self.input_kind)
            .field("input_value", &"[REDACTED]")
            .field("allowed_connectors", &self.allowed_connectors)
            .finish()
    }
}

/// Typed Deep Search execution request body (`POST /api/v1/cases/{case_id}/deep-investigations`).
#[derive(Clone, Serialize)]
pub struct StartDeepInvestigationPayload<'a> {
    pub investigation_id: &'a str,
    pub capability: &'a str,
    pub input_kind: &'a str,
    pub input_value: &'a str,
    pub allow_media_download: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_connectors: Option<Vec<String>>,
}

impl fmt::Debug for StartDeepInvestigationPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartDeepInvestigationPayload")
            .field("investigation_id", &self.investigation_id)
            .field("capability", &self.capability)
            .field("input_kind", &self.input_kind)
            .field("input_value", &"[REDACTED]")
            .field("allow_media_download", &self.allow_media_download)
            .field("allowed_connectors", &self.allowed_connectors)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiInvestigationSummary {
    pub investigation_id: String,
    pub case_id: String,
    pub mode: String,
    pub initiated_by: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiConnectorReportSummary {
    pub connector_id: String,
    pub status_at_dispatch: String,
    pub state: String,
    pub result_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiFindingSummary {
    pub finding_id: String,
    pub case_id: String,
    pub investigation_id: String,
    pub finding_type: String,
    pub status: String,
    pub severity: String,
    pub source_id: String,
    pub source_name: String,
    pub source_locator: String,
    pub collected_at: String,
    pub source_timestamp_utc: Option<String>,
    pub source_timestamp_unavailable_reason: Option<String>,
    pub origin_classification: String,
    pub confidence_level: String,
    pub evidence_id: String,
    pub evidence_sha256: Option<String>,
    pub summary_or_status_detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiDeepConnectorDiagnostics {
    pub status: String,
    pub api_reachability: String,
    #[serde(default)]
    pub last_successful_health_check: Option<String>,
    #[serde(default)]
    pub last_collection_attempt: Option<String>,
    #[serde(default)]
    pub last_successful_collection: Option<String>,
    pub request_success_total: u64,
    pub request_failure_total: u64,
    pub rate_limit_total: u64,
    pub timeout_total: u64,
    pub partial_collection_total: u64,
    pub capability_availability_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiDeepConnectorCapabilities {
    pub connector_id: String,
    pub connector_name: String,
    pub provider_id: String,
    pub status: String,
    #[serde(default)]
    pub diagnostics: Option<ApiDeepConnectorDiagnostics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiInvestigationExecution {
    #[serde(default)]
    pub capability: Option<String>,
    pub investigation: ApiInvestigationSummary,
    pub connector_reports: Vec<ApiConnectorReportSummary>,
    pub skipped_connectors: Vec<(String, String)>,
    #[serde(default)]
    pub partial_collection: bool,
    #[serde(default)]
    pub incomplete_reasons: Vec<String>,
    pub findings: Vec<ApiFindingSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiInvestigationDetail {
    pub investigation: ApiInvestigationSummary,
    pub findings: Vec<ApiFindingSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiCorrelationSummary {
    pub case_id: String,
    pub entities_persisted: usize,
    pub relationships_persisted: usize,
    pub rejected_preserved_count: usize,
    pub conflict_count: usize,
    pub history_entries_recorded: usize,
    pub timeline_event_count: usize,
    pub assessed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelEntitySummary {
    pub entity_id: String,
    pub case_id: String,
    pub entity_type: String,
    pub redacted_label: String,
    pub source_platforms: Vec<String>,
    pub source_locators: Vec<String>,
    pub public_identifiers: Vec<String>,
    pub organizations: Vec<String>,
    pub origin_classification: String,
    pub confidence_level: String,
    pub first_observed: Option<String>,
    pub last_observed: Option<String>,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelSignalSummary {
    pub kind: String,
    pub weight: u8,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelConflictSummary {
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiInvestigatorDecisionSummary {
    pub decision_id: String,
    pub previous_state: String,
    pub new_state: String,
    pub investigator_id: String,
    pub decided_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiCorrelationHistorySummary {
    pub history_id: String,
    pub assessed_at: String,
    pub score: u8,
    pub classification: String,
    pub independent_evidence_count: usize,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelRelationshipSummary {
    pub relationship_id: String,
    pub case_id: String,
    pub relationship_type: String,
    pub source_entity_id: String,
    pub target_entity_id: String,
    pub classification: String,
    pub score: u8,
    pub review_state: String,
    pub version: u64,
    pub confidence_level: String,
    pub origin_classification: String,
    pub source_platforms: Vec<String>,
    pub source_references: Vec<String>,
    pub observed_at_utc: Option<String>,
    pub observed_at_unavailable_reason: Option<String>,
    pub collection_timestamp: Option<String>,
    pub evidence_ids: Vec<String>,
    pub signals: Vec<ApiIntelSignalSummary>,
    pub conflicts: Vec<ApiIntelConflictSummary>,
    pub explanation: String,
    pub decisions_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiUnifiedTimelineEventSummary {
    pub event_id: String,
    pub case_id: String,
    pub kind: String,
    pub origin_category: String,
    pub platform: String,
    pub actor_ref: Option<String>,
    pub source_url: Option<String>,
    pub source_timestamp_utc: Option<String>,
    pub source_timestamp_unavailable_reason: Option<String>,
    pub collected_at: String,
    pub confirmed_deletion: bool,
    pub historical_state: Option<String>,
    pub origin_classification: String,
    pub evidence_ids: Vec<String>,
    pub related_entity_ids: Vec<String>,
    pub related_relationship_id: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiUnifiedTimeline {
    pub case_id: String,
    pub source_event_count: usize,
    pub collection_event_count: usize,
    pub investigator_action_count: usize,
    pub unavailable_timestamp_count: usize,
    pub confirmed_deletion_count: usize,
    pub no_longer_visible_count: usize,
    pub events: Vec<ApiUnifiedTimelineEventSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelEntityDetail {
    pub entity: ApiIntelEntitySummary,
    pub relationships: Vec<ApiIntelRelationshipSummary>,
    pub timeline_events: Vec<ApiUnifiedTimelineEventSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelRelationshipDetail {
    pub relationship: ApiIntelRelationshipSummary,
    pub source_entity: ApiIntelEntitySummary,
    pub target_entity: ApiIntelEntitySummary,
    pub decisions: Vec<ApiInvestigatorDecisionSummary>,
    pub history: Vec<ApiCorrelationHistorySummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiIntelQueryResponse {
    pub case_id: String,
    pub query_label: String,
    pub entities: Vec<ApiIntelEntitySummary>,
    pub relationships: Vec<ApiIntelRelationshipSummary>,
    pub timeline_events: Vec<ApiUnifiedTimelineEventSummary>,
    pub summary_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewRelationshipPayload<'a> {
    pub review_state: &'a str,
    pub expected_version: u64,
    pub reason: &'a str,
}

/// Hardened HTTP client targeting `anviksha-api`.
#[derive(Clone)]
pub struct AnvikshaApiClient {
    base_url: String,
    max_response_bytes: usize,
    http: reqwest::Client,
}

impl fmt::Debug for AnvikshaApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnvikshaApiClient")
            .field("base_url", &self.base_url)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl AnvikshaApiClient {
    /// Builds an API client enforcing validated HTTPS/localhost policy, timeouts, and zero redirects.
    pub fn from_config(config: &CliApiConfig) -> CliResult<Self> {
        let base_url = config
            .api_base_url()
            .ok_or_else(|| CliError::BackendUnavailable {
                reason: "ANVIKSHA_API_URL is not configured".to_owned(),
            })?
            .to_owned();

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(config.connect_timeout())
            .timeout(config.request_timeout())
            .build()
            .map_err(|_| CliError::BackendUnavailable {
                reason: "failed initializing hardened TLS/HTTP client".to_owned(),
            })?;

        Ok(Self {
            base_url,
            max_response_bytes: config.max_response_bytes(),
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Queries unauthenticated `/api/v1/health` (service + database liveness only).
    pub async fn health(&self) -> CliResult<ApiReply<ApiHealthView>> {
        self.send_json::<(), ApiHealthView>(Method::GET, "/api/v1/health", None, None)
            .await
    }

    /// Queries authenticated `GET /api/v1/auth/session` to resolve trusted DB investigator identity.
    ///
    /// Returns `Ok(None)` if a compatible server does not expose `/api/v1/auth/session` (`404`).
    pub async fn session_identity(
        &self,
        bearer_token: &str,
    ) -> CliResult<Option<ApiReply<TrustedInvestigatorIdentity>>> {
        match self
            .send_json::<(), TrustedInvestigatorIdentity>(
                Method::GET,
                "/api/v1/auth/session",
                Some(bearer_token),
                None,
            )
            .await
        {
            Ok(reply) => Ok(Some(reply)),
            Err(CliError::ResourceNotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub async fn list_cases(&self, bearer_token: &str) -> CliResult<ApiReply<Vec<ApiCaseSummary>>> {
        self.send_json::<(), Vec<ApiCaseSummary>>(
            Method::GET,
            "/api/v1/cases",
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn get_case(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
    ) -> CliResult<ApiReply<ApiCaseSummary>> {
        let path = format!("/api/v1/cases/{}", case_id.as_str());
        self.send_json::<(), ApiCaseSummary>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    pub async fn create_case(
        &self,
        bearer_token: &str,
        payload: &CreateCasePayload<'_>,
    ) -> CliResult<ApiReply<ApiCaseSummary>> {
        self.send_json(
            Method::POST,
            "/api/v1/cases",
            Some(bearer_token),
            Some(payload),
        )
        .await
    }

    pub async fn start_investigation(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        payload: &StartInvestigationPayload<'_>,
    ) -> CliResult<ApiReply<ApiInvestigationExecution>> {
        let path = format!("/api/v1/cases/{}/investigations", case_id.as_str());
        self.send_json(Method::POST, &path, Some(bearer_token), Some(payload))
            .await
    }

    pub async fn start_deep_investigation(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        payload: &StartDeepInvestigationPayload<'_>,
    ) -> CliResult<ApiReply<ApiInvestigationExecution>> {
        let path = format!("/api/v1/cases/{}/deep-investigations", case_id.as_str());
        self.send_json(Method::POST, &path, Some(bearer_token), Some(payload))
            .await
    }

    pub async fn list_investigations(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
    ) -> CliResult<ApiReply<Vec<ApiInvestigationSummary>>> {
        let path = format!("/api/v1/cases/{}/investigations", case_id.as_str());
        self.send_json::<(), Vec<ApiInvestigationSummary>>(
            Method::GET,
            &path,
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn get_investigation(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        investigation_id: &str,
    ) -> CliResult<ApiReply<ApiInvestigationDetail>> {
        let clean_inv = investigation_id.trim();
        if clean_inv.is_empty()
            || clean_inv.contains('/')
            || clean_inv.contains("..")
            || clean_inv.contains('?')
            || clean_inv.contains('#')
        {
            return Err(CliError::InvalidInput {
                field: "investigation_id",
                reason: "investigation identifier contains invalid path characters",
            });
        }
        let path = format!(
            "/api/v1/cases/{}/investigations/{clean_inv}",
            case_id.as_str()
        );
        self.send_json::<(), ApiInvestigationDetail>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    pub async fn list_findings(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
    ) -> CliResult<ApiReply<Vec<ApiFindingSummary>>> {
        let path = format!("/api/v1/cases/{}/findings", case_id.as_str());
        self.send_json::<(), Vec<ApiFindingSummary>>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    pub async fn list_deep_capabilities(
        &self,
        bearer_token: &str,
    ) -> CliResult<ApiReply<Vec<ApiDeepConnectorCapabilities>>> {
        self.send_json::<(), Vec<ApiDeepConnectorCapabilities>>(
            Method::GET,
            "/api/v1/deep-investigations/capabilities",
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn correlate_case(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
    ) -> CliResult<ApiReply<ApiCorrelationSummary>> {
        let path = format!("/api/v1/cases/{}/intel/correlate", case_id.as_str());
        self.send_json::<(), ApiCorrelationSummary>(Method::POST, &path, Some(bearer_token), None)
            .await
    }

    pub async fn list_intel_entities(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        entity_type: Option<&str>,
    ) -> CliResult<ApiReply<Vec<ApiIntelEntitySummary>>> {
        let path = match entity_type.map(str::trim).filter(|s| !s.is_empty()) {
            Some(et) => format!(
                "/api/v1/cases/{}/intel/entities?entity_type={}",
                case_id.as_str(),
                url_encode_param(et)
            ),
            None => format!("/api/v1/cases/{}/intel/entities", case_id.as_str()),
        };
        self.send_json::<(), Vec<ApiIntelEntitySummary>>(
            Method::GET,
            &path,
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn get_intel_entity(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        entity_id: &str,
    ) -> CliResult<ApiReply<ApiIntelEntityDetail>> {
        let clean = validate_safe_path_segment(entity_id, "entity_id")?;
        let path = format!("/api/v1/cases/{}/intel/entities/{clean}", case_id.as_str());
        self.send_json::<(), ApiIntelEntityDetail>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    pub async fn list_intel_relationships(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        review_state: Option<&str>,
        conflicts_only: bool,
    ) -> CliResult<ApiReply<Vec<ApiIntelRelationshipSummary>>> {
        let mut params = Vec::new();
        if let Some(st) = review_state.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("review_state={}", url_encode_param(st)));
        }
        if conflicts_only {
            params.push("has_conflicts_only=true".to_owned());
        }
        let qs = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        let path = format!("/api/v1/cases/{}/intel/relationships{qs}", case_id.as_str());
        self.send_json::<(), Vec<ApiIntelRelationshipSummary>>(
            Method::GET,
            &path,
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn get_intel_relationship(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        relationship_id: &str,
    ) -> CliResult<ApiReply<ApiIntelRelationshipDetail>> {
        let clean = validate_safe_path_segment(relationship_id, "relationship_id")?;
        let path = format!(
            "/api/v1/cases/{}/intel/relationships/{clean}",
            case_id.as_str()
        );
        self.send_json::<(), ApiIntelRelationshipDetail>(
            Method::GET,
            &path,
            Some(bearer_token),
            None,
        )
        .await
    }

    pub async fn review_intel_relationship(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        relationship_id: &str,
        payload: &ReviewRelationshipPayload<'_>,
    ) -> CliResult<ApiReply<ApiIntelRelationshipSummary>> {
        let clean = validate_safe_path_segment(relationship_id, "relationship_id")?;
        let path = format!(
            "/api/v1/cases/{}/intel/relationships/{clean}/review",
            case_id.as_str()
        );
        self.send_json(Method::POST, &path, Some(bearer_token), Some(payload))
            .await
    }

    pub async fn query_intel(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
        kind: &str,
        param: Option<&str>,
    ) -> CliResult<ApiReply<ApiIntelQueryResponse>> {
        let clean_kind = kind.trim();
        let mut qs = format!("kind={}", url_encode_param(clean_kind));
        if let Some(val) = param.map(str::trim).filter(|s| !s.is_empty()) {
            let encoded = url_encode_param(val);
            match clean_kind {
                "profiles_by_username" => qs.push_str(&format!("&username={encoded}")),
                "relationship_evidence" => qs.push_str(&format!("&relationship_id={encoded}")),
                "content_by_entity" => qs.push_str(&format!("&entity_id={encoded}")),
                "activity_timeline" => qs.push_str(&format!("&platform={encoded}")),
                "multi_source_entities" => qs.push_str(&format!("&min_sources={encoded}")),
                _ => {}
            }
        }
        let path = format!("/api/v1/cases/{}/intel/query?{qs}", case_id.as_str());
        self.send_json::<(), ApiIntelQueryResponse>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    pub async fn get_case_timeline(
        &self,
        bearer_token: &str,
        case_id: &CaseId,
    ) -> CliResult<ApiReply<ApiUnifiedTimeline>> {
        let path = format!("/api/v1/cases/{}/timeline", case_id.as_str());
        self.send_json::<(), ApiUnifiedTimeline>(Method::GET, &path, Some(bearer_token), None)
            .await
    }

    async fn send_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&Req>,
    ) -> CliResult<ApiReply<Resp>> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self
            .http
            .request(method, &url)
            .header(ACCEPT, "application/json");

        if let Some(tok) = bearer_token {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        }

        if let Some(payload) = body {
            let bytes = serde_json::to_vec(payload).map_err(|_| CliError::ApiRequestFailed {
                status_code: None,
                error_code: "SERIALIZATION_ERROR".to_owned(),
                message: "failed serializing JSON request payload".to_owned(),
                request_id: None,
            })?;
            req = req.header(CONTENT_TYPE, "application/json").body(bytes);
        }

        let resp = req.send().await.map_err(map_transport_error)?;
        let header_req_id = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(64).collect::<String>());
        let status = resp.status();

        if status.is_redirection() {
            return Err(CliError::ApiRequestFailed {
                status_code: Some(status.as_u16()),
                error_code: "REDIRECT_BLOCKED".to_owned(),
                message: "automatic HTTP redirects are disabled to prevent credential leakage"
                    .to_owned(),
                request_id: header_req_id,
            });
        }

        let raw_bytes =
            read_bounded_body(resp, self.max_response_bytes, header_req_id.clone()).await?;

        if status.is_success() {
            let envelope: ApiSuccessEnvelope<Resp> =
                serde_json::from_slice(&raw_bytes).map_err(|_| CliError::ApiRequestFailed {
                    status_code: Some(status.as_u16()),
                    error_code: "INVALID_RESPONSE_ENVELOPE".to_owned(),
                    message: "API returned malformed or unexpected JSON success envelope"
                        .to_owned(),
                    request_id: header_req_id.clone(),
                })?;

            if !envelope.success {
                return Err(CliError::ApiRequestFailed {
                    status_code: Some(status.as_u16()),
                    error_code: "INVALID_RESPONSE_ENVELOPE".to_owned(),
                    message: "API success HTTP status carried success=false envelope".to_owned(),
                    request_id: Some(envelope.request_id),
                });
            }

            return Ok(ApiReply {
                data: envelope.data,
                request_id: envelope.request_id,
            });
        }

        Err(map_error_status(status, &raw_bytes, header_req_id))
    }
}

async fn read_bounded_body(
    mut resp: Response,
    max_bytes: usize,
    request_id: Option<String>,
) -> CliResult<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(CliError::ApiRequestFailed {
                status_code: Some(resp.status().as_u16()),
                error_code: "RESPONSE_TOO_LARGE".to_owned(),
                message: format!(
                    "API response Content-Length exceeds client safety cap ({max_bytes} bytes)"
                ),
                request_id,
            });
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_transport_error)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::ApiRequestFailed {
                status_code: None,
                error_code: "RESPONSE_TOO_LARGE".to_owned(),
                message: format!("API response body exceeded client limit ({max_bytes} bytes)"),
                request_id,
            });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

fn map_transport_error(err: reqwest::Error) -> CliError {
    if err.is_timeout() {
        CliError::RequestTimeout {
            reason: "API request timed out before server responded".to_owned(),
        }
    } else if err.is_connect() {
        CliError::BackendUnavailable {
            reason: "could not establish connection to ANVIKSHA API server".to_owned(),
        }
    } else if err.is_redirect() {
        CliError::ApiRequestFailed {
            status_code: None,
            error_code: "REDIRECT_BLOCKED".to_owned(),
            message: "HTTP redirects are disabled on authenticated API requests".to_owned(),
            request_id: None,
        }
    } else {
        CliError::BackendUnavailable {
            reason: "transport failure communicating with ANVIKSHA API".to_owned(),
        }
    }
}

fn map_error_status(
    status: StatusCode,
    raw_bytes: &[u8],
    header_req_id: Option<String>,
) -> CliError {
    let parsed = serde_json::from_slice::<ApiErrorEnvelope>(raw_bytes).ok();
    let (error_code, message, request_id) = match parsed {
        Some(env) if !env.success => (env.error_code, env.message, Some(env.request_id)),
        _ => (
            format!("HTTP_{}", status.as_u16()),
            status
                .canonical_reason()
                .unwrap_or("API error response")
                .to_owned(),
            header_req_id,
        ),
    };

    match status {
        StatusCode::UNAUTHORIZED => CliError::AuthenticationRequired { reason: message },
        StatusCode::FORBIDDEN => CliError::PermissionDenied {
            reason: message,
            request_id,
        },
        StatusCode::NOT_FOUND => CliError::ResourceNotFound {
            resource: message,
            request_id,
        },
        StatusCode::REQUEST_TIMEOUT => CliError::RequestTimeout { reason: message },
        StatusCode::TOO_MANY_REQUESTS => CliError::RateLimited {
            reason: message,
            request_id,
        },
        StatusCode::NOT_IMPLEMENTED if error_code == "UNSUPPORTED_OPERATION" => {
            CliError::UnsupportedCapability {
                scope: "DeepSearch",
                reason: message,
            }
        }
        _ => CliError::ApiRequestFailed {
            status_code: Some(status.as_u16()),
            error_code,
            message,
            request_id,
        },
    }
}

fn validate_safe_path_segment<'a>(raw: &'a str, field: &'static str) -> CliResult<&'a str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.contains('/')
        || clean.contains("..")
        || clean.contains('?')
        || clean.contains('#')
    {
        return Err(CliError::InvalidInput {
            field,
            reason: "identifier contains invalid path characters",
        });
    }
    Ok(clean)
}

fn url_encode_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
