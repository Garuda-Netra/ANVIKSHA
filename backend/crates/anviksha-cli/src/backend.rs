//! Backend interface separating CLI workflows from local unconfigured vs. API-connected execution.
//!
//! Never invents investigation results, never fakes live connections or DB health,
//! and never silently downgrades unsupported Deep/Advanced scopes.

use std::borrow::Cow;
use std::future::Future;
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anviksha_config::{load_from_process_env, AppConfig};
use anviksha_connectors::{
    is_valid_bluesky_search_input, is_valid_mastodon_search_input, is_valid_reddit_search_input,
    SearchInput,
};
use anviksha_core::{CaseId, InvestigationMode, PLATFORM_NAME};

use crate::api_client::{
    AnvikshaApiClient, ApiCaseSummary, ApiConnectorReportSummary, ApiCorrelationSummary,
    ApiFindingSummary, ApiIntelEntityDetail, ApiIntelEntitySummary, ApiIntelQueryResponse,
    ApiIntelRelationshipDetail, ApiIntelRelationshipSummary, ApiInvestigationExecution,
    ApiUnifiedTimeline, CreateCasePayload, ReviewRelationshipPayload,
    StartDeepInvestigationPayload, StartInvestigationPayload,
};
use crate::config::CliApiConfig;
use crate::error::{CliError, CliResult};
use crate::validation::{ExtendedInputKind, NormalInputKind, ValidatedCliInput};

/// Focus scopes available inside Option 2 (Deep Search).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeepSearchScope {
    PublicPostsAndComments,
    EngagementInformation,
    PublicMediaReferences,
    HistoricalActivity,
    EvidenceBackedTimeline,
}

pub const DEEP_SEARCH_SCOPES: [DeepSearchScope; 5] = [
    DeepSearchScope::PublicPostsAndComments,
    DeepSearchScope::EngagementInformation,
    DeepSearchScope::PublicMediaReferences,
    DeepSearchScope::HistoricalActivity,
    DeepSearchScope::EvidenceBackedTimeline,
];

impl DeepSearchScope {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::PublicPostsAndComments => "Public Posts & Comments",
            Self::EngagementInformation => "Engagement Information (likes/comments where exposed)",
            Self::PublicMediaReferences => "Public Media References",
            Self::HistoricalActivity => "Historical Activity & Change Snapshots",
            Self::EvidenceBackedTimeline => "Evidence-Backed Timeline",
        }
    }

    pub const fn cli_key(&self) -> &'static str {
        match self {
            Self::PublicPostsAndComments => "posts-comments",
            Self::EngagementInformation => "engagement",
            Self::PublicMediaReferences => "media",
            Self::HistoricalActivity => "historical",
            Self::EvidenceBackedTimeline => "timeline",
        }
    }
}

/// Capability scopes available inside Option 3 (Advanced Deep Search).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvancedSearchScope {
    CrossPlatformCorrelation,
    DomainAndInfrastructure,
    PublicAttackSurface,
    KnownCveIntelligence,
    EvidenceBackedRelationships,
}

pub const ADVANCED_SEARCH_SCOPES: [AdvancedSearchScope; 5] = [
    AdvancedSearchScope::CrossPlatformCorrelation,
    AdvancedSearchScope::DomainAndInfrastructure,
    AdvancedSearchScope::PublicAttackSurface,
    AdvancedSearchScope::KnownCveIntelligence,
    AdvancedSearchScope::EvidenceBackedRelationships,
];

impl AdvancedSearchScope {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::CrossPlatformCorrelation => "Cross-Platform Identity Correlation",
            Self::DomainAndInfrastructure => "Public Domain & Infrastructure Intelligence",
            Self::PublicAttackSurface => "Public Attack-Surface Investigation",
            Self::KnownCveIntelligence => "Known CVE Intelligence",
            Self::EvidenceBackedRelationships => "Evidence-Backed Relationship Analysis",
        }
    }

    pub const fn readiness_note(&self) -> &'static str {
        match self {
            Self::CrossPlatformCorrelation => {
                "Supported for active cases via persistent cross-platform correlation (`anviksha intel correlate` / `query`)"
            }
            Self::DomainAndInfrastructure => {
                "Unsupported in v1 (no live DNS/RDAP/infrastructure connector exposed yet)"
            }
            Self::PublicAttackSurface => {
                "Unsupported in v1 (passive Shodan/Censys connectors not yet active)"
            }
            Self::KnownCveIntelligence => {
                "Supported for CVE IDs via NVD connector (`advanced_deep_search` + `cve_id`)"
            }
            Self::EvidenceBackedRelationships => {
                "Supported for active cases: inspect/review relationship graphs and unified timelines"
            }
        }
    }

    pub const fn cli_key(&self) -> &'static str {
        match self {
            Self::CrossPlatformCorrelation => "correlation",
            Self::DomainAndInfrastructure => "infrastructure",
            Self::PublicAttackSurface => "attack-surface",
            Self::KnownCveIntelligence => "cve",
            Self::EvidenceBackedRelationships => "relationships",
        }
    }
}

/// Explicit backend capability availability check preventing silent downgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityAvailability {
    Supported,
    Unsupported { reason: &'static str },
}

/// Declared backend capability flags separating implemented routes from future modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub deep_posts_comments: bool,
    pub deep_engagement: bool,
    pub deep_media: bool,
    pub deep_historical: bool,
    pub deep_timeline: bool,
    pub adv_correlation: bool,
    pub adv_infrastructure: bool,
    pub adv_attack_surface: bool,
    pub adv_known_cve: bool,
    pub adv_relationships: bool,
}

impl BackendCapabilities {
    /// Capabilities matching `anviksha-api` v1 + Bluesky Deep Search + NVD/GitHub/EvidenceImport.
    pub const fn v1_default() -> Self {
        Self {
            deep_posts_comments: true,
            deep_engagement: true,
            deep_media: true,
            deep_historical: true,
            deep_timeline: false,
            adv_correlation: true,
            adv_infrastructure: false,
            adv_attack_surface: false,
            adv_known_cve: true,
            adv_relationships: true,
        }
    }

    pub const fn deep_scope(&self, scope: DeepSearchScope) -> CapabilityAvailability {
        let (supported, reason) = match scope {
            DeepSearchScope::PublicPostsAndComments => (
                self.deep_posts_comments,
                "Supported for Bluesky handles/URLs, allowlisted Mastodon instances, and OAuth-configured Reddit profiles/subreddits/posts",
            ),
            DeepSearchScope::EngagementInformation => (
                self.deep_engagement,
                "Supported for Bluesky, Mastodon & Reddit public engagement (Mastodon/Reddit omit voter timestamps); view counts unexposed",
            ),
            DeepSearchScope::PublicMediaReferences => (
                self.deep_media,
                "Supported for Bluesky, Mastodon & Reddit public media URL references only (downloads disabled)",
            ),
            DeepSearchScope::HistoricalActivity => (
                self.deep_historical,
                "Supported via immutable ANVIKSHA snapshots (Bluesky/Mastodon/Reddit/vaulted evidence); uncaptured deletions unavailable",
            ),
            DeepSearchScope::EvidenceBackedTimeline => (
                self.deep_timeline,
                "REST API v1 has no live Deep Search timeline search scope; inspect persisted findings/reports for existing evidence timelines",
            ),
        };
        if supported {
            CapabilityAvailability::Supported
        } else {
            CapabilityAvailability::Unsupported { reason }
        }
    }

    pub const fn advanced_scope(&self, scope: AdvancedSearchScope) -> CapabilityAvailability {
        let (supported, reason) = match scope {
            AdvancedSearchScope::CrossPlatformCorrelation => (
                self.adv_correlation,
                "Supported via `/api/v1/cases/{case_id}/intel/correlate` and cross-platform queries",
            ),
            AdvancedSearchScope::DomainAndInfrastructure => (
                self.adv_infrastructure,
                "Domain/DNS/RDAP infrastructure connectors are not yet implemented in `anviksha-api` v1; refusing to downgrade",
            ),
            AdvancedSearchScope::PublicAttackSurface => (
                self.adv_attack_surface,
                "Public attack-surface connectors (Shodan/Censys) are not yet active in `anviksha-api` v1",
            ),
            AdvancedSearchScope::KnownCveIntelligence => (
                self.adv_known_cve,
                "Known CVE intelligence is currently disabled or unavailable in this backend deployment",
            ),
            AdvancedSearchScope::EvidenceBackedRelationships => (
                self.adv_relationships,
                "Supported via `/api/v1/cases/{case_id}/intel/relationships` and review endpoints",
            ),
        };
        if supported {
            CapabilityAvailability::Supported
        } else {
            CapabilityAvailability::Unsupported { reason }
        }
    }
}

/// Validated Deep Search execution request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepSearchRequest {
    pub scope: DeepSearchScope,
    pub target: ValidatedCliInput,
}

/// Validated Advanced Deep Search execution request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvancedSearchRequest {
    pub scope: AdvancedSearchScope,
    pub target: ValidatedCliInput,
}

/// Epistemic finding projection preserving source metadata, origins, and evidence IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliFindingView {
    pub finding_id: String,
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

impl From<ApiFindingSummary> for CliFindingView {
    fn from(f: ApiFindingSummary) -> Self {
        Self {
            finding_id: f.finding_id,
            status: f.status,
            severity: f.severity,
            source_id: f.source_id,
            source_name: f.source_name,
            source_locator: f.source_locator,
            collected_at: f.collected_at,
            source_timestamp_utc: f.source_timestamp_utc,
            source_timestamp_unavailable_reason: f.source_timestamp_unavailable_reason,
            origin_classification: f.origin_classification,
            confidence_level: f.confidence_level,
            evidence_id: f.evidence_id,
            evidence_sha256: f.evidence_sha256,
            summary_or_status_detail: f.summary_or_status_detail,
        }
    }
}

/// Honest outcome from a dispatched backend search (never fabricated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchExecutionOutcome {
    pub mode: InvestigationMode,
    pub investigation_id: Option<String>,
    pub case_id: Option<String>,
    pub request_id: Option<String>,
    pub status_label: String,
    pub summary: String,
    pub connector_reports: Vec<ApiConnectorReportSummary>,
    pub skipped_connectors: Vec<(String, String)>,
    pub findings: Vec<CliFindingView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorConfigStatus {
    pub name: Cow<'static, str>,
    pub credential_state: Cow<'static, str>,
    pub availability_note: Cow<'static, str>,
}

/// Redacted system & configuration inspection report displayed in Option 4 (Settings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemStatusReport {
    pub app_name: &'static str,
    pub app_version: &'static str,
    pub environment: String,
    pub config_status: String,
    pub config_redacted_summary: Option<String>,
    pub connector_statuses: Vec<ConnectorConfigStatus>,
    pub api_connection_status: String,
    pub evidence_storage_status: String,
    pub database_status: String,
    pub active_case_id: Option<String>,
}

/// Port separating interactive/scripted CLI workflows from unconfigured vs. REST-API execution.
pub trait CliBackend {
    fn has_api_configured(&self) -> bool {
        false
    }

    fn inspect_status(&self) -> SystemStatusReport;

    fn list_cases(&self) -> CliResult<Vec<ApiCaseSummary>> {
        Err(CliError::BackendUnavailable {
            reason: "Case listing requires a connection to ANVIKSHA REST API.".to_owned(),
        })
    }

    fn select_case(&self, _case_id: &CaseId) -> CliResult<ApiCaseSummary> {
        Err(CliError::BackendUnavailable {
            reason: "Case selection requires a connection to ANVIKSHA REST API.".to_owned(),
        })
    }

    fn selected_case(&self) -> Option<CaseId> {
        None
    }

    fn create_case(&self, _id: &str, _code: &str, _title: &str) -> CliResult<ApiCaseSummary> {
        Err(CliError::BackendUnavailable {
            reason: "Case creation requires a connection to ANVIKSHA REST API.".to_owned(),
        })
    }

    fn deep_scope_capability(&self, scope: DeepSearchScope) -> CapabilityAvailability {
        BackendCapabilities::v1_default().deep_scope(scope)
    }

    fn advanced_scope_capability(&self, scope: AdvancedSearchScope) -> CapabilityAvailability {
        BackendCapabilities::v1_default().advanced_scope(scope)
    }

    fn execute_normal_search(
        &self,
        kind: NormalInputKind,
        input: &SearchInput,
    ) -> CliResult<SearchExecutionOutcome>;

    fn execute_deep_search(&self, req: &DeepSearchRequest) -> CliResult<SearchExecutionOutcome>;

    fn execute_advanced_search(
        &self,
        req: &AdvancedSearchRequest,
    ) -> CliResult<SearchExecutionOutcome>;

    fn correlate_case(&self) -> CliResult<ApiCorrelationSummary> {
        Err(CliError::BackendUnavailable {
            reason: "Cross-platform correlation requires a connection to ANVIKSHA REST API."
                .to_owned(),
        })
    }

    fn list_intel_entities(
        &self,
        _entity_type: Option<&str>,
    ) -> CliResult<Vec<ApiIntelEntitySummary>> {
        Err(CliError::BackendUnavailable {
            reason: "Intelligence entity queries require a connection to ANVIKSHA REST API."
                .to_owned(),
        })
    }

    fn get_intel_entity(&self, _entity_id: &str) -> CliResult<ApiIntelEntityDetail> {
        Err(CliError::BackendUnavailable {
            reason: "Intelligence entity details require a connection to ANVIKSHA REST API."
                .to_owned(),
        })
    }

    fn list_intel_relationships(
        &self,
        _review_state: Option<&str>,
        _conflicts_only: bool,
    ) -> CliResult<Vec<ApiIntelRelationshipSummary>> {
        Err(CliError::BackendUnavailable {
            reason: "Intelligence relationship queries require a connection to ANVIKSHA REST API."
                .to_owned(),
        })
    }

    fn get_intel_relationship(
        &self,
        _relationship_id: &str,
    ) -> CliResult<ApiIntelRelationshipDetail> {
        Err(CliError::BackendUnavailable {
            reason: "Relationship details require a connection to ANVIKSHA REST API.".to_owned(),
        })
    }

    fn review_intel_relationship(
        &self,
        _relationship_id: &str,
        _new_state: &str,
        _expected_version: u64,
        _reason: &str,
    ) -> CliResult<ApiIntelRelationshipSummary> {
        Err(CliError::BackendUnavailable {
            reason: "Relationship review requires a connection to ANVIKSHA REST API.".to_owned(),
        })
    }

    fn query_intel(&self, _kind: &str, _param: Option<&str>) -> CliResult<ApiIntelQueryResponse> {
        Err(CliError::BackendUnavailable {
            reason:
                "Cross-platform intelligence queries require a connection to ANVIKSHA REST API."
                    .to_owned(),
        })
    }

    fn get_case_timeline(&self) -> CliResult<ApiUnifiedTimeline> {
        Err(CliError::BackendUnavailable {
            reason: "Unified case timeline requires a connection to ANVIKSHA REST API.".to_owned(),
        })
    }
}

/// Honest default backend used when no API client configuration is attached.
#[derive(Debug, Clone)]
pub struct UnconfiguredCliBackend {
    override_config: Option<Result<AppConfig, String>>,
}

impl Default for UnconfiguredCliBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl UnconfiguredCliBackend {
    pub fn new() -> Self {
        Self {
            override_config: None,
        }
    }

    /// Deterministic constructor for testing against parsed configs without mutating global env.
    pub fn with_config_result(result: Result<AppConfig, String>) -> Self {
        Self {
            override_config: Some(result),
        }
    }

    fn resolve_config(&self) -> Result<AppConfig, String> {
        match &self.override_config {
            Some(res) => res.clone(),
            None => load_from_process_env().map_err(|e| e.to_string()),
        }
    }
}

impl CliBackend for UnconfiguredCliBackend {
    fn inspect_status(&self) -> SystemStatusReport {
        match self.resolve_config() {
            Ok(cfg) => {
                let creds = &cfg.credentials;
                let connector_statuses = vec![
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("github"),
                        credential_state: Cow::Borrowed(if creds.github_token.is_some() {
                            "TOKEN CONFIGURED (redacted)"
                        } else {
                            "UNSET (optional; limited rate)"
                        }),
                        availability_note: Cow::Borrowed("NOT CONNECTED in standalone CLI session"),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("nvd"),
                        credential_state: Cow::Borrowed(if creds.nvd_api_key.is_some() {
                            "API KEY CONFIGURED (redacted)"
                        } else {
                            "UNSET (optional; lower rate limit)"
                        }),
                        availability_note: Cow::Borrowed("NOT CONNECTED in standalone CLI session"),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("evidence-import"),
                        credential_state: Cow::Borrowed("NO API KEY REQUIRED"),
                        availability_note: Cow::Borrowed("Requires active case context"),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("bluesky-public"),
                        credential_state: Cow::Borrowed("NO API KEY REQUIRED (public AppView)"),
                        availability_note: Cow::Borrowed("NOT CONNECTED in standalone CLI session"),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("mastodon-public"),
                        credential_state: Cow::Borrowed(if creds.mastodon_access_token.is_some() {
                            "ACCESS TOKEN CONFIGURED (redacted)"
                        } else {
                            "UNSET (optional; public/unlisted endpoints where enabled)"
                        }),
                        availability_note: Cow::Owned(match &cfg.mastodon {
                            Some(m) => format!(
                                "NOT CONNECTED in standalone CLI session (instances=[{}])",
                                m.allowed_instances.join(", ")
                            ),
                            None => "No Mastodon instance allowlist configured".to_owned(),
                        }),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("reddit-public"),
                        credential_state: Cow::Borrowed(
                            if creds.reddit_client_id.is_some()
                                && creds.reddit_client_secret.is_some()
                            {
                                "OAUTH2 CLIENT CREDENTIALS CONFIGURED (redacted)"
                            } else {
                                "API_REQUIRED / UNSET"
                            },
                        ),
                        availability_note: Cow::Owned(match &cfg.reddit {
                            Some(r) if r.enabled => {
                                "NOT CONNECTED in standalone CLI session (OAuth2 enabled; requires ANVIKSHA_API_URL)"
                                    .to_owned()
                            }
                            _ => "Disabled (set ANVIKSHA_REDDIT_ENABLED=true with OAuth2 credentials)"
                                .to_owned(),
                        }),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("shodan"),
                        credential_state: Cow::Borrowed(if creds.shodan_api_key.is_some() {
                            "API KEY CONFIGURED (redacted)"
                        } else {
                            "API_REQUIRED / UNSET"
                        }),
                        availability_note: Cow::Borrowed("Provider connector not yet active"),
                    },
                    ConnectorConfigStatus {
                        name: Cow::Borrowed("censys"),
                        credential_state: Cow::Borrowed(
                            if creds.censys_api_id.is_some() && creds.censys_api_secret.is_some() {
                                "CREDENTIALS CONFIGURED (redacted)"
                            } else {
                                "API_REQUIRED / UNSET"
                            },
                        ),
                        availability_note: Cow::Borrowed("Provider connector not yet active"),
                    },
                ];

                SystemStatusReport {
                    app_name: PLATFORM_NAME,
                    app_version: env!("CARGO_PKG_VERSION"),
                    environment: cfg.app.environment.as_str().to_owned(),
                    config_status: "VALID (loaded safely with secret redaction)".to_owned(),
                    config_redacted_summary: Some(cfg.redacted_summary()),
                    connector_statuses,
                    api_connection_status: format!(
                        "NOT CONNECTED (ANVIKSHA_API_URL unset; configured local server bind {})",
                        cfg.server.bind_display()
                    ),
                    evidence_storage_status:
                        "UNKNOWN / NOT CONNECTED (standalone mode does not probe remote vault)"
                            .to_owned(),
                    database_status: "NOT CONNECTED (standalone CLI without ANVIKSHA_API_URL)"
                        .to_owned(),
                    active_case_id: None,
                }
            }
            Err(safe_err) => SystemStatusReport {
                app_name: PLATFORM_NAME,
                app_version: env!("CARGO_PKG_VERSION"),
                environment: "unavailable".to_owned(),
                config_status: format!("INVALID OR INCOMPLETE ({safe_err})"),
                config_redacted_summary: None,
                connector_statuses: Vec::new(),
                api_connection_status: "UNAVAILABLE (configuration invalid)".to_owned(),
                evidence_storage_status: "UNAVAILABLE (configuration invalid)".to_owned(),
                database_status: "UNAVAILABLE (configuration invalid)".to_owned(),
                active_case_id: None,
            },
        }
    }

    fn execute_normal_search(
        &self,
        _kind: NormalInputKind,
        _input: &SearchInput,
    ) -> CliResult<SearchExecutionOutcome> {
        Err(CliError::BackendUnavailable {
            reason: "Search service is not configured or connected in this CLI session. Set ANVIKSHA_API_URL before executing Normal Search.".to_owned(),
        })
    }

    fn execute_deep_search(&self, _req: &DeepSearchRequest) -> CliResult<SearchExecutionOutcome> {
        Err(CliError::BackendUnavailable {
            reason: "Deep Search investigation service is not connected in this CLI session. API/engine connectivity and an active case are required.".to_owned(),
        })
    }

    fn execute_advanced_search(
        &self,
        _req: &AdvancedSearchRequest,
    ) -> CliResult<SearchExecutionOutcome> {
        Err(CliError::BackendUnavailable {
            reason: "Advanced Deep Search service is not connected in this CLI session. API/engine connectivity and provider integrations are required.".to_owned(),
        })
    }
}

/// REST-API-backed implementation of [`CliBackend`].
pub struct ApiCliBackend {
    config: CliApiConfig,
    api: AnvikshaApiClient,
    active_case_id: RwLock<Option<CaseId>>,
    capabilities: BackendCapabilities,
    inv_seq: Mutex<u64>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl ApiCliBackend {
    pub fn new(config: CliApiConfig) -> CliResult<Self> {
        let api = AnvikshaApiClient::from_config(&config)?;
        let runtime = if tokio::runtime::Handle::try_current().is_ok() {
            None
        } else {
            Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| CliError::BackendUnavailable {
                        reason: "failed initializing async CLI runtime".to_owned(),
                    })?,
            )
        };

        Ok(Self {
            config,
            api,
            active_case_id: RwLock::new(None),
            capabilities: BackendCapabilities::v1_default(),
            inv_seq: Mutex::new(1),
            runtime,
        })
    }

    /// Overrides capability declarations (primarily for testing future/enabled scopes).
    pub fn with_capabilities(mut self, capabilities: BackendCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn api_client(&self) -> &AnvikshaApiClient {
        &self.api
    }

    fn next_investigation_id(&self, prefix: &str) -> CliResult<String> {
        let mut guard = self
            .inv_seq
            .lock()
            .map_err(|_| CliError::BackendUnavailable {
                reason: "investigation counter lock poisoned".to_owned(),
            })?;
        let seq = *guard;
        *guard = guard.saturating_add(1);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(format!("cli-{prefix}-{now}-{seq}"))
    }

    fn require_selected_case(&self) -> CliResult<CaseId> {
        self.selected_case().ok_or(CliError::InvalidInput {
            field: "case",
            reason: "an active case must be explicitly selected before starting an investigation",
        })
    }

    fn run_async<F, T>(&self, fut: F) -> CliResult<T>
    where
        F: Future<Output = CliResult<T>> + Send,
        T: Send,
    {
        match &self.runtime {
            Some(rt) if tokio::runtime::Handle::try_current().is_err() => rt.block_on(fut),
            _ => std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|_| CliError::BackendUnavailable {
                                reason: "failed initializing async worker runtime".to_owned(),
                            })?
                            .block_on(fut)
                    })
                    .join()
                    .map_err(|_| CliError::BackendUnavailable {
                        reason: "async CLI worker thread panicked".to_owned(),
                    })?
            }),
        }
    }
}

impl CliBackend for ApiCliBackend {
    fn has_api_configured(&self) -> bool {
        true
    }

    fn inspect_status(&self) -> SystemStatusReport {
        let health_res = self.run_async(self.api.health());

        let (api_status, db_status) = match health_res {
            Ok(reply) => (
                format!(
                    "CONNECTED ({} | service={} v{} | status={} | req={})",
                    self.api.base_url(),
                    reply.data.service,
                    reply.data.version,
                    reply.data.status,
                    reply.request_id
                ),
                format!("API REPORTED: {}", reply.data.database_status),
            ),
            Err(err) => (
                format!("UNAVAILABLE ({}; target={})", err, self.api.base_url()),
                "UNKNOWN (API health endpoint unreachable)".to_owned(),
            ),
        };

        let connector_statuses = match self.run_async(self.api.list_deep_capabilities()) {
            Ok(reply) => reply
                .data
                .into_iter()
                .map(|cap| {
                    let (cred_state, avail_note) = match cap.diagnostics {
                        Some(diag) => (
                            format!(
                                "status={} | ok={} fail={} 429={} timeout={} partial={}",
                                diag.status,
                                diag.request_success_total,
                                diag.request_failure_total,
                                diag.rate_limit_total,
                                diag.timeout_total,
                                diag.partial_collection_total
                            ),
                            format!(
                                "{}; {}",
                                diag.api_reachability, diag.capability_availability_note
                            ),
                        ),
                        None => (
                            format!("status={}", cap.status),
                            format!("{} ({})", cap.connector_name, cap.provider_id),
                        ),
                    };
                    ConnectorConfigStatus {
                        name: Cow::Owned(cap.connector_id),
                        credential_state: Cow::Owned(cred_state),
                        availability_note: Cow::Owned(avail_note),
                    }
                })
                .collect(),
            Err(_) => Vec::new(),
        };

        SystemStatusReport {
            app_name: PLATFORM_NAME,
            app_version: env!("CARGO_PKG_VERSION"),
            environment: self.config.environment().as_str().to_owned(),
            config_status: "VALID (REST API client configured)".to_owned(),
            config_redacted_summary: Some(self.config.redacted_summary()),
            connector_statuses,
            api_connection_status: api_status,
            evidence_storage_status:
                "NOT_EXPOSED (API /api/v1/health does not expose remote vault metrics)".to_owned(),
            database_status: db_status,
            active_case_id: self.selected_case().map(|c| c.as_str().to_owned()),
        }
    }

    fn list_cases(&self) -> CliResult<Vec<ApiCaseSummary>> {
        let reply = self.run_async(self.api.list_cases())?;
        Ok(reply.data)
    }

    fn select_case(&self, case_id: &CaseId) -> CliResult<ApiCaseSummary> {
        let reply = self.run_async(self.api.get_case(case_id))?;
        let verified_id = CaseId::new(&reply.data.id).map_err(|_| CliError::ApiRequestFailed {
            status_code: None,
            error_code: "INVALID_SERVER_CASE_ID".to_owned(),
            message: "API returned syntactically invalid case identifier".to_owned(),
            request_id: Some(reply.request_id.clone()),
        })?;
        if let Ok(mut guard) = self.active_case_id.write() {
            *guard = Some(verified_id);
        }
        Ok(reply.data)
    }

    fn selected_case(&self) -> Option<CaseId> {
        self.active_case_id.read().ok().and_then(|g| g.clone())
    }

    fn create_case(&self, id: &str, code: &str, title: &str) -> CliResult<ApiCaseSummary> {
        let _ = CaseId::new(id).map_err(|_| CliError::InvalidInput {
            field: "case_id",
            reason: "case ID must match domain identifier rules",
        })?;
        let payload = CreateCasePayload {
            id: id.trim(),
            case_code: code.trim(),
            title: title.trim(),
        };
        let reply = self.run_async(self.api.create_case(&payload))?;
        Ok(reply.data)
    }

    fn deep_scope_capability(&self, scope: DeepSearchScope) -> CapabilityAvailability {
        self.capabilities.deep_scope(scope)
    }

    fn advanced_scope_capability(&self, scope: AdvancedSearchScope) -> CapabilityAvailability {
        self.capabilities.advanced_scope(scope)
    }

    fn execute_normal_search(
        &self,
        kind: NormalInputKind,
        input: &SearchInput,
    ) -> CliResult<SearchExecutionOutcome> {
        let case_id = self.require_selected_case()?;
        let inv_id = self.next_investigation_id("norm")?;
        let input_kind_str = match kind {
            NormalInputKind::PhoneNumber => "phone_number",
            NormalInputKind::Email => "email",
            NormalInputKind::Username => "username",
            NormalInputKind::ProfileUrl => "profile_url",
            NormalInputKind::PostUrl => "post_url",
        };
        let (_, raw_val) = search_input_wire(input)?;
        let payload = StartInvestigationPayload {
            investigation_id: &inv_id,
            mode: "normal_search",
            input_kind: input_kind_str,
            input_value: &raw_val,
            allowed_connectors: None,
        };
        let reply = self.run_async(self.api.start_investigation(&case_id, &payload))?;
        Ok(execution_to_outcome(
            InvestigationMode::NormalSearch,
            reply.request_id,
            reply.data,
        ))
    }

    fn execute_deep_search(&self, req: &DeepSearchRequest) -> CliResult<SearchExecutionOutcome> {
        if let CapabilityAvailability::Unsupported { reason } =
            self.deep_scope_capability(req.scope)
        {
            return Err(CliError::UnsupportedCapability {
                scope: req.scope.label(),
                reason: reason.to_owned(),
            });
        }
        if !is_valid_bluesky_search_input(&req.target.domain_input)
            && !is_valid_mastodon_search_input(&req.target.domain_input)
            && !is_valid_reddit_search_input(&req.target.domain_input)
        {
            return Err(CliError::UnsupportedCapability {
                scope: req.scope.label(),
                reason: "Only validated Bluesky, allowlisted Mastodon, or supported Reddit profile/subreddit/post targets are supported for Deep Search; refusing to downgrade to Normal Search".to_owned(),
            });
        }
        let capability = match req.scope {
            DeepSearchScope::PublicPostsAndComments => {
                if matches!(req.target.domain_input, SearchInput::PostUrl(_)) {
                    "public_comment_collection"
                } else {
                    "public_post_discovery"
                }
            }
            DeepSearchScope::EngagementInformation => "public_engagement_collection",
            DeepSearchScope::PublicMediaReferences => "public_media_references",
            DeepSearchScope::HistoricalActivity => "historical_snapshots",
            DeepSearchScope::EvidenceBackedTimeline => {
                return Err(CliError::UnsupportedCapability {
                    scope: req.scope.label(),
                    reason:
                        "Evidence-backed timeline search is unavailable over API; use case reports"
                            .to_owned(),
                });
            }
        };

        let case_id = self.require_selected_case()?;
        let inv_id = self.next_investigation_id("deep")?;
        let (input_kind, raw_val) = search_input_wire(&req.target.domain_input)?;
        let payload = StartDeepInvestigationPayload {
            investigation_id: &inv_id,
            capability,
            input_kind,
            input_value: &raw_val,
            allow_media_download: false,
            allowed_connectors: None,
        };
        let reply = self.run_async(self.api.start_deep_investigation(&case_id, &payload))?;
        Ok(execution_to_outcome(
            InvestigationMode::DeepSearch,
            reply.request_id,
            reply.data,
        ))
    }

    fn execute_advanced_search(
        &self,
        req: &AdvancedSearchRequest,
    ) -> CliResult<SearchExecutionOutcome> {
        if let CapabilityAvailability::Unsupported { reason } =
            self.advanced_scope_capability(req.scope)
        {
            return Err(CliError::UnsupportedCapability {
                scope: req.scope.label(),
                reason: reason.to_owned(),
            });
        }

        if req.scope == AdvancedSearchScope::KnownCveIntelligence
            && !matches!(req.target.domain_input, SearchInput::CveId(_))
        {
            return Err(CliError::InvalidInput {
                field: "target",
                reason: "Known CVE Intelligence strictly requires a validated CVE identifier (`CVE-YYYY-NNNN`)",
            });
        }

        let case_id = self.require_selected_case()?;
        let inv_id = self.next_investigation_id("adv")?;
        let (input_kind, raw_val) = search_input_wire(&req.target.domain_input)?;
        let payload = StartInvestigationPayload {
            investigation_id: &inv_id,
            mode: "advanced_deep_search",
            input_kind,
            input_value: &raw_val,
            allowed_connectors: None,
        };
        let reply = self.run_async(self.api.start_investigation(&case_id, &payload))?;
        Ok(execution_to_outcome(
            InvestigationMode::AdvancedDeepSearch,
            reply.request_id,
            reply.data,
        ))
    }

    fn correlate_case(&self) -> CliResult<ApiCorrelationSummary> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.correlate_case(&case_id))?;
        Ok(reply.data)
    }

    fn list_intel_entities(
        &self,
        entity_type: Option<&str>,
    ) -> CliResult<Vec<ApiIntelEntitySummary>> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.list_intel_entities(&case_id, entity_type))?;
        Ok(reply.data)
    }

    fn get_intel_entity(&self, entity_id: &str) -> CliResult<ApiIntelEntityDetail> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.get_intel_entity(&case_id, entity_id))?;
        Ok(reply.data)
    }

    fn list_intel_relationships(
        &self,
        review_state: Option<&str>,
        conflicts_only: bool,
    ) -> CliResult<Vec<ApiIntelRelationshipSummary>> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.list_intel_relationships(
            &case_id,
            review_state,
            conflicts_only,
        ))?;
        Ok(reply.data)
    }

    fn get_intel_relationship(
        &self,
        relationship_id: &str,
    ) -> CliResult<ApiIntelRelationshipDetail> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.get_intel_relationship(&case_id, relationship_id))?;
        Ok(reply.data)
    }

    fn review_intel_relationship(
        &self,
        relationship_id: &str,
        new_state: &str,
        expected_version: u64,
        reason: &str,
    ) -> CliResult<ApiIntelRelationshipSummary> {
        let case_id = self.require_selected_case()?;
        let payload = ReviewRelationshipPayload {
            review_state: new_state,
            expected_version,
            reason,
        };
        let reply = self.run_async(self.api.review_intel_relationship(
            &case_id,
            relationship_id,
            &payload,
        ))?;
        Ok(reply.data)
    }

    fn query_intel(&self, kind: &str, param: Option<&str>) -> CliResult<ApiIntelQueryResponse> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.query_intel(&case_id, kind, param))?;
        Ok(reply.data)
    }

    fn get_case_timeline(&self) -> CliResult<ApiUnifiedTimeline> {
        let case_id = self.require_selected_case()?;
        let reply = self.run_async(self.api.get_case_timeline(&case_id))?;
        Ok(reply.data)
    }
}

fn search_input_wire(input: &SearchInput) -> CliResult<(&'static str, String)> {
    match input {
        SearchInput::Username { raw, .. } => Ok(("username", raw.clone())),
        SearchInput::Email { raw, .. } => Ok(("email", raw.clone())),
        SearchInput::PhoneNumber { raw, .. } => Ok(("phone_number", raw.clone())),
        SearchInput::ProfileUrl(v) => Ok(("profile_url", v.clone())),
        SearchInput::PostUrl(v) => Ok(("post_url", v.clone())),
        SearchInput::Domain { raw, .. } => Ok(("domain", raw.clone())),
        SearchInput::IpAddress(ip) => Ok(("ip_address", ip.to_string())),
        SearchInput::CveId(v) => Ok(("cve_id", v.clone())),
        SearchInput::EvidenceReference { .. } => Err(CliError::UnsupportedCapability {
            scope: "EvidenceReference",
            reason: "evidence-reference search input is not exposed via CLI search prompts"
                .to_owned(),
        }),
    }
}

fn execution_to_outcome(
    mode: InvestigationMode,
    request_id: String,
    exec: ApiInvestigationExecution,
) -> SearchExecutionOutcome {
    let total_findings = exec.findings.len();
    let summary = if exec.partial_collection {
        let detail = if exec.incomplete_reasons.is_empty() {
            "partial/restricted collection".to_owned()
        } else {
            exec.incomplete_reasons.join("; ")
        };
        format!(
            "Dispatched {} connector(s), skipped {} connector(s), recorded {} finding(s) [PARTIAL COLLECTION: {detail}]",
            exec.connector_reports.len(),
            exec.skipped_connectors.len(),
            total_findings
        )
    } else {
        format!(
            "Dispatched {} connector(s), skipped {} connector(s), recorded {} finding(s)",
            exec.connector_reports.len(),
            exec.skipped_connectors.len(),
            total_findings
        )
    };
    SearchExecutionOutcome {
        mode,
        investigation_id: Some(exec.investigation.investigation_id.clone()),
        case_id: Some(exec.investigation.case_id.clone()),
        request_id: Some(request_id),
        status_label: exec.investigation.status.clone(),
        summary,
        connector_reports: exec.connector_reports,
        skipped_connectors: exec.skipped_connectors,
        findings: exec
            .findings
            .into_iter()
            .map(CliFindingView::from)
            .collect(),
    }
}

/// Maps Clap `ExtendedInputKind` cleanly when needed.
pub const fn is_supported_normal_input(kind: NormalInputKind) -> bool {
    matches!(
        kind,
        NormalInputKind::PhoneNumber
            | NormalInputKind::Email
            | NormalInputKind::Username
            | NormalInputKind::ProfileUrl
            | NormalInputKind::PostUrl
    )
}

#[allow(dead_code)]
const fn _assert_extended_kind(_k: ExtendedInputKind) {}
