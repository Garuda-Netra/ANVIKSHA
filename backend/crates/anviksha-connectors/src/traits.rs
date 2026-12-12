//! Common async connector interface and security boundary helpers.

use anviksha_core::{CaseId, InvestigatorId, Timestamp};
use anviksha_security::{
    AccessContext, AuthorizationRequest, Permission, PolicyEngine, RequestOrigin,
};
use async_trait::async_trait;
use tokio::sync::watch;

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::SearchInput;
use crate::result::ConnectorSearchOutcome;
use crate::status::{ConnectorDiagnostics, ConnectorMetadata, ConnectorStatus, HealthCheckResult};

/// Per-execution context passed into a connector search call.
///
/// Contains case/investigator provenance and cancellation signal; never carries
/// unrelated providers' API keys.
#[derive(Debug, Clone)]
pub struct ConnectorExecutionContext {
    pub case_id: CaseId,
    pub investigator_id: InvestigatorId,
    pub collected_at: Timestamp,
    pub request_origin: RequestOrigin,
    pub cancel: Option<watch::Receiver<bool>>,
}

/// Common abstraction implemented by all ANVIKSHA data source connectors.
#[async_trait]
pub trait Connector: Send + Sync {
    /// Static metadata and capability declarations.
    fn metadata(&self) -> &ConnectorMetadata;

    /// Current operational status (`ACTIVE`, `LIMITED`, `API_REQUIRED`, `EVIDENCE_IMPORT`, `UNAVAILABLE`).
    fn status(&self) -> ConnectorStatus;

    /// Validates connector configuration and credentials without making live requests.
    fn validate_config(&self) -> ConnectorResult<()>;

    /// Verifies live availability where applicable and updates status honestly.
    async fn health_check(&self) -> ConnectorResult<HealthCheckResult>;

    /// Executes a validated search input and returns provenance-preserving normalized results.
    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome>;

    /// Returns secret-free runtime diagnostics distinguishing reachability from capability support.
    fn diagnostics(&self) -> ConnectorDiagnostics {
        let meta = self.metadata();
        let status = self.status();
        ConnectorDiagnostics {
            connector_id: meta.id.clone(),
            status,
            api_reachability: match status {
                ConnectorStatus::Active => "REACHABLE",
                ConnectorStatus::Limited => "LIMITED_OR_UNPROBED",
                ConnectorStatus::EvidenceImport => "LOCAL_STORAGE",
                ConnectorStatus::ApiRequired => "API_KEY_REQUIRED",
                ConnectorStatus::Unavailable => "UNAVAILABLE",
            },
            last_successful_health_check: None,
            last_collection_attempt: None,
            last_successful_collection: None,
            request_success_total: 0,
            request_failure_total: 0,
            rate_limit_total: 0,
            timeout_total: 0,
            partial_collection_total: 0,
            capability_availability_note:
                "Health reachability does not guarantee all individual search capabilities",
        }
    }
}

/// Application-boundary security check required before executing any connector for a case.
///
/// Future investigation engine orchestration must invoke this prior to running connectors.
pub fn authorize_connector_execution(
    policy: &PolicyEngine,
    access_ctx: Option<&AccessContext>,
    case_id: &CaseId,
) -> ConnectorResult<()> {
    policy
        .enforce(
            access_ctx,
            &AuthorizationRequest::for_case(Permission::InvestigationManage, case_id.clone()),
        )
        .map(|_| ())
        .map_err(ConnectorError::AuthorizationDenied)
}

/// Application-boundary security check required before modifying connector settings/keys.
pub fn authorize_connector_configuration(
    policy: &PolicyEngine,
    access_ctx: Option<&AccessContext>,
) -> ConnectorResult<()> {
    policy
        .enforce(
            access_ctx,
            &AuthorizationRequest::global(Permission::ConnectorConfigure),
        )
        .map(|_| ())
        .map_err(ConnectorError::AuthorizationDenied)
}
