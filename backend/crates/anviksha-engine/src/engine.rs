//! Central asynchronous Investigation Orchestration Engine.

use std::io::Cursor;
use std::sync::Arc;

use anviksha_connectors::{
    authorize_connector_execution, Connector, ConnectorError, ConnectorExecutionContext,
    ConnectorRegistry, ConnectorSearchOutcome, ConnectorStatus, DeepSearchConnector,
    NormalizedPayload, NormalizedResult,
};
use anviksha_core::{
    CollectionMetadata, EvidenceCaptureState, EvidenceId, EvidenceReference, Finding, FindingId,
    FindingPayload, FindingSpec, InvestigationIdentity, InvestigationMode, InvestigationStatus,
    SourceId, SourceTimestamp, Timestamp,
};
use anviksha_evidence::{
    CollectionMethod, CustodyEventId, CustodyLedger, EmptyPayloadPolicy, EvidenceIngestionSpec,
    EvidenceSourceOrigin, EvidenceVault, OriginalFilename,
};
use anviksha_security::{
    AccessContext, AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec,
    AuditMetadata, AuditResourceType, AuthorizationRequest, Permission, PolicyEngine,
    RequestOrigin,
};
use anviksha_storage::{
    AuditRepository, DatabasePool, EvidenceMetadataRecord, EvidenceMetadataRepository,
    FindingRepository, InvestigationRepository,
};
use serde_json::json;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::error::{EngineError, EngineResult};
use crate::request::{DeepInvestigationRequest, InvestigationRequest};
use crate::ssrf::{validate_search_input_network_policy, OutboundNetworkPolicy};

/// Execution outcome for an individual connector within an investigation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorRunState {
    Succeeded { result_count: usize },
    Failed { error: String },
    TimedOut,
    Cancelled,
}

/// Per-connector report recorded deterministically in `InvestigationOutcome`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorExecutionReport {
    pub connector_id: SourceId,
    pub status_at_dispatch: ConnectorStatus,
    pub state: ConnectorRunState,
}

/// Complete structured response returned by `InvestigationEngine::execute` or `execute_deep`.
#[derive(Debug, Clone)]
pub struct InvestigationOutcome {
    pub investigation: InvestigationIdentity,
    pub connector_reports: Vec<ConnectorExecutionReport>,
    pub skipped_connectors: Vec<(SourceId, ConnectorStatus)>,
    pub findings: Vec<Finding>,
    pub partial_collection: bool,
    pub incomplete_reasons: Vec<String>,
}

/// Shared orchestration engine coordinating security, storage, evidence, and connectors.
pub struct InvestigationEngine {
    pool: DatabasePool,
    vault: EvidenceVault,
    registry: Arc<ConnectorRegistry>,
    policy: PolicyEngine,
    network_policy: OutboundNetworkPolicy,
}

impl InvestigationEngine {
    pub fn new(
        pool: DatabasePool,
        vault: EvidenceVault,
        registry: Arc<ConnectorRegistry>,
        policy: PolicyEngine,
        network_policy: OutboundNetworkPolicy,
    ) -> Self {
        Self {
            pool,
            vault,
            registry,
            policy,
            network_policy,
        }
    }

    pub(crate) fn pool(&self) -> &DatabasePool {
        &self.pool
    }

    pub(crate) fn vault(&self) -> &EvidenceVault {
        &self.vault
    }

    pub(crate) fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    /// Lists registered Deep Search connectors and their declared capabilities from the engine registry.
    pub fn deep_capabilities_listing(&self) -> Vec<anviksha_connectors::DeepConnectorListing> {
        self.registry.list_deep()
    }

    /// Lists non-secret operational diagnostics for all registered connectors.
    pub fn connector_diagnostics_listing(&self) -> Vec<anviksha_connectors::ConnectorDiagnostics> {
        self.registry.list_diagnostics()
    }

    /// Executes an investigation end-to-end with authorization, case isolation,
    /// bounded concurrency, failure isolation, evidence capture, and finding persistence.
    pub async fn execute(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        request: InvestigationRequest,
    ) -> EngineResult<InvestigationOutcome> {
        request.validate()?;

        // 1. Authorization & case isolation via PolicyEngine (never bypassed).
        //    Writing investigation state and persisting findings requires `InvestigationManage`.
        self.policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(
                    Permission::InvestigationManage,
                    request.case_id.clone(),
                ),
            )
            .map_err(EngineError::AuthorizationDenied)?;

        let ctx_ref = access_ctx.ok_or(EngineError::AuthorizationDenied(
            anviksha_security::SecurityError::MissingAccessContext,
        ))?;

        if ctx_ref.actor().id() != &request.investigator_id {
            return Err(EngineError::InvalidRequest {
                field: "investigator_id",
                reason: "request investigator_id does not match authenticated AccessContext actor",
            });
        }

        authorize_connector_execution(&self.policy, access_ctx, &request.case_id)
            .map_err(EngineError::ConnectorFailed)?;

        // 2. Outbound endpoint / SSRF policy guard before dispatching connectors.
        validate_search_input_network_policy(
            &request.input,
            self.network_policy,
            request.scope.allow_private_network_targets,
        )
        .await?;

        let started_at = Timestamp::now_utc().map_err(EngineError::DomainViolation)?;

        // 3. Record initial audit event and investigation lifecycle state (Pending -> Running).
        let start_audit = build_engine_audit_event(
            &format!(
                "{}-start",
                bounded_prefix(request.investigation_id.as_str(), 96)
            ),
            ctx_ref,
            AuditAction::InvestigationRequested,
            &request.investigation_id.as_str(),
            &request.case_id,
            AuditDecision::Allowed,
            started_at,
            "investigation execution authorized",
            request.origin,
            &[("mode", request.scope.mode.as_str())],
        )?;
        AuditRepository::append(&self.pool, &start_audit)
            .await
            .map_err(EngineError::StorageFailed)?;

        let mut investigation = InvestigationIdentity::new(
            request.investigation_id.clone(),
            request.case_id.clone(),
            request.scope.mode,
            request.investigator_id.clone(),
            started_at,
        );
        InvestigationRepository::create(&self.pool, &investigation)
            .await
            .map_err(EngineError::StorageFailed)?;

        if is_cancelled(request.cancel.as_ref()) {
            investigation
                .transition_status(InvestigationStatus::Cancelled)
                .map_err(EngineError::DomainViolation)?;
            InvestigationRepository::update_status(
                &self.pool,
                investigation.id(),
                InvestigationStatus::Cancelled,
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            return Err(EngineError::Cancelled);
        }

        investigation
            .transition_status(InvestigationStatus::Running)
            .map_err(EngineError::DomainViolation)?;
        InvestigationRepository::update_status(
            &self.pool,
            investigation.id(),
            InvestigationStatus::Running,
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        // 4. Select compatible connectors honestly (track skipped unavailable/API_REQUIRED ones).
        let (selected, skipped_connectors) = self.select_connectors(&request);

        let conn_exec_ctx = ConnectorExecutionContext {
            case_id: request.case_id.clone(),
            investigator_id: request.investigator_id.clone(),
            collected_at: started_at,
            request_origin: request.origin,
            cancel: request.cancel.clone(),
        };

        // 5. Execute selected connectors concurrently under Semaphore bounds.
        let mut raw_outcomes = run_connectors_bounded(selected, &conn_exec_ctx, &request).await;
        // Sort deterministically by connector SourceId regardless of completion order.
        raw_outcomes.sort_by(|a, b| a.0.cmp(&b.0));

        // 6. Normalize, store evidence metadata/snapshots, and persist findings.
        let mut connector_reports = Vec::with_capacity(raw_outcomes.len());
        let mut findings = Vec::new();
        let mut any_connector_failed = false;
        let mut any_connector_succeeded = false;
        let mut any_cancelled = is_cancelled(request.cancel.as_ref());
        let mut any_restricted_or_unavailable_finding = false;
        let mut seq: usize = 0;

        for (connector_id, dispatch_status, task_result) in raw_outcomes {
            match task_result {
                ConnectorTaskResult::Ok(outcome) => {
                    any_connector_succeeded = true;
                    let result_count = outcome.results.len();
                    for norm in outcome.results {
                        seq += 1;
                        let finding = self
                            .persist_normalized_result(&request, ledger, norm, seq)
                            .await?;
                        if matches!(
                            finding.status(),
                            anviksha_core::FindingStatus::Restricted
                                | anviksha_core::FindingStatus::Unavailable
                        ) {
                            any_restricted_or_unavailable_finding = true;
                        }
                        findings.push(finding);
                    }
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::Succeeded { result_count },
                    });
                }
                ConnectorTaskResult::Err(err) => {
                    any_connector_failed = true;
                    if matches!(err, ConnectorError::ProviderUnavailable { .. })
                        && is_cancelled(request.cancel.as_ref())
                    {
                        any_cancelled = true;
                        connector_reports.push(ConnectorExecutionReport {
                            connector_id,
                            status_at_dispatch: dispatch_status,
                            state: ConnectorRunState::Cancelled,
                        });
                    } else {
                        connector_reports.push(ConnectorExecutionReport {
                            connector_id,
                            status_at_dispatch: dispatch_status,
                            state: ConnectorRunState::Failed {
                                error: err.to_string(),
                            },
                        });
                    }
                }
                ConnectorTaskResult::TimedOut => {
                    any_connector_failed = true;
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::TimedOut,
                    });
                }
                ConnectorTaskResult::Cancelled => {
                    any_cancelled = true;
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::Cancelled,
                    });
                }
            }
        }

        // 7. Compute honest terminal InvestigationStatus.
        let final_status = if any_cancelled {
            InvestigationStatus::Cancelled
        } else if any_connector_failed && !any_connector_succeeded {
            InvestigationStatus::Failed
        } else if any_connector_failed
            || any_restricted_or_unavailable_finding
            || !skipped_connectors.is_empty()
        {
            InvestigationStatus::CompletedWithRestrictions
        } else {
            InvestigationStatus::Completed
        };

        investigation
            .transition_status(final_status)
            .map_err(EngineError::DomainViolation)?;
        InvestigationRepository::update_status(&self.pool, investigation.id(), final_status)
            .await
            .map_err(EngineError::StorageFailed)?;

        let finished_at = Timestamp::now_utc().map_err(EngineError::DomainViolation)?;
        let finish_audit = build_engine_audit_event(
            &format!(
                "{}-finish",
                bounded_prefix(request.investigation_id.as_str(), 96)
            ),
            ctx_ref,
            AuditAction::AuthorizationCheck,
            &request.investigation_id.as_str(),
            &request.case_id,
            AuditDecision::Allowed,
            finished_at,
            "investigation execution finished",
            request.origin,
            &[("final_status", final_status.as_str())],
        )?;
        AuditRepository::append(&self.pool, &finish_audit)
            .await
            .map_err(EngineError::StorageFailed)?;

        if any_cancelled {
            return Err(EngineError::Cancelled);
        }

        let partial_collection = any_connector_failed
            || any_restricted_or_unavailable_finding
            || !skipped_connectors.is_empty();

        Ok(InvestigationOutcome {
            investigation,
            connector_reports,
            skipped_connectors,
            findings,
            partial_collection,
            incomplete_reasons: Vec::new(),
        })
    }

    /// Executes a capability-checked Deep Search investigation without silent downgrades.
    pub async fn execute_deep(
        &self,
        access_ctx: Option<&AccessContext>,
        ledger: &mut CustodyLedger,
        request: DeepInvestigationRequest,
    ) -> EngineResult<InvestigationOutcome> {
        request.validate()?;

        self.policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(
                    Permission::InvestigationManage,
                    request.case_id.clone(),
                ),
            )
            .map_err(EngineError::AuthorizationDenied)?;

        let ctx_ref = access_ctx.ok_or(EngineError::AuthorizationDenied(
            anviksha_security::SecurityError::MissingAccessContext,
        ))?;

        if ctx_ref.actor().id() != &request.investigator_id {
            return Err(EngineError::InvalidRequest {
                field: "investigator_id",
                reason: "request investigator_id does not match authenticated AccessContext actor",
            });
        }

        authorize_connector_execution(&self.policy, access_ctx, &request.case_id)
            .map_err(EngineError::ConnectorFailed)?;

        validate_search_input_network_policy(
            &request.query.target,
            self.network_policy,
            request.allow_private_network_targets,
        )
        .await?;

        let (selected, skipped_connectors) = self.select_deep_connectors(&request);
        if selected.is_empty() && skipped_connectors.is_empty() {
            return Err(EngineError::UnsupportedCapability {
                capability: request.query.capability.as_str(),
                reason: "no registered Deep Search connector declares support for this capability and target kind; refusing to downgrade to Normal Search".to_owned(),
            });
        }

        let started_at = Timestamp::now_utc().map_err(EngineError::DomainViolation)?;
        let start_audit = build_engine_audit_event(
            &format!(
                "{}-deep-start",
                bounded_prefix(request.investigation_id.as_str(), 90)
            ),
            ctx_ref,
            AuditAction::InvestigationRequested,
            request.investigation_id.as_str(),
            &request.case_id,
            AuditDecision::Allowed,
            started_at,
            "deep investigation execution authorized",
            request.origin,
            &[
                ("mode", InvestigationMode::DeepSearch.as_str()),
                ("capability", request.query.capability.as_str()),
            ],
        )?;
        AuditRepository::append(&self.pool, &start_audit)
            .await
            .map_err(EngineError::StorageFailed)?;

        let mut investigation = InvestigationIdentity::new(
            request.investigation_id.clone(),
            request.case_id.clone(),
            InvestigationMode::DeepSearch,
            request.investigator_id.clone(),
            started_at,
        );
        InvestigationRepository::create(&self.pool, &investigation)
            .await
            .map_err(EngineError::StorageFailed)?;

        investigation
            .transition_status(InvestigationStatus::Running)
            .map_err(EngineError::DomainViolation)?;
        InvestigationRepository::update_status(
            &self.pool,
            investigation.id(),
            InvestigationStatus::Running,
        )
        .await
        .map_err(EngineError::StorageFailed)?;

        let conn_exec_ctx = ConnectorExecutionContext {
            case_id: request.case_id.clone(),
            investigator_id: request.investigator_id.clone(),
            collected_at: started_at,
            request_origin: request.origin,
            cancel: request.cancel.clone(),
        };

        let mut raw_outcomes =
            run_deep_connectors_bounded(selected, &conn_exec_ctx, &request).await;
        raw_outcomes.sort_by(|a, b| a.0.cmp(&b.0));

        let shim_req = InvestigationRequest {
            investigation_id: request.investigation_id.clone(),
            case_id: request.case_id.clone(),
            investigator_id: request.investigator_id.clone(),
            input: request.query.target.clone(),
            scope: crate::request::InvestigationScope {
                mode: InvestigationMode::DeepSearch,
                allowed_connectors: request.allowed_connectors.clone(),
                allow_private_network_targets: request.allow_private_network_targets,
            },
            limits: request.limits,
            origin: request.origin,
            cancel: request.cancel.clone(),
        };

        let mut connector_reports = Vec::with_capacity(raw_outcomes.len());
        let mut findings = Vec::new();
        let mut any_connector_failed = false;
        let mut any_connector_succeeded = false;
        let mut any_cancelled = is_cancelled(request.cancel.as_ref());
        let mut any_restricted_or_unavailable = false;
        let mut any_partial_snapshot = false;
        let mut incomplete_reasons: Vec<String> = Vec::new();
        let mut seq: usize = 0;

        for (connector_id, dispatch_status, task_result) in raw_outcomes {
            match task_result {
                ConnectorTaskResult::Ok(outcome) => {
                    any_connector_succeeded = true;
                    let result_count = outcome.results.len();
                    for norm in outcome.results {
                        seq += 1;
                        if let NormalizedPayload::DeepSnapshot(ref snap) = norm.payload {
                            if let Some(ref comp) = snap.completeness {
                                if !comp.completed {
                                    any_partial_snapshot = true;
                                    let reason =
                                        comp.incomplete_reason.clone().unwrap_or_else(|| {
                                            "incomplete Deep Search snapshot".to_owned()
                                        });
                                    if !incomplete_reasons.contains(&reason) {
                                        incomplete_reasons.push(reason);
                                    }
                                }
                            }
                        }
                        let finding = self
                            .persist_normalized_result(&shim_req, ledger, norm, seq)
                            .await?;
                        if matches!(
                            finding.status(),
                            anviksha_core::FindingStatus::Restricted
                                | anviksha_core::FindingStatus::Unavailable
                        ) {
                            any_restricted_or_unavailable = true;
                        }
                        findings.push(finding);
                    }
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::Succeeded { result_count },
                    });
                }
                ConnectorTaskResult::Err(err) => {
                    any_connector_failed = true;
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::Failed {
                            error: err.to_string(),
                        },
                    });
                }
                ConnectorTaskResult::TimedOut => {
                    any_connector_failed = true;
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::TimedOut,
                    });
                }
                ConnectorTaskResult::Cancelled => {
                    any_cancelled = true;
                    connector_reports.push(ConnectorExecutionReport {
                        connector_id,
                        status_at_dispatch: dispatch_status,
                        state: ConnectorRunState::Cancelled,
                    });
                }
            }
        }

        let final_status = if any_cancelled {
            InvestigationStatus::Cancelled
        } else if any_connector_failed && !any_connector_succeeded {
            InvestigationStatus::Failed
        } else if any_connector_failed
            || any_restricted_or_unavailable
            || any_partial_snapshot
            || !skipped_connectors.is_empty()
        {
            InvestigationStatus::CompletedWithRestrictions
        } else {
            InvestigationStatus::Completed
        };

        investigation
            .transition_status(final_status)
            .map_err(EngineError::DomainViolation)?;
        InvestigationRepository::update_status(&self.pool, investigation.id(), final_status)
            .await
            .map_err(EngineError::StorageFailed)?;

        let finished_at = Timestamp::now_utc().map_err(EngineError::DomainViolation)?;
        let finish_audit = build_engine_audit_event(
            &format!(
                "{}-deep-finish",
                bounded_prefix(request.investigation_id.as_str(), 90)
            ),
            ctx_ref,
            AuditAction::AuthorizationCheck,
            request.investigation_id.as_str(),
            &request.case_id,
            AuditDecision::Allowed,
            finished_at,
            "deep investigation execution finished",
            request.origin,
            &[
                ("final_status", final_status.as_str()),
                (
                    "partial_collection",
                    if any_partial_snapshot {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ],
        )?;
        AuditRepository::append(&self.pool, &finish_audit)
            .await
            .map_err(EngineError::StorageFailed)?;

        if any_cancelled {
            return Err(EngineError::Cancelled);
        }

        let partial_collection = any_partial_snapshot
            || any_connector_failed
            || any_restricted_or_unavailable
            || !skipped_connectors.is_empty();

        Ok(InvestigationOutcome {
            investigation,
            connector_reports,
            skipped_connectors,
            findings,
            partial_collection,
            incomplete_reasons,
        })
    }

    /// Read-only retrieval of a persisted investigation and its findings, using the
    /// narrower `InvestigationView` and `FindingView` permissions (allowing `Auditor` access).
    pub async fn get_investigation_results(
        &self,
        access_ctx: Option<&AccessContext>,
        case_id: &anviksha_core::CaseId,
        investigation_id: &anviksha_core::InvestigationId,
    ) -> EngineResult<(InvestigationIdentity, Vec<Finding>)> {
        self.policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::InvestigationView, case_id.clone()),
            )
            .map_err(EngineError::AuthorizationDenied)?;
        self.policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::FindingView, case_id.clone()),
            )
            .map_err(EngineError::AuthorizationDenied)?;

        let inv = InvestigationRepository::get_by_id(&self.pool, investigation_id)
            .await
            .map_err(|e| match e {
                anviksha_storage::StorageError::RecordNotFound { .. } => EngineError::NotFound {
                    entity: "InvestigationIdentity",
                },
                other => EngineError::StorageFailed(other),
            })?;

        if inv.case_id() != case_id {
            return Err(EngineError::AuthorizationDenied(
                anviksha_security::SecurityError::AuthorizationDenied {
                    permission: Permission::InvestigationView,
                    reason: "investigation does not belong to authorized target case",
                },
            ));
        }

        let findings = FindingRepository::list_by_investigation(&self.pool, investigation_id)
            .await
            .map_err(EngineError::StorageFailed)?;

        Ok((inv, findings))
    }

    fn select_connectors(
        &self,
        request: &InvestigationRequest,
    ) -> (Vec<Arc<dyn Connector>>, Vec<(SourceId, ConnectorStatus)>) {
        let candidates = self.registry.matching_capability(request.input.kind());
        let mut selected = Vec::new();
        let mut skipped = Vec::new();

        for conn in candidates {
            let cid = conn.metadata().id.clone();
            if let Some(ref allowed) = request.scope.allowed_connectors {
                if !allowed.contains(&cid) {
                    continue;
                }
            }
            let status = conn.status();
            if !status.can_execute() {
                skipped.push((cid, status));
                continue;
            }
            if selected.len() < request.limits.max_connectors {
                selected.push(conn);
            }
        }

        (selected, skipped)
    }

    fn select_deep_connectors(
        &self,
        request: &DeepInvestigationRequest,
    ) -> (
        Vec<Arc<dyn DeepSearchConnector>>,
        Vec<(SourceId, ConnectorStatus)>,
    ) {
        let candidates = self
            .registry
            .matching_deep_capability(request.query.capability, request.query.target.kind());
        let mut selected = Vec::new();
        let mut skipped = Vec::new();

        for conn in candidates {
            if !conn.accepts_target(&request.query.target) {
                continue;
            }
            let cid = conn.metadata().id.clone();
            if let Some(ref allowed) = request.allowed_connectors {
                if !allowed.contains(&cid) {
                    continue;
                }
            }
            let status = conn.status();
            if !status.can_execute() {
                skipped.push((cid, status));
                continue;
            }
            if selected.len() < request.limits.max_connectors {
                selected.push(conn);
            }
        }

        (selected, skipped)
    }

    async fn persist_normalized_result(
        &self,
        request: &InvestigationRequest,
        ledger: &mut CustodyLedger,
        norm: NormalizedResult,
        seq: usize,
    ) -> EngineResult<Finding> {
        let inv_prefix = bounded_prefix(request.investigation_id.as_str(), 90);
        let finding_id = FindingId::new(format!("{inv_prefix}-f-{seq}"))
            .map_err(EngineError::DomainViolation)?;

        let summary_text = summarize_normalized_payload(&norm.payload);
        let finding_payload = to_core_payload(&norm.payload, &summary_text);

        let evidence = if norm.status.asserts_data_presence() {
            if let (Some(existing_ev_id), Some(existing_sha)) =
                (norm.evidence_id.clone(), norm.evidence_sha256.clone())
            {
                let existing_meta =
                    EvidenceMetadataRepository::get_by_id(&self.pool, &existing_ev_id)
                        .await
                        .map_err(EngineError::StorageFailed)?;
                let byte_len = match existing_meta.evidence.capture_state() {
                    EvidenceCaptureState::Captured { byte_len, .. } => *byte_len,
                    EvidenceCaptureState::NoPayloadCaptured { .. } => 0,
                };
                EvidenceReference::captured(
                    existing_ev_id,
                    existing_sha,
                    byte_len,
                    Some("application/json"),
                    None,
                )
                .map_err(EngineError::DomainViolation)?
            } else {
                let ev_id = EvidenceId::new(format!("{inv_prefix}-ev-{seq}"))
                    .map_err(EngineError::DomainViolation)?;
                let custody_id = CustodyEventId::new(format!("{inv_prefix}-ce-{seq}"))
                    .map_err(EngineError::EvidenceFailed)?;
                let snapshot = serialize_observation_snapshot(&norm);
                let orig_name = OriginalFilename::new(format!(
                    "{}-observation-{seq}.json",
                    norm.connector_id.as_str()
                ))
                .map_err(EngineError::EvidenceFailed)?;
                let completeness_notes = build_evidence_completeness_notes(&norm.payload);

                let prov = self
                    .vault
                    .ingest_stream(
                        &self.pool,
                        ledger,
                        EvidenceIngestionSpec {
                            evidence_id: ev_id.clone(),
                            case_id: request.case_id.clone(),
                            original_filename: orig_name,
                            media_type: Some("application/json".to_owned()),
                            source_locator: Some(norm.source.locator().clone()),
                            collected_at: norm.collected_at,
                            source_timestamp: norm.source_timestamp.clone(),
                            collector_id: request.investigator_id.clone(),
                            collection_method: map_data_origin_to_collection_method(
                                norm.source.data_origin(),
                            ),
                            origin: map_data_origin_to_vault(norm.source.data_origin()),
                            parent_evidence_id: None,
                            notes: completeness_notes,
                        },
                        Cursor::new(snapshot.as_bytes()),
                        EmptyPayloadPolicy::Reject,
                        request.origin,
                        custody_id,
                    )
                    .await
                    .map_err(EngineError::EvidenceFailed)?;

                EvidenceReference::captured(
                    ev_id,
                    prov.sha256,
                    prov.byte_len,
                    Some("application/json"),
                    None,
                )
                .map_err(EngineError::DomainViolation)?
            }
        } else {
            let ev_id = EvidenceId::new(format!("{inv_prefix}-ev-{seq}"))
                .map_err(EngineError::DomainViolation)?;
            let reason = match &norm.payload {
                NormalizedPayload::Absent { .. } => "source queried cleanly; record not found",
                NormalizedPayload::Restricted { .. } => "access restricted by source",
                NormalizedPayload::Unavailable { .. } => "source unavailable during collection",
                _ => "no payload bytes captured",
            };
            let ev_ref = EvidenceReference::no_payload(ev_id, reason)
                .map_err(EngineError::DomainViolation)?;
            EvidenceMetadataRepository::create(
                &self.pool,
                &EvidenceMetadataRecord {
                    case_id: request.case_id.clone(),
                    evidence: ev_ref.clone(),
                    data_origin: norm.source.data_origin(),
                    created_at: norm.collected_at,
                },
            )
            .await
            .map_err(EngineError::StorageFailed)?;
            ev_ref
        };

        let collection = CollectionMetadata::new(
            norm.collected_at,
            request.investigator_id.clone(),
            request.investigation_id.clone(),
            request.scope.mode,
            norm.source_timestamp,
            "0.1.0",
        )
        .map_err(EngineError::DomainViolation)?;

        let finding = Finding::try_new(FindingSpec {
            id: finding_id,
            case_id: request.case_id.clone(),
            finding_type: norm.finding_type,
            source: norm.source,
            collection,
            confidence: norm.confidence,
            evidence,
            status: norm.status,
            severity: norm.severity,
            payload: finding_payload,
        })
        .map_err(EngineError::DomainViolation)?;

        FindingRepository::create(&self.pool, &finding)
            .await
            .map_err(EngineError::StorageFailed)?;

        Ok(finding)
    }
}

enum ConnectorTaskResult {
    Ok(ConnectorSearchOutcome),
    Err(ConnectorError),
    TimedOut,
    Cancelled,
}

async fn run_connectors_bounded(
    connectors: Vec<Arc<dyn Connector>>,
    ctx: &ConnectorExecutionContext,
    request: &InvestigationRequest,
) -> Vec<(SourceId, ConnectorStatus, ConnectorTaskResult)> {
    let sem = Arc::new(Semaphore::new(request.limits.max_concurrency));
    let mut join_set = JoinSet::new();

    for conn in connectors {
        let sem = Arc::clone(&sem);
        let ctx_cloned = ctx.clone();
        let input_cloned = request.input.clone();
        let per_timeout = request.limits.per_connector_timeout;
        let cancel_rx = request.cancel.clone();

        join_set.spawn(async move {
            let cid = conn.metadata().id.clone();
            let dispatch_status = conn.status();

            if is_cancelled(cancel_rx.as_ref()) {
                return (cid, dispatch_status, ConnectorTaskResult::Cancelled);
            }

            let Ok(_permit) = sem.acquire_owned().await else {
                return (
                    cid,
                    dispatch_status,
                    ConnectorTaskResult::Err(ConnectorError::ProviderUnavailable {
                        connector_id: conn.metadata().id.clone(),
                        reason: "concurrency semaphore closed",
                    }),
                );
            };

            let outcome = match cancel_rx {
                Some(mut rx) => {
                    tokio::select! {
                        res = tokio::time::timeout(per_timeout, conn.search(&ctx_cloned, &input_cloned)) => {
                            match res {
                                Ok(Ok(ok)) => ConnectorTaskResult::Ok(ok),
                                Ok(Err(e)) => ConnectorTaskResult::Err(e),
                                Err(_) => ConnectorTaskResult::TimedOut,
                            }
                        }
                        _ = wait_until_cancelled(&mut rx) => ConnectorTaskResult::Cancelled,
                    }
                }
                None => {
                    match tokio::time::timeout(per_timeout, conn.search(&ctx_cloned, &input_cloned)).await {
                        Ok(Ok(ok)) => ConnectorTaskResult::Ok(ok),
                        Ok(Err(e)) => ConnectorTaskResult::Err(e),
                        Err(_) => ConnectorTaskResult::TimedOut,
                    }
                }
            };

            (cid, dispatch_status, outcome)
        });
    }

    let mut collected = Vec::new();
    let collect_fut = async {
        while let Some(joined) = join_set.join_next().await {
            if let Ok(item) = joined {
                collected.push(item);
            }
        }
    };

    let _ = tokio::time::timeout(request.limits.total_timeout, collect_fut).await;
    collected
}

async fn run_deep_connectors_bounded(
    connectors: Vec<Arc<dyn DeepSearchConnector>>,
    ctx: &ConnectorExecutionContext,
    request: &DeepInvestigationRequest,
) -> Vec<(SourceId, ConnectorStatus, ConnectorTaskResult)> {
    let sem = Arc::new(Semaphore::new(request.limits.max_concurrency));
    let mut join_set = JoinSet::new();

    for conn in connectors {
        let sem = Arc::clone(&sem);
        let ctx_cloned = ctx.clone();
        let query_cloned = request.query.clone();
        let per_timeout = request.limits.per_connector_timeout;
        let cancel_rx = request.cancel.clone();

        join_set.spawn(async move {
            let cid = conn.metadata().id.clone();
            let dispatch_status = conn.status();

            if is_cancelled(cancel_rx.as_ref()) {
                return (cid, dispatch_status, ConnectorTaskResult::Cancelled);
            }

            let Ok(_permit) = sem.acquire_owned().await else {
                return (
                    cid,
                    dispatch_status,
                    ConnectorTaskResult::Err(ConnectorError::ProviderUnavailable {
                        connector_id: conn.metadata().id.clone(),
                        reason: "concurrency semaphore closed",
                    }),
                );
            };

            let outcome = match cancel_rx {
                Some(mut rx) => {
                    tokio::select! {
                        res = tokio::time::timeout(per_timeout, conn.collect_deep(&ctx_cloned, &query_cloned)) => {
                            match res {
                                Ok(Ok(deep_out)) => ConnectorTaskResult::Ok(ConnectorSearchOutcome {
                                    connector_id: deep_out.connector_id,
                                    connector_status: deep_out.connector_status,
                                    results: deep_out.normalized_results,
                                    notes: deep_out.notes,
                                }),
                                Ok(Err(e)) => {
                                    if matches!(&e, ConnectorError::ProviderUnavailable { reason, .. } if reason.contains("cancelled")) {
                                        ConnectorTaskResult::Cancelled
                                    } else {
                                        ConnectorTaskResult::Err(e)
                                    }
                                }
                                Err(_) => ConnectorTaskResult::TimedOut,
                            }
                        }
                        _ = wait_until_cancelled(&mut rx) => ConnectorTaskResult::Cancelled,
                    }
                }
                None => {
                    match tokio::time::timeout(per_timeout, conn.collect_deep(&ctx_cloned, &query_cloned)).await {
                        Ok(Ok(deep_out)) => ConnectorTaskResult::Ok(ConnectorSearchOutcome {
                            connector_id: deep_out.connector_id,
                            connector_status: deep_out.connector_status,
                            results: deep_out.normalized_results,
                            notes: deep_out.notes,
                        }),
                        Ok(Err(e)) => ConnectorTaskResult::Err(e),
                        Err(_) => ConnectorTaskResult::TimedOut,
                    }
                }
            };

            (cid, dispatch_status, outcome)
        });
    }

    let mut collected = Vec::new();
    let collect_fut = async {
        while let Some(joined) = join_set.join_next().await {
            if let Ok(item) = joined {
                collected.push(item);
            }
        }
    };

    let _ = tokio::time::timeout(request.limits.total_timeout, collect_fut).await;
    collected
}

fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
    cancel.is_some_and(|rx| *rx.borrow())
}

async fn wait_until_cancelled(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn bounded_prefix(s: &str, max_len: usize) -> &str {
    if s.len() <= max_len {
        s
    } else {
        &s[..max_len]
    }
}

fn map_data_origin_to_vault(origin: anviksha_core::DataOrigin) -> EvidenceSourceOrigin {
    match origin {
        anviksha_core::DataOrigin::PublicWeb => EvidenceSourceOrigin::PublicWeb,
        anviksha_core::DataOrigin::PublicRegistry => EvidenceSourceOrigin::PublicRegistry,
        anviksha_core::DataOrigin::AuthorizedApi => EvidenceSourceOrigin::AuthorizedApi,
        anviksha_core::DataOrigin::AccountOwnerExport => EvidenceSourceOrigin::AccountOwnerExport,
        anviksha_core::DataOrigin::LegalSubmission => EvidenceSourceOrigin::LegalSubmission,
    }
}

fn map_data_origin_to_collection_method(origin: anviksha_core::DataOrigin) -> CollectionMethod {
    match origin {
        anviksha_core::DataOrigin::PublicWeb => CollectionMethod::HttpCapture,
        anviksha_core::DataOrigin::PublicRegistry => CollectionMethod::RegistryLookup,
        anviksha_core::DataOrigin::AuthorizedApi => CollectionMethod::AuthorizedApiPull,
        anviksha_core::DataOrigin::AccountOwnerExport => CollectionMethod::OwnerExportImport,
        anviksha_core::DataOrigin::LegalSubmission => CollectionMethod::InvestigatorSubmission,
    }
}

fn summarize_normalized_payload(payload: &NormalizedPayload) -> String {
    match payload {
        NormalizedPayload::Profile(p) => format!(
            "Profile observation (handle={})",
            p.handle.as_deref().unwrap_or("unavailable")
        ),
        NormalizedPayload::Post(p) => format!(
            "Post observation (author={})",
            p.author_handle.as_deref().unwrap_or("unavailable")
        ),
        NormalizedPayload::Infrastructure(i) => format!(
            "Infrastructure/CVE observation (cve={})",
            i.cve_id.as_deref().unwrap_or("none")
        ),
        NormalizedPayload::EvidenceRecord { sha256, .. } => format!(
            "Authorized evidence record (sha256_present={})",
            sha256.is_some()
        ),
        NormalizedPayload::DeepSnapshot(s) => format!(
            "Deep snapshot (id={}, posts={}, comments={}, media={}, revisions={})",
            s.snapshot_id,
            s.posts.len(),
            s.comments.len(),
            s.media_references.len(),
            s.revisions.len()
        ),
        NormalizedPayload::Historical(h) => format!(
            "Historical observation (subject={}, revisions={}, imported={})",
            h.subject_id,
            h.revisions.len(),
            h.imported_from_authorized_evidence
        ),
        NormalizedPayload::Absent { query_target } => {
            format!("Source returned NOT_FOUND for target `{query_target}`")
        }
        NormalizedPayload::Restricted { reason, .. } => reason.clone(),
        NormalizedPayload::Unavailable { reason } => reason.clone(),
    }
}

fn to_core_payload(payload: &NormalizedPayload, summary: &str) -> FindingPayload {
    match payload {
        NormalizedPayload::Profile(_)
        | NormalizedPayload::Post(_)
        | NormalizedPayload::Infrastructure(_)
        | NormalizedPayload::EvidenceRecord { .. }
        | NormalizedPayload::DeepSnapshot(_)
        | NormalizedPayload::Historical(_) => FindingPayload::Present {
            summary: summary.to_owned(),
            attributes: Vec::new(),
        },
        NormalizedPayload::Absent { query_target } => FindingPayload::Absent {
            query_target: query_target.clone(),
        },
        NormalizedPayload::Restricted {
            reason,
            required_authorization,
        } => FindingPayload::Restricted {
            reason: reason.clone(),
            required_authorization: required_authorization.clone(),
        },
        NormalizedPayload::Unavailable { reason } => FindingPayload::Unavailable {
            reason: reason.clone(),
        },
    }
}

fn build_evidence_completeness_notes(payload: &NormalizedPayload) -> Option<String> {
    let NormalizedPayload::DeepSnapshot(snap) = payload else {
        return None;
    };
    let comp = snap.completeness.as_ref()?;
    let raw = if comp.completed {
        format!(
            "collection_status=COMPLETE; pages={}/{}; accepted={}/{}; dupes={}",
            comp.pages_collected,
            comp.pages_requested,
            comp.records_accepted,
            comp.records_received,
            comp.duplicates_skipped
        )
    } else {
        format!(
            "collection_status=PARTIAL; pages={}/{}; accepted={}/{}; dupes={}; reason={}",
            comp.pages_collected,
            comp.pages_requested,
            comp.records_accepted,
            comp.records_received,
            comp.duplicates_skipped,
            comp.incomplete_reason
                .as_deref()
                .unwrap_or("incomplete collection")
        )
    };
    Some(truncate_safe_ascii(&raw, 250))
}

fn truncate_safe_ascii(input: &str, max_len: usize) -> String {
    if input.len() <= max_len {
        return input.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn serialize_observation_snapshot(norm: &NormalizedResult) -> String {
    let source_ts = match &norm.source_timestamp {
        SourceTimestamp::Available {
            timestamp,
            raw_original,
            ..
        } => json!({
            "state": "AVAILABLE",
            "utc": timestamp.to_rfc3339(),
            "raw": raw_original,
        }),
        SourceTimestamp::Unavailable { reason } => json!({
            "state": "UNAVAILABLE",
            "reason": format!("{reason:?}"),
        }),
    };

    let structured_payload = match &norm.payload {
        NormalizedPayload::DeepSnapshot(snap) => serde_json::to_value(snap)
            .unwrap_or_else(|_| json!({ "snapshot_id": snap.snapshot_id })),
        NormalizedPayload::Historical(hist) => {
            serde_json::to_value(hist).unwrap_or_else(|_| json!({ "subject_id": hist.subject_id }))
        }
        NormalizedPayload::Profile(p) => json!({
            "kind": "PROFILE",
            "handle": p.handle,
            "display_name": p.display_name,
            "profile_url": p.profile_url.as_ref().map(|u| u.as_str()),
            "account_id": p.account_id,
        }),
        NormalizedPayload::Post(p) => json!({
            "kind": "POST",
            "post_url": p.post_url.as_ref().map(|u| u.as_str()),
            "author_handle": p.author_handle,
        }),
        NormalizedPayload::Infrastructure(i) => json!({
            "kind": "INFRASTRUCTURE",
            "target": i.target,
            "cve_id": i.cve_id,
            "references": i.references.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
        }),
        NormalizedPayload::EvidenceRecord {
            sha256,
            byte_len,
            data_origin,
            notes,
            ..
        } => json!({
            "kind": "EVIDENCE_RECORD",
            "sha256": sha256.as_ref().map(|s| s.as_str()),
            "byte_len": byte_len,
            "data_origin": format!("{data_origin:?}"),
            "notes": notes,
        }),
        _ => serde_json::Value::Null,
    };

    json!({
        "connector_id": norm.connector_id.as_str(),
        "status": norm.status.as_str(),
        "source_name": norm.source.source_name(),
        "source_locator": norm.source.locator().as_str(),
        "collected_at": norm.collected_at.to_rfc3339(),
        "source_timestamp": source_ts,
        "summary": summarize_normalized_payload(&norm.payload),
        "structured_payload": structured_payload,
    })
    .to_string()
}

#[allow(clippy::too_many_arguments)]
fn build_engine_audit_event(
    event_id: &str,
    ctx: &AccessContext,
    action: AuditAction,
    resource_id: &str,
    case_id: &anviksha_core::CaseId,
    decision: AuditDecision,
    timestamp: Timestamp,
    reason: &str,
    origin: RequestOrigin,
    metadata_pairs: &[(&str, &str)],
) -> EngineResult<AuditEvent> {
    let mut meta = AuditMetadata::new();
    for (k, v) in metadata_pairs {
        let _ = meta.insert(*k, *v);
    }
    AuditEvent::try_new(AuditEventSpec {
        event_id: AuditEventId::new(event_id).map_err(|e| EngineError::InvalidRequest {
            field: "audit.event_id",
            reason: match e {
                anviksha_security::SecurityError::InvalidAuditData { reason, .. } => reason,
                _ => "invalid audit event id",
            },
        })?,
        actor_id: Some(ctx.actor().id().clone()),
        action,
        resource_type: AuditResourceType::Investigation,
        resource_id: Some(resource_id.to_owned()),
        case_id: Some(case_id.clone()),
        decision,
        timestamp,
        reason: reason.to_owned(),
        origin,
        metadata: meta,
    })
    .map_err(EngineError::AuthorizationDenied)
}
