//! Versioned Axum REST router and endpoint handlers for `anviksha-api`.

use std::collections::BTreeMap;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};

use anviksha_connectors::DeepCollectionQuery;
use anviksha_core::{
    CaseId, CaseIdentity, CaseStatus, InvestigationId, InvestigationMode, Timestamp,
};
use anviksha_engine::{
    CollectionLimits, CrossPlatformQueryKind, DeepInvestigationRequest, InvestigationRequest,
    InvestigationScope,
};
use anviksha_intel::{EntityId, RelationshipId};
use anviksha_reports::{
    ReportBuildRequest, ReportBuilder, ReportExporter, ReportFormat, ReportId, ReportStatus,
};
use anviksha_security::{AuthorizationRequest, Permission};
use anviksha_storage::{
    CaseMembershipRepository, CaseRepository, FindingRepository, InvestigationRepository,
};

use crate::dto::{
    CaseResponseDto, CreateCaseRequestDto, DeepCapabilityItemDto, DeepConnectorCapabilitiesDto,
    DeepConnectorDiagnosticsDto, DeepInvestigationExecutionResponseDto, FindingResponseDto,
    GenerateReportRequestDto, GeneratedReportResponseDto, HealthResponseDto, IntelEntityDetailDto,
    IntelEntityDto, IntelQueryParamsDto, IntelQueryResponseDto, IntelRelationshipDetailDto,
    IntelRelationshipDto, InvestigationDetailResponseDto, InvestigationExecutionResponseDto,
    InvestigationResponseDto, ListEntitiesQueryDto, ListRelationshipsQueryDto,
    ReviewRelationshipRequestDto, RunCorrelationResponseDto, SessionIdentityResponseDto,
    StartDeepInvestigationRequestDto, StartInvestigationRequestDto, UnifiedTimelineResponseDto,
};
use crate::error::{error_envelope, ok_envelope, ApiError, RequestId};
use crate::openapi::build_openapi_spec;
use crate::security::{
    concurrency_and_timeout_middleware, cors_allowlist_middleware,
    request_id_and_security_headers_middleware,
};
use crate::state::ApiState;

/// Builds the complete security-hardened Axum `Router`.
pub fn build_router(state: ApiState) -> Router {
    let max_body = state.security.max_body_bytes;

    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/openapi.json", get(openapi_handler))
        .route("/api/v1/auth/session", get(auth_session_handler))
        .route(
            "/api/v1/deep-investigations/capabilities",
            get(list_deep_capabilities_handler),
        )
        .route(
            "/api/v1/cases",
            post(create_case_handler).get(list_cases_handler),
        )
        .route("/api/v1/cases/{case_id}", get(get_case_handler))
        .route(
            "/api/v1/cases/{case_id}/investigations",
            post(start_investigation_handler).get(list_investigations_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/deep-investigations",
            post(start_deep_investigation_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/investigations/{investigation_id}",
            get(get_investigation_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/findings",
            get(list_case_findings_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/correlate",
            post(correlate_case_intel_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/entities",
            get(list_case_entities_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/entities/{entity_id}",
            get(get_case_entity_detail_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/relationships",
            get(list_case_relationships_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/relationships/{relationship_id}",
            get(get_case_relationship_detail_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/relationships/{relationship_id}/review",
            post(review_relationship_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/intel/query",
            get(query_case_intel_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/timeline",
            get(get_case_timeline_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/reports",
            post(generate_report_handler),
        )
        .route(
            "/api/v1/cases/{case_id}/reports/{report_id}",
            get(get_report_handler),
        )
        .fallback(unsupported_route_handler)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            concurrency_and_timeout_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors_allowlist_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_id_and_security_headers_middleware,
        ))
        .with_state(state)
}

async fn health_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
) -> Response {
    match state.pool.health_check().await {
        Ok(_) => ok_envelope(
            StatusCode::OK,
            &req_id,
            HealthResponseDto {
                status: "healthy",
                service: "anviksha-api",
                version: env!("CARGO_PKG_VERSION"),
                database_status: "healthy",
            },
        ),
        Err(_) => ok_envelope(
            StatusCode::SERVICE_UNAVAILABLE,
            &req_id,
            HealthResponseDto {
                status: "degraded",
                service: "anviksha-api",
                version: env!("CARGO_PKG_VERSION"),
                database_status: "unavailable",
            },
        ),
    }
}

async fn openapi_handler(Extension(req_id): Extension<RequestId>) -> Response {
    ok_envelope(StatusCode::OK, &req_id, build_openapi_spec())
}

async fn auth_session_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    match state.auth.authenticate(&headers).await {
        Ok(ctx) => ok_envelope(
            StatusCode::OK,
            &req_id,
            SessionIdentityResponseDto {
                investigator_id: ctx.actor().id().as_str().to_owned(),
                username: ctx.actor().username().to_owned(),
                role: ctx.actor().role().as_str(),
                active: ctx.actor().is_active(),
                authorized_case_ids: ctx
                    .authorized_cases()
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect(),
            },
        ),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_deep_capabilities_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = state.auth.authenticate(&headers).await {
        return err.into_response_with_id(&req_id);
    }
    let diag_map: BTreeMap<String, _> = state
        .engine
        .connector_diagnostics_listing()
        .into_iter()
        .map(|d| (d.connector_id.as_str().to_owned(), d))
        .collect();
    let list: Vec<DeepConnectorCapabilitiesDto> = state
        .engine
        .deep_capabilities_listing()
        .into_iter()
        .map(|entry| {
            let diagnostics = diag_map
                .get(entry.metadata.id.as_str())
                .map(DeepConnectorDiagnosticsDto::from);
            DeepConnectorCapabilitiesDto {
                connector_id: entry.metadata.id.as_str().to_owned(),
                connector_name: entry.metadata.name,
                provider_id: entry.metadata.provider_id,
                status: entry.status.as_str(),
                capabilities: entry
                    .deep_capabilities
                    .into_iter()
                    .map(|c| DeepCapabilityItemDto {
                        capability: c.capability.as_str(),
                        supported: c.supported,
                        media_download_permitted: c.media_download_permitted,
                        description: c.description,
                        limitation_note: c.limitation_note,
                    })
                    .collect(),
                diagnostics,
            }
        })
        .collect();
    ok_envelope(StatusCode::OK, &req_id, list)
}

async fn unsupported_route_handler(Extension(req_id): Extension<RequestId>) -> Response {
    error_envelope(
        StatusCode::NOT_FOUND,
        "UNSUPPORTED_ENDPOINT",
        "the requested endpoint or method is not implemented in this API version",
        &req_id,
    )
}

async fn create_case_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<CreateCaseRequestDto>, JsonRejection>,
) -> Response {
    match create_case_inner(&state, &headers, payload).await {
        Ok(dto) => ok_envelope(StatusCode::CREATED, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn create_case_inner(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Result<Json<CreateCaseRequestDto>, JsonRejection>,
) -> Result<CaseResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::global(Permission::CaseCreate),
    )?;

    let Json(req) = payload.map_err(ApiError::from)?;
    let case_id = CaseId::new(&req.id)?;
    let now = Timestamp::now_utc()?;

    // Never trust client-supplied investigator IDs; derive lead from verified AccessContext.
    let case = CaseIdentity::new(
        case_id,
        req.case_code,
        req.title,
        ctx.actor().id().clone(),
        CaseStatus::Open,
        now,
    )?;

    let mut tx = state.pool.begin_tx().await?;
    CaseRepository::create(&mut tx, &case).await?;
    CaseMembershipRepository::grant(&mut tx, case.id(), ctx.actor().id(), now).await?;
    tx.commit().await?;
    Ok(CaseResponseDto::from(&case))
}

async fn list_cases_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    match list_cases_inner(&state, &headers).await {
        Ok(list) => ok_envelope(StatusCode::OK, &req_id, list),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_cases_inner(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<Vec<CaseResponseDto>, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let all_cases = CaseRepository::list_all(&state.pool).await?;

    let authorized_cases = all_cases
        .iter()
        .filter(|case| {
            state
                .policy
                .enforce(
                    Some(&ctx),
                    &AuthorizationRequest::for_case(Permission::CaseView, case.id().clone()),
                )
                .is_ok()
        })
        .map(CaseResponseDto::from)
        .collect();

    Ok(authorized_cases)
}

async fn get_case_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
) -> Response {
    match get_case_inner(&state, &headers, &raw_case_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_case_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
) -> Result<CaseResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::CaseView, case_id.clone()),
    )?;

    let case = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    Ok(CaseResponseDto::from(&case))
}

async fn start_investigation_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    payload: Result<Json<StartInvestigationRequestDto>, JsonRejection>,
) -> Response {
    match start_investigation_inner(&state, &headers, &raw_case_id, payload).await {
        Ok(dto) => ok_envelope(StatusCode::CREATED, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn start_investigation_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    payload: Result<Json<StartInvestigationRequestDto>, JsonRejection>,
) -> Result<InvestigationExecutionResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::InvestigationManage, case_id.clone()),
    )?;

    let Json(req) = payload.map_err(ApiError::from)?;
    let investigation_id = InvestigationId::new(&req.investigation_id)?;
    let mode = req.parse_mode()?;
    if mode == InvestigationMode::DeepSearch {
        return Err(ApiError::BadRequest {
            code: "DEEP_SEARCH_ROUTE_REQUIRED",
            message: "Deep Search investigations must use POST /api/v1/cases/{case_id}/deep-investigations with an explicit capability".to_owned(),
        });
    }
    let input = req.parse_search_input()?;
    let allowed_connectors = req.parse_allowed_connectors()?;

    // Ensure case exists before launching orchestration.
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;

    let engine_req = InvestigationRequest {
        investigation_id,
        case_id,
        investigator_id: ctx.actor().id().clone(),
        input,
        scope: InvestigationScope {
            mode,
            allowed_connectors,
            allow_private_network_targets: false,
        },
        limits: CollectionLimits::default(),
        origin: anviksha_security::RequestOrigin::Api,
        cancel: None,
    };

    let mut ledger = state.custody_ledger.lock().await;
    let outcome = state
        .engine
        .execute(Some(&ctx), &mut ledger, engine_req)
        .await?;
    Ok(InvestigationExecutionResponseDto::from(&outcome))
}

async fn start_deep_investigation_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    payload: Result<Json<StartDeepInvestigationRequestDto>, JsonRejection>,
) -> Response {
    match start_deep_investigation_inner(&state, &headers, &raw_case_id, payload).await {
        Ok(dto) => ok_envelope(StatusCode::CREATED, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn start_deep_investigation_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    payload: Result<Json<StartDeepInvestigationRequestDto>, JsonRejection>,
) -> Result<DeepInvestigationExecutionResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::InvestigationManage, case_id.clone()),
    )?;

    let Json(req) = payload.map_err(ApiError::from)?;
    let investigation_id = InvestigationId::new(&req.investigation_id)?;
    let capability = req.parse_capability()?;
    let target = req.parse_search_input(&case_id)?;
    let allowed_connectors = req.parse_allowed_connectors()?;
    req.validate_snapshots_for_case(&case_id)?;

    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;

    let deep_req = DeepInvestigationRequest {
        investigation_id,
        case_id,
        investigator_id: ctx.actor().id().clone(),
        query: DeepCollectionQuery {
            capability,
            target,
            allow_media_download: req.allow_media_download,
            prior_snapshot: req.prior_snapshot,
            comparison_snapshot: req.comparison_snapshot,
        },
        allowed_connectors,
        allow_private_network_targets: false,
        limits: CollectionLimits::default(),
        origin: anviksha_security::RequestOrigin::Api,
        cancel: None,
    };

    let mut ledger = state.custody_ledger.lock().await;
    let outcome = state
        .engine
        .execute_deep(Some(&ctx), &mut ledger, deep_req)
        .await?;
    Ok(DeepInvestigationExecutionResponseDto::from_outcome(
        capability, &outcome,
    ))
}

async fn list_investigations_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
) -> Response {
    match list_investigations_inner(&state, &headers, &raw_case_id).await {
        Ok(list) => ok_envelope(StatusCode::OK, &req_id, list),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_investigations_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
) -> Result<Vec<InvestigationResponseDto>, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::InvestigationView, case_id.clone()),
    )?;

    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let list = InvestigationRepository::list_by_case(&state.pool, &case_id).await?;
    Ok(list.iter().map(InvestigationResponseDto::from).collect())
}

async fn get_investigation_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path((raw_case_id, raw_investigation_id)): Path<(String, String)>,
) -> Response {
    match get_investigation_inner(&state, &headers, &raw_case_id, &raw_investigation_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_investigation_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    raw_investigation_id: &str,
) -> Result<InvestigationDetailResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let investigation_id = InvestigationId::new(raw_investigation_id)?;

    let (inv, findings) = state
        .engine
        .get_investigation_results(Some(&ctx), &case_id, &investigation_id)
        .await?;

    Ok(InvestigationDetailResponseDto {
        investigation: InvestigationResponseDto::from(&inv),
        findings: findings.iter().map(FindingResponseDto::from).collect(),
    })
}

async fn list_case_findings_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
) -> Response {
    match list_case_findings_inner(&state, &headers, &raw_case_id).await {
        Ok(list) => ok_envelope(StatusCode::OK, &req_id, list),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_case_findings_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
) -> Result<Vec<FindingResponseDto>, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::FindingView, case_id.clone()),
    )?;

    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let findings = FindingRepository::list_by_case(&state.pool, &case_id).await?;
    Ok(findings.iter().map(FindingResponseDto::from).collect())
}

async fn generate_report_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    payload: Result<Json<GenerateReportRequestDto>, JsonRejection>,
) -> Response {
    match generate_report_inner(&state, &headers, &raw_case_id, payload).await {
        Ok(dto) => ok_envelope(StatusCode::CREATED, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn generate_report_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    payload: Result<Json<GenerateReportRequestDto>, JsonRejection>,
) -> Result<GeneratedReportResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::ReportExport, case_id.clone()),
    )?;

    let Json(req) = payload.map_err(ApiError::from)?;
    let report_id = ReportId::new(&req.report_id)?;
    let investigation_id = InvestigationId::new(&req.investigation_id)?;
    let format = req.parse_format()?;
    let redaction = req.parse_redaction_policy()?;
    let report_version = req.report_version.unwrap_or(1);

    let case = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let (inv, findings) = state
        .engine
        .get_investigation_results(Some(&ctx), &case_id, &investigation_id)
        .await?;

    let generated_at = Timestamp::now_utc()?;
    let notes = req.notes.unwrap_or_default();

    let intel_entities = state
        .engine
        .list_case_entities(Some(&ctx), &case_id, None, 100, 0)
        .await
        .unwrap_or_default();
    let intel_relationships = state
        .engine
        .list_case_relationships(Some(&ctx), &case_id, None, None, false, 100, 0)
        .await
        .unwrap_or_default();
    let unified_timeline = {
        let mut ledger = state.custody_ledger.lock().await;
        state
            .engine
            .build_unified_case_timeline(Some(&ctx), &mut ledger, &case_id)
            .await
            .ok()
    };

    let report = ReportBuilder::build_with_intelligence(
        Some(&ctx),
        &state.policy,
        ReportBuildRequest {
            report_id: report_id.clone(),
            report_version,
            generated_at,
            requested_status: ReportStatus::Finalized,
            redaction_policy: redaction,
            case: &case,
            investigation: &inv,
            findings: &findings,
            relationships: &intel_relationships,
            connector_reports: &[],
            skipped_connectors: &[],
            timeline_observations: &[],
            investigator_notes: &notes,
        },
        &intel_entities,
        unified_timeline.as_ref(),
    )?;

    let artifact = ReportExporter::export(Some(&ctx), &state.policy, &report, format)?;
    let body_text = String::from_utf8(artifact.bytes).map_err(|_| ApiError::InternalError)?;
    let content_type = match format {
        ReportFormat::Json => "application/json",
        ReportFormat::Csv => "text/csv; charset=utf-8",
        ReportFormat::Html => "text/html; charset=utf-8",
    };

    let dto = GeneratedReportResponseDto {
        report_id: report.metadata.report_id,
        case_id: report.metadata.case_id,
        investigation_id: report.metadata.investigation_id,
        format: format.as_str(),
        schema_version: artifact.schema_version,
        sha256: artifact.sha256.as_str().to_owned(),
        contains_public_osint: report.metadata.contains_public_osint,
        contains_authorized_private: report.metadata.contains_authorized_private,
        integrity_disclaimer: artifact.integrity_disclaimer,
        content_type,
        body_text,
    };

    let mut cache = state.report_cache.write().await;
    cache.insert(
        case_id.as_str().to_owned(),
        report_id.as_str().to_owned(),
        dto.clone(),
    );

    Ok(dto)
}

async fn get_report_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path((raw_case_id, raw_report_id)): Path<(String, String)>,
) -> Response {
    match get_report_inner(&state, &headers, &raw_case_id, &raw_report_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_report_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    raw_report_id: &str,
) -> Result<GeneratedReportResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let report_id = ReportId::new(raw_report_id)?;

    state.policy.enforce(
        Some(&ctx),
        &AuthorizationRequest::for_case(Permission::ReportView, case_id.clone()),
    )?;

    let cache = state.report_cache.read().await;
    cache
        .get(case_id.as_str(), report_id.as_str())
        .cloned()
        .ok_or(ApiError::NotFound { resource: "report" })
}

async fn correlate_case_intel_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
) -> Response {
    match correlate_case_intel_inner(&state, &headers, &raw_case_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn correlate_case_intel_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
) -> Result<RunCorrelationResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let now = Timestamp::now_utc()?;
    let mut ledger = state.custody_ledger.lock().await;
    let summary = state
        .engine
        .correlate_case_intelligence(Some(&ctx), &mut ledger, &case_id, now)
        .await?;
    Ok(RunCorrelationResponseDto::from(summary))
}

async fn list_case_entities_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    Query(query): Query<ListEntitiesQueryDto>,
) -> Response {
    match list_case_entities_inner(&state, &headers, &raw_case_id, query).await {
        Ok(list) => ok_envelope(StatusCode::OK, &req_id, list),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_case_entities_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    query: ListEntitiesQueryDto,
) -> Result<Vec<IntelEntityDto>, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let entity_type = query.parse_entity_type()?;
    let limit = query.limit.unwrap_or(50).min(100);
    let offset = query.offset.unwrap_or(0);
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let entities = state
        .engine
        .list_case_entities(Some(&ctx), &case_id, entity_type, limit, offset)
        .await?;
    Ok(entities.iter().map(IntelEntityDto::from).collect())
}

async fn get_case_entity_detail_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path((raw_case_id, raw_entity_id)): Path<(String, String)>,
) -> Response {
    match get_case_entity_detail_inner(&state, &headers, &raw_case_id, &raw_entity_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_case_entity_detail_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    raw_entity_id: &str,
) -> Result<IntelEntityDetailDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let entity_id = EntityId::new(raw_entity_id)?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let mut ledger = state.custody_ledger.lock().await;
    let detail = state
        .engine
        .get_case_entity_detail(Some(&ctx), &mut ledger, &case_id, &entity_id)
        .await?;
    Ok(IntelEntityDetailDto::from(&detail))
}

async fn list_case_relationships_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    Query(query): Query<ListRelationshipsQueryDto>,
) -> Response {
    match list_case_relationships_inner(&state, &headers, &raw_case_id, query).await {
        Ok(list) => ok_envelope(StatusCode::OK, &req_id, list),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn list_case_relationships_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    query: ListRelationshipsQueryDto,
) -> Result<Vec<IntelRelationshipDto>, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let review_state = query.parse_review_state()?;
    let classification = query.parse_classification()?;
    let conflicts_only = query.has_conflicts_only.unwrap_or(false);
    let limit = query.limit.unwrap_or(50).min(100);
    let offset = query.offset.unwrap_or(0);
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let rels = state
        .engine
        .list_case_relationships(
            Some(&ctx),
            &case_id,
            review_state,
            classification,
            conflicts_only,
            limit,
            offset,
        )
        .await?;
    Ok(rels.iter().map(IntelRelationshipDto::from).collect())
}

async fn get_case_relationship_detail_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path((raw_case_id, raw_rel_id)): Path<(String, String)>,
) -> Response {
    match get_case_relationship_detail_inner(&state, &headers, &raw_case_id, &raw_rel_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_case_relationship_detail_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    raw_rel_id: &str,
) -> Result<IntelRelationshipDetailDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let rel_id = RelationshipId::new(raw_rel_id)?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let detail = state
        .engine
        .get_case_relationship_detail(Some(&ctx), &case_id, &rel_id)
        .await?;
    Ok(IntelRelationshipDetailDto::from(&detail))
}

async fn review_relationship_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path((raw_case_id, raw_rel_id)): Path<(String, String)>,
    payload: Result<Json<ReviewRelationshipRequestDto>, JsonRejection>,
) -> Response {
    match review_relationship_inner(&state, &headers, &raw_case_id, &raw_rel_id, payload).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn review_relationship_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    raw_rel_id: &str,
    payload: Result<Json<ReviewRelationshipRequestDto>, JsonRejection>,
) -> Result<IntelRelationshipDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let rel_id = RelationshipId::new(raw_rel_id)?;
    let Json(req) = payload.map_err(ApiError::from)?;
    let new_state = req.parse_review_state()?;
    let now = Timestamp::now_utc()?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;

    let updated = state
        .engine
        .review_relationship(
            Some(&ctx),
            &case_id,
            &rel_id,
            new_state,
            req.expected_version,
            &req.reason,
            now,
        )
        .await?;
    Ok(IntelRelationshipDto::from(&updated))
}

async fn query_case_intel_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
    Query(params): Query<IntelQueryParamsDto>,
) -> Response {
    match query_case_intel_inner(&state, &headers, &raw_case_id, params).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn query_case_intel_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
    params: IntelQueryParamsDto,
) -> Result<IntelQueryResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;

    let query_kind = match params.kind.trim().to_ascii_lowercase().as_str() {
        "profiles_by_username" => CrossPlatformQueryKind::ProfilesByUsername {
            username: params.username.unwrap_or_default(),
        },
        "relationship_evidence" => {
            let rid = params.relationship_id.ok_or_else(|| ApiError::BadRequest {
                code: "MISSING_QUERY_PARAM",
                message: "relationship_id is required for relationship_evidence query".to_owned(),
            })?;
            CrossPlatformQueryKind::RelationshipEvidence {
                relationship_id: RelationshipId::new(rid)?,
            }
        }
        "content_by_entity" => {
            let eid = params.entity_id.ok_or_else(|| ApiError::BadRequest {
                code: "MISSING_QUERY_PARAM",
                message: "entity_id is required for content_by_entity query".to_owned(),
            })?;
            CrossPlatformQueryKind::ContentByEntity {
                entity_id: EntityId::new(eid)?,
            }
        }
        "activity_timeline" => CrossPlatformQueryKind::ActivityTimeline {
            entity_id: params.entity_id.map(EntityId::new).transpose()?,
            platform: params.platform,
            limit: params.limit.unwrap_or(50).min(200),
        },
        "conflicting_evidence" => CrossPlatformQueryKind::ConflictingEvidence,
        "multi_source_entities" => CrossPlatformQueryKind::MultiSourceEntities {
            min_sources: params.min_sources.unwrap_or(2),
        },
        _ => {
            return Err(ApiError::BadRequest {
                code: "INVALID_INTEL_QUERY_KIND",
                message: "kind must be profiles_by_username, relationship_evidence, content_by_entity, activity_timeline, conflicting_evidence, or multi_source_entities".to_owned(),
            });
        }
    };

    let mut ledger = state.custody_ledger.lock().await;
    let res = state
        .engine
        .query_cross_platform(Some(&ctx), &mut ledger, &case_id, query_kind)
        .await?;
    Ok(IntelQueryResponseDto::from(&res))
}

async fn get_case_timeline_handler(
    State(state): State<ApiState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_case_id): Path<String>,
) -> Response {
    match get_case_timeline_inner(&state, &headers, &raw_case_id).await {
        Ok(dto) => ok_envelope(StatusCode::OK, &req_id, dto),
        Err(err) => err.into_response_with_id(&req_id),
    }
}

async fn get_case_timeline_inner(
    state: &ApiState,
    headers: &HeaderMap,
    raw_case_id: &str,
) -> Result<UnifiedTimelineResponseDto, ApiError> {
    let ctx = state.auth.authenticate(headers).await?;
    let case_id = CaseId::new(raw_case_id)?;
    let _ = CaseRepository::get_by_id(&state.pool, &case_id).await?;
    let mut ledger = state.custody_ledger.lock().await;
    let tl = state
        .engine
        .build_unified_case_timeline(Some(&ctx), &mut ledger, &case_id)
        .await?;
    Ok(UnifiedTimelineResponseDto::from(&tl))
}
