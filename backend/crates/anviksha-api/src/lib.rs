//! # `anviksha-api` — Security-Hardened Axum REST API Foundation
//!
//! Exposes versioned `/api/v1/*` HTTP endpoints and `/health` over ANVIKSHA's shared
//! orchestration, storage, evidence, security, and reporting layers.
//!
//! ## Security Guarantees
//!
//! - **Fail-Closed Auth Boundary ([`auth`]):** Protected routes enforce [`AuthProvider`]
//!   resolution and never trust client-supplied investigator IDs. Production defaults to
//!   [`ProductionUnconfiguredAuthProvider`] (denying all protected requests until wired).
//! - **RBAC & Case Isolation:** Every endpoint validates [`anviksha_security::PolicyEngine`]
//!   permissions on the target case boundary.
//! - **HTTP Controls ([`security`]):** Enforces strict CORS origin allowlisting (never `*`),
//!   security headers, validated `X-Request-Id` propagation, body size limits, request
//!   timeouts, and bounded in-flight concurrency.
//! - **Non-Leaking Envelopes ([`error`]):** Returns canonical `{ success, data, request_id }`
//!   and `{ success, error_code, message, request_id }` envelopes without database paths,
//!   credentials, or stack traces.

pub mod auth;
pub mod dto;
pub mod error;
pub mod oidc;
pub mod openapi;
pub mod routes;
pub mod security;
pub mod state;

pub use auth::{AuthProvider, ProductionUnconfiguredAuthProvider};
pub use dto::{
    CaseResponseDto, CorrelationHistoryDto, CreateCaseRequestDto, DeepCapabilityItemDto,
    DeepConnectorCapabilitiesDto, DeepInvestigationExecutionResponseDto, FindingResponseDto,
    GenerateReportRequestDto, GeneratedReportResponseDto, HealthResponseDto, IntelConflictDto,
    IntelEntityDetailDto, IntelEntityDto, IntelQueryParamsDto, IntelQueryResponseDto,
    IntelRelationshipDetailDto, IntelRelationshipDto, IntelSignalDto,
    InvestigationDetailResponseDto, InvestigationExecutionResponseDto, InvestigationResponseDto,
    InvestigatorDecisionDto, ListEntitiesQueryDto, ListRelationshipsQueryDto,
    ReviewRelationshipRequestDto, RunCorrelationResponseDto, SessionIdentityResponseDto,
    StartDeepInvestigationRequestDto, StartInvestigationRequestDto, UnifiedTimelineEventDto,
    UnifiedTimelineResponseDto,
};
pub use error::{
    error_envelope, ok_envelope, ApiError, ApiErrorResponse, ApiSuccessResponse, RequestId,
};
pub use oidc::{
    grant_case_membership_audited, provision_oidc_mapping_audited,
    update_investigator_role_audited, BoundedJwksCache, HttpJwksSource, JwksSource,
    OidcJwtAuthenticator,
};
pub use openapi::build_openapi_spec;
pub use routes::build_router;
pub use security::{
    ApiSecurityConfig, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT_REQUESTS,
    DEFAULT_REQUEST_TIMEOUT,
};
pub use state::ApiState;

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-api`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_storage::crate_descriptor();
    let _ = anviksha_evidence::crate_descriptor();
    let _ = anviksha_engine::crate_descriptor();
    let _ = anviksha_reports::crate_descriptor();
    let _ = anviksha_maltego::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-api",
        purpose: "Versioned Axum REST API with RBAC, case isolation, and security controls",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request, StatusCode};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use anviksha_config::{AppEnvironment, DatabaseBackend, DatabaseConfig, EvidenceStorageConfig};
    use anviksha_connectors::{
        Connector, ConnectorCapability, ConnectorExecutionContext, ConnectorMetadata,
        ConnectorRegistry, ConnectorResult, ConnectorSearchOutcome, ConnectorStatus,
        HealthCheckResult, NormalizedPayload, NormalizedResult, ProfileSummary, SearchInput,
        SearchInputKind,
    };
    use anviksha_core::{
        CaseId, CaseIdentity, CaseStatus, ConfidenceAssessment, ConfidenceLevel, DataOrigin,
        FindingStatus, FindingType, InvestigatorId, InvestigatorIdentity, InvestigatorRole,
        SeverityLevel, SourceId, SourceLocator, SourceReference, SourceTimestamp, Timestamp,
        TimezoneInfo,
    };
    use anviksha_engine::{InvestigationEngine, OutboundNetworkPolicy};
    use anviksha_evidence::EvidenceVault;
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };
    use anviksha_storage::{
        CaseRepository, DatabasePool, InvestigatorRepository, StoragePoolConfig,
    };

    use super::*;
    use crate::auth::TestPrincipalAuthProvider;

    static NEXT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempApiEnv {
        root: PathBuf,
        vault_dir: PathBuf,
        db_url: String,
    }

    impl TempApiEnv {
        fn new(label: &str) -> Self {
            let seq = NEXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "anviksha_api_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            let vault_dir = root.join("vault");
            let db_dir = root.join("db");
            fs::create_dir_all(&db_dir).expect("create db dir");
            let db_url = format!("sqlite://{}", db_dir.join("api_test.db").display());
            Self {
                root,
                vault_dir,
                db_url,
            }
        }
    }

    impl Drop for TempApiEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc ts")
    }

    struct MockApiConnector {
        meta: ConnectorMetadata,
    }

    impl MockApiConnector {
        fn new() -> Self {
            Self {
                meta: ConnectorMetadata {
                    id: SourceId::new("mock-api-src").expect("sid"),
                    name: "Mock API Source",
                    description: "Deterministic mock connector",
                    provider_id: "mock",
                    version: "0.1.0",
                    requires_credentials: false,
                    capabilities: vec![ConnectorCapability {
                        input_kind: SearchInputKind::Username,
                        finding_types: vec![FindingType::Profile],
                        data_origin: DataOrigin::PublicWeb,
                        summary: "Mock capability",
                    }],
                },
            }
        }
    }

    #[async_trait]
    impl Connector for MockApiConnector {
        fn metadata(&self) -> &ConnectorMetadata {
            &self.meta
        }

        fn status(&self) -> ConnectorStatus {
            ConnectorStatus::Active
        }

        fn validate_config(&self) -> ConnectorResult<()> {
            Ok(())
        }

        async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
            Ok(HealthCheckResult {
                connector_id: self.meta.id.clone(),
                status: ConnectorStatus::Active,
                detail: "ok".to_owned(),
                checked_at: ts("2026-12-12T10:00:00Z"),
            })
        }

        async fn search(
            &self,
            ctx: &ConnectorExecutionContext,
            _input: &SearchInput,
        ) -> ConnectorResult<ConnectorSearchOutcome> {
            let src = SourceReference::new(
                self.meta.id.clone(),
                "Mock API Source",
                SourceLocator::url("https://example.org/u/test").expect("url"),
                DataOrigin::PublicWeb,
            )
            .expect("source");

            Ok(ConnectorSearchOutcome {
                connector_id: self.meta.id.clone(),
                connector_status: ConnectorStatus::Active,
                notes: Vec::new(),
                results: vec![
                    NormalizedResult {
                        connector_id: self.meta.id.clone(),
                        finding_type: FindingType::Profile,
                        status: FindingStatus::Observed,
                        severity: SeverityLevel::Informational,
                        source: src.clone(),
                        collected_at: ctx.collected_at,
                        source_timestamp: SourceTimestamp::available(
                            ts("2026-12-01T10:00:00Z"),
                            TimezoneInfo::Utc,
                            None,
                        )
                        .expect("ts"),
                        confidence: ConfidenceAssessment::new(
                            ConfidenceLevel::Medium,
                            "Observed public mock profile",
                        )
                        .expect("conf"),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Profile(ProfileSummary {
                            handle: Some("octocat".to_owned()),
                            display_name: Some("Octo Dev".to_owned()),
                            profile_url: Some(
                                SourceLocator::url("https://example.org/u/octocat").expect("url"),
                            ),
                            account_id: Some("42".to_owned()),
                            followers_count: None,
                            following_count: None,
                            public_items_count: None,
                            account_created_at: SourceTimestamp::unavailable(
                                anviksha_core::TimestampUnavailableReason::NotExposedBySource,
                            ),
                            bio: Some(
                                "Profile note Bearer secret_leak_tok email user.secret@corp.example"
                                    .to_owned(),
                            ),
                        }),
                    },
                    NormalizedResult {
                        connector_id: self.meta.id.clone(),
                        finding_type: FindingType::Profile,
                        status: FindingStatus::NotFound,
                        severity: SeverityLevel::Informational,
                        source: src,
                        collected_at: ctx.collected_at,
                        source_timestamp: SourceTimestamp::unavailable(
                            anviksha_core::TimestampUnavailableReason::NotExposedBySource,
                        ),
                        confidence: ConfidenceAssessment::new(
                            ConfidenceLevel::Unknown,
                            "Clean miss",
                        )
                        .expect("conf"),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Absent {
                            query_target: "secondary".to_owned(),
                        },
                    },
                ],
            })
        }
    }

    async fn setup_test_api(
        label: &str,
        sec_cfg: ApiSecurityConfig,
    ) -> (TempApiEnv, DatabasePool, axum::Router) {
        let env = TempApiEnv::new(label);
        let vault_cfg =
            EvidenceStorageConfig::new(env.vault_dir.to_string_lossy().as_ref(), 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");

        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let inv_a = InvestigatorIdentity::new(
            InvestigatorId::new("inv-a").expect("id"),
            "analyst_a",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv a");
        let inv_b = InvestigatorIdentity::new(
            InvestigatorId::new("inv-b").expect("id"),
            "analyst_b",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv b");
        let inv_lead = InvestigatorIdentity::new(
            InvestigatorId::new("inv-lead").expect("id"),
            "lead_a",
            None,
            InvestigatorRole::LeadInvestigator,
            true,
        )
        .expect("lead a");
        let inv_aud = InvestigatorIdentity::new(
            InvestigatorId::new("inv-aud").expect("id"),
            "auditor_a",
            None,
            InvestigatorRole::Auditor,
            true,
        )
        .expect("auditor");

        let created_ts = ts("2026-12-01T00:00:00Z");
        InvestigatorRepository::create(&pool, &inv_a, created_ts)
            .await
            .expect("ins a");
        InvestigatorRepository::create(&pool, &inv_b, created_ts)
            .await
            .expect("ins b");
        InvestigatorRepository::create(&pool, &inv_lead, created_ts)
            .await
            .expect("ins lead");
        InvestigatorRepository::create(&pool, &inv_aud, created_ts)
            .await
            .expect("ins aud");

        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "CASE-A",
            "Alpha Case",
            inv_a.id().clone(),
            CaseStatus::Open,
            ts("2026-12-10T00:00:00Z"),
        )
        .expect("case a");
        let case_b = CaseIdentity::new(
            CaseId::new("case-b").expect("id"),
            "CASE-B",
            "Beta Case",
            inv_b.id().clone(),
            CaseStatus::Open,
            ts("2026-12-10T00:00:00Z"),
        )
        .expect("case b");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins case a");
        CaseRepository::create(&pool, &case_b)
            .await
            .expect("ins case b");

        let mut registry = ConnectorRegistry::new();
        registry
            .register(Arc::new(MockApiConnector::new()))
            .expect("register mock");

        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(registry),
            PolicyEngine::new(sec_cfg.environment),
            OutboundNetworkPolicy::public_internet_standard(),
        ));

        let mut auth = TestPrincipalAuthProvider::new();
        auth.insert_token(
            "tok-lead-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_lead),
                AuthenticationOutcome::Authenticated,
                vec![
                    CaseId::new("case-a").expect("ca"),
                    CaseId::new("case-new").expect("cn"),
                ],
                RequestOrigin::Api,
                ts("2026-12-12T10:00:00Z"),
            ),
        );
        auth.insert_token(
            "tok-analyst-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_a),
                AuthenticationOutcome::Authenticated,
                vec![
                    CaseId::new("case-a").expect("ca"),
                    CaseId::new("case-new").expect("cn"),
                ],
                RequestOrigin::Api,
                ts("2026-12-12T10:00:00Z"),
            ),
        );
        auth.insert_token(
            "tok-analyst-b",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_b),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-b").expect("cb")],
                RequestOrigin::Api,
                ts("2026-12-12T10:00:00Z"),
            ),
        );
        auth.insert_token(
            "tok-auditor-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_aud),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                ts("2026-12-12T10:00:00Z"),
            ),
        );

        let state = ApiState::new(pool.clone(), engine, sec_cfg).with_auth_provider(Arc::new(auth));
        let router = build_router(state);
        (env, pool, router)
    }

    async fn read_json_body(
        resp: axum::response::Response,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 2_000_000)
            .await
            .expect("body bytes");
        let val: Value = serde_json::from_slice(&bytes).expect("valid json body");
        (status, headers, val)
    }

    #[tokio::test]
    async fn health_endpoints_and_security_headers_and_request_id_propagation() {
        let (_env, _pool, app) =
            setup_test_api("health", ApiSecurityConfig::production_default()).await;

        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/health")
            .header("x-request-id", "trace-id-42")
            .body(Body::empty())
            .expect("req");
        let (status, headers, json) =
            read_json_body(app.clone().oneshot(req).await.expect("resp")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["success"], true);
        assert_eq!(json["request_id"], "trace-id-42");
        assert_eq!(json["data"]["status"], "healthy");
        // No DB paths, URLs, or backend engine strings exposed.
        let body_str = json.to_string();
        assert!(!body_str.contains("sqlite://"));
        assert!(!body_str.contains("api_test.db"));

        // Security headers checked.
        assert_eq!(headers.get("x-request-id").expect("rid"), "trace-id-42");
        assert_eq!(
            headers.get("x-content-type-options").expect("cto"),
            "nosniff"
        );
        assert_eq!(headers.get("x-frame-options").expect("xfo"), "DENY");
        assert_eq!(headers.get("referrer-policy").expect("rp"), "no-referrer");
        assert_eq!(headers.get("cache-control").expect("cc"), "no-store");
        assert!(headers.get("content-security-policy").is_some());

        // `/health` also responds cleanly and auto-generates request_id when omitted.
        let req2 = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .expect("req2");
        let (st2, _h2, j2) = read_json_body(app.oneshot(req2).await.expect("resp2")).await;
        assert_eq!(st2, StatusCode::OK);
        assert!(j2["request_id"].as_str().expect("rid").starts_with("req-"));
    }

    #[tokio::test]
    async fn missing_and_production_unconfigured_authentication_fail_closed() {
        // 1. ProductionUnconfiguredAuthProvider must deny even with a Bearer header.
        let env = TempApiEnv::new("prod-fail-closed");
        let vault_cfg =
            EvidenceStorageConfig::new(env.vault_dir.to_string_lossy().as_ref(), 1024 * 1024)
                .expect("v");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("db");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("mig");
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_strict(),
        ));
        let prod_app = build_router(ApiState::new(
            pool,
            engine,
            ApiSecurityConfig::production_default(),
        ));

        let req = Request::builder()
            .uri("/api/v1/cases/case-a")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st, _h, body) = read_json_body(prod_app.oneshot(req).await.expect("resp")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error_code"], "UNAUTHENTICATED");

        // 2. TestPrincipalAuthProvider denies missing/bad tokens cleanly.
        let (_e2, _p2, test_app) =
            setup_test_api("bad-auth", ApiSecurityConfig::production_default()).await;
        let req_no_auth = Request::builder()
            .uri("/api/v1/cases")
            .body(Body::empty())
            .expect("req");
        let (st2, _h2, b2) =
            read_json_body(test_app.oneshot(req_no_auth).await.expect("resp")).await;
        assert_eq!(st2, StatusCode::UNAUTHORIZED);
        assert_eq!(b2["success"], false);
        assert_eq!(b2["error_code"], "UNAUTHENTICATED");
    }

    #[tokio::test]
    async fn case_creation_retrieval_rbac_and_cross_case_denial() {
        let (_env, _pool, app) =
            setup_test_api("cases-rbac", ApiSecurityConfig::production_default()).await;

        // Lead Investigator creates a case without supplying lead_investigator; actor identity is bound.
        let create_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-lead-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "id": "case-new",
                    "case_code": "CASE-NEW-1",
                    "title": "New Investigation"
                })
                .to_string(),
            ))
            .expect("req");
        let (st, _h, created) =
            read_json_body(app.clone().oneshot(create_req).await.expect("resp")).await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(created["data"]["id"], "case-new");
        assert_eq!(created["data"]["lead_investigator_id"], "inv-lead");

        // Analyst cannot create cases (403 FORBIDDEN).
        let ana_create = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "id": "case-ana", "case_code": "ANA-1", "title": "Denied" }).to_string(),
            ))
            .expect("req");
        let (st_ana, _, j_ana) =
            read_json_body(app.clone().oneshot(ana_create).await.expect("resp")).await;
        assert_eq!(st_ana, StatusCode::FORBIDDEN);
        assert_eq!(j_ana["error_code"], "FORBIDDEN");

        // Auditor cannot create cases (403 FORBIDDEN).
        let aud_create = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "id": "case-aud", "case_code": "AUD-1", "title": "Denied" }).to_string(),
            ))
            .expect("req");
        let (st_aud, _, j_aud) =
            read_json_body(app.clone().oneshot(aud_create).await.expect("resp")).await;
        assert_eq!(st_aud, StatusCode::FORBIDDEN);
        assert_eq!(j_aud["error_code"], "FORBIDDEN");

        // Analyst B cannot access Case A (403 FORBIDDEN).
        let cross_get = Request::builder()
            .uri("/api/v1/cases/case-a")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-b")
            .body(Body::empty())
            .expect("req");
        let (st_cross, _, _) =
            read_json_body(app.clone().oneshot(cross_get).await.expect("resp")).await;
        assert_eq!(st_cross, StatusCode::FORBIDDEN);

        // `GET /api/v1/cases` filters strictly to authorized cases for Analyst B (`case-b` only).
        let list_b = Request::builder()
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-b")
            .body(Body::empty())
            .expect("req");
        let (st_list, _, j_list) =
            read_json_body(app.clone().oneshot(list_b).await.expect("resp")).await;
        assert_eq!(st_list, StatusCode::OK);
        let arr = j_list["data"].as_array().expect("cases array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "case-b");

        // Missing investigation ID inside authorized Case A returns 404 clarifying API vs OSINT NOT_FOUND.
        let missing_inv = Request::builder()
            .uri("/api/v1/cases/case-a/investigations/missing-inv")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_404, _, j_404) =
            read_json_body(app.oneshot(missing_inv).await.expect("resp")).await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);
        assert_eq!(j_404["error_code"], "RESOURCE_NOT_FOUND");
        assert!(j_404["message"]
            .as_str()
            .expect("msg")
            .contains("not an OSINT finding NOT_FOUND"));
    }

    #[tokio::test]
    async fn investigation_execution_findings_reports_and_redaction() {
        let (_env, _pool, app) =
            setup_test_api("inv-flow", ApiSecurityConfig::production_default()).await;

        // Invalid input kind rejected cleanly with 400.
        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/investigations")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-bad",
                    "mode": "normal_search",
                    "input_kind": "unsupported_kind",
                    "input_value": "octocat"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_bad, _, j_bad) =
            read_json_body(app.clone().oneshot(bad_req).await.expect("resp")).await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);
        assert_eq!(j_bad["error_code"], "INVALID_INPUT_KIND");

        // Start valid investigation against mock connector.
        let run_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/investigations")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-run-1",
                    "mode": "normal_search",
                    "input_kind": "username",
                    "input_value": "octocat"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_run, _, j_run) =
            read_json_body(app.clone().oneshot(run_req).await.expect("resp")).await;
        assert_eq!(st_run, StatusCode::CREATED);
        assert_eq!(j_run["data"]["investigation"]["status"], "COMPLETED");
        let findings = j_run["data"]["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 2);

        // Verify sensitive text inside DTO is redacted (`Bearer secret_leak_tok` + email).
        let run_str = j_run.to_string();
        assert!(!run_str.contains("secret_leak_tok"));
        assert!(!run_str.contains("user.secret@corp.example"));

        // Verify StartInvestigationRequestDto Debug also redacts input_value.
        let dto = StartInvestigationRequestDto {
            investigation_id: "i1".to_owned(),
            mode: "normal_search".to_owned(),
            input_kind: "email".to_owned(),
            input_value: "sensitive.target@example.org".to_owned(),
            allowed_connectors: None,
        };
        assert!(!format!("{dto:?}").contains("sensitive.target@example.org"));

        // Retrieve via GET findings and verify OBSERVED + NOT_FOUND distinction.
        let get_f = Request::builder()
            .uri("/api/v1/cases/case-a/findings")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_f, _, j_f) = read_json_body(app.clone().oneshot(get_f).await.expect("resp")).await;
        assert_eq!(st_f, StatusCode::OK);
        let list_f = j_f["data"].as_array().expect("list");
        assert!(list_f.iter().any(|x| x["status"] == "OBSERVED"));
        assert!(list_f.iter().any(|x| x["status"] == "NOT_FOUND"));

        // Generate report (`POST /cases/case-a/reports`) and retrieve (`GET /cases/case-a/reports/rep-1`).
        let gen_rep = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/reports")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "report_id": "rep-1",
                    "investigation_id": "inv-run-1",
                    "format": "json"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_rep, _, j_rep) =
            read_json_body(app.clone().oneshot(gen_rep).await.expect("resp")).await;
        assert_eq!(st_rep, StatusCode::CREATED);
        assert_eq!(j_rep["data"]["report_id"], "rep-1");
        assert_eq!(j_rep["data"]["sha256"].as_str().expect("sha").len(), 64);

        let get_rep = Request::builder()
            .uri("/api/v1/cases/case-a/reports/rep-1")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_gr, _, j_gr) =
            read_json_body(app.clone().oneshot(get_rep).await.expect("resp")).await;
        assert_eq!(st_gr, StatusCode::OK);
        assert_eq!(j_gr["data"]["sha256"], j_rep["data"]["sha256"]);

        // Cross-case report access denied for Analyst B.
        let cross_rep = Request::builder()
            .uri("/api/v1/cases/case-a/reports/rep-1")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-b")
            .body(Body::empty())
            .expect("req");
        let (st_cr, _, _) = read_json_body(app.oneshot(cross_rep).await.expect("resp")).await;
        assert_eq!(st_cr, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn body_limits_invalid_json_cors_safe_errors_and_unsupported_routes() {
        // Reject wildcard '*' CORS allowlist in config.
        let bad_cors = ApiSecurityConfig::new(
            AppEnvironment::Production,
            vec!["*".to_owned()],
            DEFAULT_MAX_BODY_BYTES,
            Duration::from_secs(10),
            8,
        );
        assert!(bad_cors.is_err());

        // Enforce strict small body limit (2048 bytes) + explicit CORS allowlist.
        let sec_cfg = ApiSecurityConfig::new(
            AppEnvironment::Development,
            vec!["http://localhost:5173".to_owned()],
            2048,
            Duration::from_secs(10),
            8,
        )
        .expect("valid sec cfg");

        let (_env, pool, app) = setup_test_api("limits-cors", sec_cfg).await;

        // 1. Disallowed CORS origin is blocked (403 CORS_ORIGIN_DENIED, no ACAO header).
        let bad_origin_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/health")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .expect("req");
        let (st_cors, h_cors, j_cors) =
            read_json_body(app.clone().oneshot(bad_origin_req).await.expect("resp")).await;
        assert_eq!(st_cors, StatusCode::FORBIDDEN);
        assert_eq!(j_cors["error_code"], "CORS_ORIGIN_DENIED");
        assert!(h_cors.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // 2. Allowed origin succeeds on OPTIONS preflight with explicit ACAO header.
        let ok_preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/v1/cases")
            .header(header::ORIGIN, "http://localhost:5173")
            .body(Body::empty())
            .expect("req");
        let resp_pre = app.clone().oneshot(ok_preflight).await.expect("resp");
        assert_eq!(resp_pre.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp_pre
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .expect("acao"),
            "http://localhost:5173"
        );

        // 3. Oversized request body (> 2048 bytes) returns 413 PAYLOAD_TOO_LARGE envelope.
        let big_title = "x".repeat(4096);
        let big_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-lead-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "id": "case-big", "case_code": "BIG", "title": big_title }).to_string(),
            ))
            .expect("req");
        let (st_big, _, j_big) =
            read_json_body(app.clone().oneshot(big_req).await.expect("resp")).await;
        assert_eq!(st_big, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(j_big["error_code"], "PAYLOAD_TOO_LARGE");

        // 4. Malformed JSON returns 400 INVALID_JSON envelope.
        let bad_json_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases")
            .header(header::AUTHORIZATION, "Bearer tok-lead-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{invalid_json"))
            .expect("req");
        let (st_json, _, j_json) =
            read_json_body(app.clone().oneshot(bad_json_req).await.expect("resp")).await;
        assert_eq!(st_json, StatusCode::BAD_REQUEST);
        assert_eq!(j_json["error_code"], "INVALID_JSON");

        // 5. Unsupported route returns structured 404 UNSUPPORTED_ENDPOINT JSON envelope.
        let unsup_req = Request::builder()
            .uri("/api/v1/scrape-private-account")
            .body(Body::empty())
            .expect("req");
        let (st_unsup, _, j_unsup) =
            read_json_body(app.clone().oneshot(unsup_req).await.expect("resp")).await;
        assert_eq!(st_unsup, StatusCode::NOT_FOUND);
        assert_eq!(j_unsup["error_code"], "UNSUPPORTED_ENDPOINT");

        // 6. Closed DB pool produces safe 500 error without exposing filesystem paths.
        pool.close().await;
        let db_fail_req = Request::builder()
            .uri("/api/v1/cases/case-a")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_err, _, j_err) =
            read_json_body(app.oneshot(db_fail_req).await.expect("resp")).await;
        assert_eq!(st_err, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(j_err["error_code"], "INTERNAL_ERROR");
        assert!(!j_err.to_string().contains("api_test.db"));
    }

    struct EphemeralEdKey {
        kid: String,
        pkcs8: Vec<u8>,
        jwk: jsonwebtoken::jwk::Jwk,
    }

    impl EphemeralEdKey {
        fn generate(kid: &str) -> Self {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine;
            use jsonwebtoken::jwk::{
                AlgorithmParameters, CommonParameters, EllipticCurve, Jwk, KeyAlgorithm,
                OctetKeyPairParameters, OctetKeyPairType, PublicKeyUse,
            };
            use ring::signature::{Ed25519KeyPair, KeyPair};

            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
            let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());

            let jwk = Jwk {
                common: CommonParameters {
                    public_key_use: Some(PublicKeyUse::Signature),
                    key_operations: None,
                    key_algorithm: Some(KeyAlgorithm::EdDSA),
                    key_id: Some(kid.to_owned()),
                    x509_url: None,
                    x509_chain: None,
                    x509_sha1_fingerprint: None,
                    x509_sha256_fingerprint: None,
                },
                algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                    key_type: OctetKeyPairType::OctetKeyPair,
                    curve: EllipticCurve::Ed25519,
                    x,
                }),
            };

            Self {
                kid: kid.to_owned(),
                pkcs8: pkcs8.as_ref().to_vec(),
                jwk,
            }
        }

        fn sign(&self, claims: &Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.kid = Some(self.kid.clone());
            let enc = jsonwebtoken::EncodingKey::from_ed_der(&self.pkcs8);
            jsonwebtoken::encode(&header, claims, &enc).expect("sign jwt")
        }
    }

    struct MockJwksSource {
        state: tokio::sync::RwLock<Result<jsonwebtoken::jwk::JwkSet, ApiError>>,
    }

    impl MockJwksSource {
        fn with_keys(keys: Vec<jsonwebtoken::jwk::Jwk>) -> Self {
            Self {
                state: tokio::sync::RwLock::new(Ok(jsonwebtoken::jwk::JwkSet { keys })),
            }
        }

        async fn set_keys(&self, keys: Vec<jsonwebtoken::jwk::Jwk>) {
            *self.state.write().await = Ok(jsonwebtoken::jwk::JwkSet { keys });
        }

        async fn set_unavailable(&self) {
            *self.state.write().await = Err(ApiError::Unauthenticated {
                message: "identity provider JWKS endpoint is unavailable",
            });
        }
    }

    #[async_trait]
    impl JwksSource for MockJwksSource {
        async fn fetch_jwks(&self) -> Result<jsonwebtoken::jwk::JwkSet, ApiError> {
            self.state.read().await.clone()
        }
    }

    fn unix_now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs()
    }

    #[tokio::test]
    async fn oidc_jwt_authentication_validation_rotation_and_db_isolation() {
        use anviksha_config::{OidcConfig, OidcConfigSpec, OidcSigningAlgorithm};
        use anviksha_security::ExternalIdentityClaim;
        use anviksha_storage::{
            AuditRepository, CaseMembershipRepository, IdentityMappingRepository,
        };
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let env = TempApiEnv::new("oidc-e2e");
        let vault_cfg =
            EvidenceStorageConfig::new(env.vault_dir.to_string_lossy().as_ref(), 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let created = ts("2026-12-01T00:00:00Z");
        let inv_analyst = InvestigatorIdentity::new(
            InvestigatorId::new("inv-oidc-a").expect("id"),
            "oidc_analyst",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv");
        let inv_disabled = InvestigatorIdentity::new(
            InvestigatorId::new("inv-oidc-off").expect("id"),
            "oidc_disabled",
            None,
            InvestigatorRole::LeadInvestigator,
            false,
        )
        .expect("inv disabled");
        InvestigatorRepository::create(&pool, &inv_analyst, created)
            .await
            .expect("create analyst");
        InvestigatorRepository::create(&pool, &inv_disabled, created)
            .await
            .expect("create disabled");

        let case_a = CaseIdentity::new(
            CaseId::new("case-oidc-a").expect("id"),
            "OIDC-A",
            "OIDC Case A",
            inv_analyst.id().clone(),
            CaseStatus::Open,
            created,
        )
        .expect("ca");
        let case_b = CaseIdentity::new(
            CaseId::new("case-oidc-b").expect("id"),
            "OIDC-B",
            "OIDC Case B",
            inv_analyst.id().clone(),
            CaseStatus::Open,
            created,
        )
        .expect("cb");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins ca");
        CaseRepository::create(&pool, &case_b)
            .await
            .expect("ins cb");

        // Bind external `(issuer, sub)` ONLY for `inv_analyst` on `case_a`, plus `inv_disabled`.
        let issuer = "https://idp.anviksha.example";
        let claim_analyst = ExternalIdentityClaim::try_new(issuer, "sub-alice").expect("c1");
        let claim_disabled = ExternalIdentityClaim::try_new(issuer, "sub-disabled").expect("c2");
        IdentityMappingRepository::bind(&pool, &claim_analyst, inv_analyst.id(), created)
            .await
            .expect("bind analyst");
        IdentityMappingRepository::bind(&pool, &claim_disabled, inv_disabled.id(), created)
            .await
            .expect("bind disabled");
        CaseMembershipRepository::grant(&pool, case_a.id(), inv_analyst.id(), created)
            .await
            .expect("grant case a");

        let key1 = EphemeralEdKey::generate("kid-v1");
        let key2 = EphemeralEdKey::generate("kid-v2");
        let rogue_key = EphemeralEdKey::generate("kid-v1");
        let jwks_source = Arc::new(MockJwksSource::with_keys(vec![key1.jwk.clone()]));

        let oidc_cfg = OidcConfig::try_new(
            OidcConfigSpec {
                issuer_url: issuer.to_owned(),
                audience: "anviksha-api".to_owned(),
                jwks_url: "https://idp.anviksha.example/jwks.json".to_owned(),
                discovery_url: None,
                allowed_algorithms: vec![OidcSigningAlgorithm::EdDsa, OidcSigningAlgorithm::Rs256],
                clock_skew_secs: 30,
                jwks_cache_ttl_secs: 300,
                jwks_max_keys: 16,
                jwks_min_refresh_secs: 5,
            },
            AppEnvironment::Production,
        )
        .expect("valid oidc config");

        let oidc_auth = Arc::new(OidcJwtAuthenticator::new(
            pool.clone(),
            oidc_cfg,
            jwks_source.clone(),
        ));
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_strict(),
        ));
        let app = build_router(
            ApiState::new(
                pool.clone(),
                engine,
                ApiSecurityConfig::production_default(),
            )
            .with_auth_provider(oidc_auth.clone()),
        );

        let now = unix_now_secs();
        let valid_claims = json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": "anviksha-api",
            "exp": now + 300,
            "nbf": now.saturating_sub(10),
            "role": "ADMIN", // Untrusted JWT role claim MUST be ignored!
        });
        let valid_jwt = key1.sign(&valid_claims);

        // 1. Public health stays reachable without token; missing token on protected route returns 401.
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(health.status(), StatusCode::OK);
        let no_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-a")
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        // 2. Valid JWT accesses Case A (`200 OK`).
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-a")
                    .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // 2b. Trusted `/api/v1/auth/session` returns DB-resolved role (`Analyst`) and cases (`case-oidc-a`), ignoring JWT `"role": "ADMIN"`.
        let session_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/session")
                    .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        let (sess_st, _, sess_body) = read_json_body(session_resp).await;
        assert_eq!(sess_st, StatusCode::OK);
        assert_eq!(sess_body["data"]["investigator_id"], "inv-oidc-a");
        assert_eq!(sess_body["data"]["role"], "ANALYST");
        assert_eq!(
            sess_body["data"]["authorized_case_ids"],
            json!(["case-oidc-a"])
        );

        // 3. DB Case Isolation: same token DENIED (`403 FORBIDDEN`) on unassigned Case B.
        let cross_case = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-b")
                    .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(cross_case.status(), StatusCode::FORBIDDEN);

        // 4. DB Role Enforcement: token claimed `"role": "ADMIN"`, DB says Analyst -> CaseCreate denied (`403`).
        let escalation_attempt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/cases")
                    .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "id": "case-esc", "case_code": "ESC", "title": "Esc" }).to_string(),
                    ))
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(escalation_attempt.status(), StatusCode::FORBIDDEN);

        // 5. Invalid signature, expired, future nbf, wrong iss, wrong aud, missing sub, unsupported HS256, `none` alg, unknown kid.
        let bad_cases = vec![
            rogue_key.sign(&valid_claims), // invalid sig
            key1.sign(&json!({ "iss": issuer, "sub": "sub-alice", "aud": "anviksha-api", "exp": now.saturating_sub(120) })), // expired
            key1.sign(&json!({ "iss": issuer, "sub": "sub-alice", "aud": "anviksha-api", "exp": now + 600, "nbf": now + 300 })), // not yet valid
            key1.sign(&json!({ "iss": "https://other-idp.example", "sub": "sub-alice", "aud": "anviksha-api", "exp": now + 300 })), // wrong iss (cross-issuer!)
            key1.sign(&json!({ "iss": issuer, "sub": "sub-alice", "aud": "wrong-aud", "exp": now + 300 })), // wrong aud
            key1.sign(&json!({ "iss": issuer, "sub": "sub-alice", "aud": "anviksha-cli-test", "nonce": "n1", "exp": now + 300 })), // OIDC ID token misused as API bearer token!
            key1.sign(&json!({ "iss": issuer, "aud": "anviksha-api", "exp": now + 300 })), // missing sub
            key1.sign(&json!({ "iss": issuer, "sub": "sub-unmapped", "aud": "anviksha-api", "exp": now + 300 })), // unmapped investigator
            key1.sign(&json!({ "iss": issuer, "sub": "sub-disabled", "aud": "anviksha-api", "exp": now + 300 })), // disabled investigator
            key2.sign(&valid_claims), // unknown kid-v2 before rotation
            jsonwebtoken::encode(
                &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
                &valid_claims,
                &jsonwebtoken::EncodingKey::from_secret(b"weak-sym-secret"),
            )
            .expect("hs256"),
            format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
                URL_SAFE_NO_PAD.encode(valid_claims.to_string())
            ),
        ];

        for bad_jwt in &bad_cases {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/cases/case-oidc-a")
                        .header(header::AUTHORIZATION, format!("Bearer {bad_jwt}"))
                        .body(Body::empty())
                        .expect("r"),
                )
                .await
                .expect("resp");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let (_, _, body) = read_json_body(resp).await;
            assert!(!body.to_string().contains(bad_jwt));
        }

        // 6. JWKS Rotation: rotate to key2, reset refresh throttle, verify key2 token succeeds (`200 OK`).
        jwks_source.set_keys(vec![key2.jwk.clone()]).await;
        oidc_auth.reset_jwks_throttle_for_test().await;
        let rotated_jwt = key2.sign(&valid_claims);
        let rotated_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-a")
                    .header(header::AUTHORIZATION, format!("Bearer {rotated_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(rotated_resp.status(), StatusCode::OK);

        // 7. Reject `jku` header injection even when signed by a rogue key.
        let mut jku_hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        jku_hdr.kid = Some("kid-v2".to_owned());
        jku_hdr.jku = Some("https://evil.example/jwks.json".to_owned());
        let jku_jwt = jsonwebtoken::encode(
            &jku_hdr,
            &valid_claims,
            &jsonwebtoken::EncodingKey::from_ed_der(&key2.pkcs8),
        )
        .expect("jku jwt");
        let jku_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-a")
                    .header(header::AUTHORIZATION, format!("Bearer {jku_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(jku_resp.status(), StatusCode::UNAUTHORIZED);

        // 8. Identity provider unavailable fails closed (`401 UNAUTHORIZED`).
        let key3 = EphemeralEdKey::generate("kid-v3");
        let uncached_jwt = key3.sign(&valid_claims);
        jwks_source.set_unavailable().await;
        oidc_auth.reset_jwks_throttle_for_test().await;
        let unavail_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/cases/case-oidc-a")
                    .header(header::AUTHORIZATION, format!("Bearer {uncached_jwt}"))
                    .body(Body::empty())
                    .expect("r"),
            )
            .await
            .expect("resp");
        assert_eq!(unavail_resp.status(), StatusCode::UNAUTHORIZED);

        let mut audits = Vec::new();
        let mut seq = 1usize;
        while let Ok(ev) = AuditRepository::get_by_id(
            &pool,
            &anviksha_security::AuditEventId::new(format!("auth-ev-{seq}")).expect("ev id"),
        )
        .await
        {
            audits.push(ev);
            seq += 1;
        }
        assert!(!audits.is_empty());
        assert!(audits
            .iter()
            .any(|a| a.action() == anviksha_security::AuditAction::AuthenticationSucceeded));
        assert!(audits
            .iter()
            .any(|a| a.action() == anviksha_security::AuditAction::AuthenticationFailed));
        assert!(audits
            .iter()
            .any(|a| a.action()
                == anviksha_security::AuditAction::AuthenticationDeniedDisabledOrUnknown));
        let audit_dbg = format!("{audits:?}");
        assert!(!audit_dbg.contains("Bearer "));
        assert!(!audit_dbg.contains("sub-alice"));
    }

    #[tokio::test]
    async fn bluesky_deep_investigations_api_route_rbac_validation_and_evidence() {
        // 1. Spawn local deterministic Bluesky XRPC mock server.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let bsky_addr = listener.local_addr().expect("addr");
        let bsky_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let body = if line.contains("resolveHandle") {
                        r#"{"did":"did:plc:api77"}"#
                    } else if line.contains("getPostThread") {
                        r#"{
                            "thread": {
                                "$type": "app.bsky.feed.defs#threadViewPost",
                                "post": {
                                    "uri": "at://did:plc:api77/app.bsky.feed.post/3k2apipost",
                                    "cid": "bafyreiapi",
                                    "author": {"did":"did:plc:api77","handle":"apibsky.bsky.social"},
                                    "record": {"text":"API deep search post","createdAt":"2026-12-12T10:00:00Z"},
                                    "replyCount": 1,
                                    "repostCount": 2,
                                    "likeCount": 5
                                },
                                "replies": [{
                                    "$type": "app.bsky.feed.defs#threadViewPost",
                                    "post": {
                                        "uri": "at://did:plc:rep77/app.bsky.feed.post/3k2apirep",
                                        "author": {"did":"did:plc:rep77","handle":"replier.bsky.social"},
                                        "record": {"text":"Reply captured over REST API","createdAt":"2026-12-12T10:02:00Z"}
                                    }
                                }]
                            }
                        }"#
                    } else if line.contains("getLikes") {
                        r#"{"likes":[{"createdAt":"2026-12-12T10:01:00Z","actor":{"did":"did:plc:apilk","handle":"apilk.bsky.social"}}]}"#
                    } else if line.contains("getRepostedBy") {
                        r#"{"repostedBy":[{"did":"did:plc:apirp","handle":"apirp.bsky.social"}]}"#
                    } else {
                        "{}"
                    };
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(raw.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let env = TempApiEnv::new("bsky-deep-api");
        let vault_cfg =
            EvidenceStorageConfig::new(env.vault_dir.to_string_lossy().as_ref(), 2 * 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("db");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let inv_a = InvestigatorIdentity::new(
            InvestigatorId::new("inv-a").expect("id"),
            "analyst_a",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv a");
        let inv_b = InvestigatorIdentity::new(
            InvestigatorId::new("inv-b").expect("id"),
            "analyst_b",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv b");
        let inv_aud = InvestigatorIdentity::new(
            InvestigatorId::new("inv-aud").expect("id"),
            "auditor_a",
            None,
            InvestigatorRole::Auditor,
            true,
        )
        .expect("aud");
        let c_ts = ts("2026-12-10T00:00:00Z");
        InvestigatorRepository::create(&pool, &inv_a, c_ts)
            .await
            .expect("ins a");
        InvestigatorRepository::create(&pool, &inv_b, c_ts)
            .await
            .expect("ins b");
        InvestigatorRepository::create(&pool, &inv_aud, c_ts)
            .await
            .expect("ins aud");

        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "CASE-BSKY-A",
            "Bluesky Deep Search Case",
            inv_a.id().clone(),
            CaseStatus::Open,
            c_ts,
        )
        .expect("case a");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins case");

        let bsky = anviksha_connectors::BlueskyConnector::new_loopback_mock(
            format!("http://{bsky_addr}"),
            anviksha_connectors::HttpRequestConfig {
                timeout: Duration::from_secs(2),
                retry: anviksha_connectors::RetryPolicy::default(),
                rate_limit: anviksha_connectors::RateLimitPolicy {
                    min_interval: Duration::ZERO,
                },
                max_response_bytes: 512 * 1024,
                user_agent: "anviksha-api-bsky/0.1".to_owned(),
            },
            anviksha_connectors::BlueskyCollectionBounds::default(),
        )
        .expect("bsky mock");

        let mut registry = ConnectorRegistry::new();
        registry
            .register_deep(Arc::new(bsky))
            .expect("register deep");

        let sec_cfg = ApiSecurityConfig::production_default();
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(registry),
            PolicyEngine::new(sec_cfg.environment),
            OutboundNetworkPolicy::public_internet_standard(),
        ));

        let mut auth = TestPrincipalAuthProvider::new();
        auth.insert_token(
            "tok-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_a),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        auth.insert_token(
            "tok-b",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_b),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-b").expect("cb")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        auth.insert_token(
            "tok-aud",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_aud),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                c_ts,
            ),
        );

        let app =
            build_router(ApiState::new(pool, engine, sec_cfg).with_auth_provider(Arc::new(auth)));

        // 1. Capabilities endpoint requires auth, then returns bluesky-public descriptors.
        let cap_unauth = Request::builder()
            .uri("/api/v1/deep-investigations/capabilities")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(cap_unauth).await.expect("r").status(),
            StatusCode::UNAUTHORIZED
        );

        let cap_auth = Request::builder()
            .uri("/api/v1/deep-investigations/capabilities")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .body(Body::empty())
            .expect("req");
        let (st_cap, _, j_cap) =
            read_json_body(app.clone().oneshot(cap_auth).await.expect("resp")).await;
        assert_eq!(st_cap, StatusCode::OK);
        assert_eq!(j_cap["data"][0]["connector_id"], "bluesky-public");

        // 2. Sending mode="deep_search" to /investigations rejects rather than silently downgrading.
        let legacy_deep = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/investigations")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-wrong-route",
                    "mode": "deep_search",
                    "input_kind": "post_url",
                    "input_value": "https://bsky.app/profile/apibsky.bsky.social/post/3k2apipost"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_leg, _, j_leg) =
            read_json_body(app.clone().oneshot(legacy_deep).await.expect("resp")).await;
        assert_eq!(st_leg, StatusCode::BAD_REQUEST);
        assert_eq!(j_leg["error_code"], "DEEP_SEARCH_ROUTE_REQUIRED");

        // 3. RBAC & case isolation enforced on POST /deep-investigations (Auditor & Analyst B denied).
        let post_aud = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-aud")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-aud-deny",
                    "capability": "public_comment_collection",
                    "input_kind": "post_url",
                    "input_value": "https://bsky.app/profile/apibsky.bsky.social/post/3k2apipost"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(post_aud).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        let post_cross = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-b")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-cross-deny",
                    "capability": "public_engagement_collection",
                    "input_kind": "post_url",
                    "input_value": "https://bsky.app/profile/apibsky.bsky.social/post/3k2apipost"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(post_cross).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 4. Valid authenticated Deep Search execution collects Bluesky post, comments, & engagement with SHA-256 evidence.
        let ok_deep = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", "req-bsky-deep-1")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-bsky-api-1",
                    "capability": "public_engagement_collection",
                    "input_kind": "post_url",
                    "input_value": "https://bsky.app/profile/apibsky.bsky.social/post/3k2apipost"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_ok, _, j_ok) =
            read_json_body(app.clone().oneshot(ok_deep).await.expect("resp")).await;
        assert_eq!(st_ok, StatusCode::CREATED);
        assert_eq!(j_ok["request_id"], "req-bsky-deep-1");
        assert_eq!(j_ok["data"]["capability"], "PUBLIC_ENGAGEMENT_COLLECTION");
        assert_eq!(j_ok["data"]["investigation"]["status"], "COMPLETED");
        let f0 = &j_ok["data"]["findings"][0];
        assert_eq!(f0["status"], "OBSERVED");
        assert_eq!(f0["origin_classification"], "PUBLIC_OSINT");
        assert_eq!(f0["evidence_sha256"].as_str().expect("sha").len(), 64);

        // 5. Invalid capability rejected cleanly with 400.
        let bad_cap = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-bad-cap",
                    "capability": "private_dm_harvesting",
                    "input_kind": "username",
                    "input_value": "apibsky.bsky.social"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_bc, _, j_bc) = read_json_body(app.oneshot(bad_cap).await.expect("resp")).await;
        assert_eq!(st_bc, StatusCode::BAD_REQUEST);
        assert_eq!(j_bc["error_code"], "INVALID_DEEP_CAPABILITY");

        bsky_handle.abort();
    }

    #[tokio::test]
    async fn deep_capabilities_exposes_safe_diagnostics_and_partial_collection_status() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let bsky_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let body = if line.contains("getProfile") {
                    r#"{"did":"did:plc:apidiag","handle":"diag.bsky.social"}"#
                } else if line.contains("getAuthorFeed") {
                    r#"{
                        "cursor":"cap-next",
                        "feed":[{
                            "post":{
                                "uri":"at://did:plc:apidiag/app.bsky.feed.post/3k2ap1",
                                "cid":"bafyreidiag01",
                                "author":{"did":"did:plc:apidiag","handle":"diag.bsky.social"},
                                "record":{"text":"API capped post","createdAt":"2026-12-12T08:00:00Z"}
                            }
                        }]
                    }"#
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let _env = TempApiEnv::new("api-bsky-diag");
        let vault_cfg =
            EvidenceStorageConfig::new(_env.vault_dir.to_string_lossy().as_ref(), 2 * 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&_env.db_url, None).expect("db");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let c_ts = ts("2026-12-10T00:00:00Z");
        let inv_a = InvestigatorIdentity::new(
            InvestigatorId::new("inv-a-diag").expect("id"),
            "analyst_diag",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv a");
        InvestigatorRepository::create(&pool, &inv_a, c_ts)
            .await
            .expect("ins a");
        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "CASE-DIAG-A",
            "Bluesky Diag Case",
            inv_a.id().clone(),
            CaseStatus::Open,
            c_ts,
        )
        .expect("case a");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins case");

        let bsky = anviksha_connectors::BlueskyConnector::new_loopback_mock(
            format!("http://{addr}"),
            anviksha_connectors::HttpRequestConfig {
                timeout: Duration::from_secs(2),
                retry: anviksha_connectors::RetryPolicy {
                    max_retries: 0,
                    base_backoff: Duration::from_millis(10),
                    max_backoff: Duration::from_millis(50),
                    respect_retry_after: false,
                },
                rate_limit: anviksha_connectors::RateLimitPolicy {
                    min_interval: Duration::ZERO,
                },
                max_response_bytes: 512 * 1024,
                user_agent: "anviksha-api-diag/0.1".to_owned(),
            },
            anviksha_connectors::BlueskyCollectionBounds {
                feed_page_limit: 1,
                max_feed_pages: 1,
                ..anviksha_connectors::BlueskyCollectionBounds::default()
            },
        )
        .expect("bsky mock");
        let _ = bsky.health_check().await.expect("health ok");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg deep");

        let sec_cfg = ApiSecurityConfig::production_default();
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(sec_cfg.environment),
            OutboundNetworkPolicy::public_internet_standard(),
        ));
        let mut auth = TestPrincipalAuthProvider::new();
        auth.insert_token(
            "tok-diag",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_a),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        let app =
            build_router(ApiState::new(pool, engine, sec_cfg).with_auth_provider(Arc::new(auth)));

        let partial_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-diag")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-api-partial-1",
                    "capability": "public_post_discovery",
                    "input_kind": "username",
                    "input_value": "diag.bsky.social"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_part, _, j_part) =
            read_json_body(app.clone().oneshot(partial_req).await.expect("resp")).await;
        assert_eq!(st_part, StatusCode::CREATED);
        assert_eq!(
            j_part["data"]["investigation"]["status"],
            "COMPLETED_WITH_RESTRICTIONS"
        );
        assert_eq!(j_part["data"]["partial_collection"], true);
        assert!(!j_part["data"]["incomplete_reasons"]
            .as_array()
            .expect("reasons")
            .is_empty());

        let cap_req = Request::builder()
            .uri("/api/v1/deep-investigations/capabilities")
            .header(header::AUTHORIZATION, "Bearer tok-diag")
            .body(Body::empty())
            .expect("req");
        let (st_cap, _, j_cap) = read_json_body(app.oneshot(cap_req).await.expect("resp")).await;
        assert_eq!(st_cap, StatusCode::OK);
        let diag = &j_cap["data"][0]["diagnostics"];
        assert_eq!(diag["status"], "ACTIVE");
        assert_eq!(diag["partial_collection_total"], 1);
        assert!(diag["request_success_total"].as_u64().expect("ok") >= 3);
        let serialized_cap = j_cap.to_string();
        assert!(!serialized_cap.contains("tok-diag"));
        assert!(!serialized_cap.contains("diag.bsky.social"));

        bsky_handle.abort();
    }

    #[tokio::test]
    async fn mastodon_deep_investigations_api_capabilities_execution_and_diagnostics() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let masto_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let body = if line.contains("/api/v2/instance") {
                    r#"{"domain":"mastodon.example"}"#
                } else if line.contains("/api/v1/statuses/444/context") {
                    r#"{"ancestors":[],"descendants":[{"id":"445","created_at":"2026-12-12T08:05:00Z","in_reply_to_id":"444","visibility":"public","content":"<p>Public reply</p>","account":{"id":"22","username":"replier","acct":"replier"}}]}"#
                } else if line.contains("/api/v1/statuses/444") {
                    r#"{"id":"444","created_at":"2026-12-12T08:00:00Z","visibility":"public","url":"https://mastodon.example/@apimasto/444","replies_count":1,"favourites_count":3,"reblogs_count":1,"content":"<p>Public Mastodon API status</p>","account":{"id":"21","username":"apimasto","acct":"apimasto"}}"#
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let _env = TempApiEnv::new("api-masto-deep");
        let vault_cfg =
            EvidenceStorageConfig::new(_env.vault_dir.to_string_lossy().as_ref(), 2 * 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&_env.db_url, None).expect("db");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let c_ts = ts("2026-12-10T00:00:00Z");
        let inv_a = InvestigatorIdentity::new(
            InvestigatorId::new("inv-a-masto").expect("id"),
            "analyst_masto",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv a");
        let inv_b = InvestigatorIdentity::new(
            InvestigatorId::new("inv-b-masto").expect("id"),
            "analyst_masto_b",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv b");
        InvestigatorRepository::create(&pool, &inv_a, c_ts)
            .await
            .expect("ins a");
        InvestigatorRepository::create(&pool, &inv_b, c_ts)
            .await
            .expect("ins b");
        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "CASE-MASTO-A",
            "Mastodon API Case",
            inv_a.id().clone(),
            CaseStatus::Open,
            c_ts,
        )
        .expect("case a");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins case");

        let masto = anviksha_connectors::MastodonConnector::new_loopback_mock(
            format!("http://{addr}"),
            anviksha_connectors::HttpRequestConfig {
                timeout: Duration::from_secs(2),
                retry: anviksha_connectors::RetryPolicy::default(),
                rate_limit: anviksha_connectors::RateLimitPolicy {
                    min_interval: Duration::ZERO,
                },
                max_response_bytes: 512 * 1024,
                user_agent: "anviksha-api-masto/0.1".to_owned(),
            },
            anviksha_connectors::MastodonCollectionBounds::default(),
            Some("mastodon.example"),
            &["mastodon.example"],
            None,
        )
        .expect("masto mock");
        let _ = masto.health_check().await.expect("hc");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(masto)).expect("reg deep");

        let sec_cfg = ApiSecurityConfig::production_default();
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(sec_cfg.environment),
            OutboundNetworkPolicy::public_internet_standard(),
        ));
        let mut auth = TestPrincipalAuthProvider::new();
        auth.insert_token(
            "tok-masto-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_a),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        auth.insert_token(
            "tok-masto-b",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_b),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-b").expect("cb")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        let app =
            build_router(ApiState::new(pool, engine, sec_cfg).with_auth_provider(Arc::new(auth)));

        // 1. Capabilities endpoint lists `mastodon-public` and safe diagnostics.
        let cap_req = Request::builder()
            .uri("/api/v1/deep-investigations/capabilities")
            .header(header::AUTHORIZATION, "Bearer tok-masto-a")
            .body(Body::empty())
            .expect("req");
        let (st_cap, _, j_cap) =
            read_json_body(app.clone().oneshot(cap_req).await.expect("r")).await;
        assert_eq!(st_cap, StatusCode::OK);
        assert_eq!(j_cap["data"][0]["connector_id"], "mastodon-public");
        assert_eq!(j_cap["data"][0]["diagnostics"]["status"], "ACTIVE");

        // 2. Cross-case execution rejected (`403 Forbidden`).
        let cross_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-masto-b")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-masto-cross",
                    "capability": "public_comment_collection",
                    "input_kind": "post_url",
                    "input_value": "https://mastodon.example/@apimasto/444"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(cross_req).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 3. Valid Mastodon Deep Search succeeds with verified SHA-256 evidence.
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-masto-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-masto-api-1",
                    "capability": "public_comment_collection",
                    "input_kind": "post_url",
                    "input_value": "https://mastodon.example/@apimasto/444"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_ok, _, j_ok) = read_json_body(app.oneshot(ok_req).await.expect("r")).await;
        assert_eq!(st_ok, StatusCode::CREATED);
        assert_eq!(j_ok["data"]["investigation"]["status"], "COMPLETED");
        assert_eq!(j_ok["data"]["findings"][0]["source_id"], "mastodon-public");
        assert_eq!(
            j_ok["data"]["findings"][0]["evidence_sha256"]
                .as_str()
                .expect("sha")
                .len(),
            64
        );

        masto_handle.abort();
    }

    #[tokio::test]
    async fn reddit_deep_investigations_api_capabilities_execution_and_diagnostics() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let body = if line.starts_with("POST /api/v1/access_token") {
                    r#"{"access_token":"api-reddit-tok-secret","token_type":"bearer","expires_in":3600}"#
                } else if line.contains("/comments/post7") {
                    r#"[{"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"post7","author":"apired","subreddit_name_prefixed":"r/rust","title":"API Reddit Post","selftext":"Hello","permalink":"/r/rust/comments/post7/api_reddit/","created_utc":1700000100.0,"score":20,"num_comments":1}}]}},{"kind":"Listing","data":{"after":null,"children":[{"kind":"t1","data":{"id":"c7","link_id":"t3_post7","parent_id":"t3_post7","author":"commenter","body":"API comment","permalink":"/r/rust/comments/post7/api_reddit/c7/","created_utc":1700000200.0,"score":4}}]}}]"#
                } else if line.contains("/r/rust/about") {
                    r#"{"kind":"t5","data":{"id":"2qh3l","display_name":"rust","display_name_prefixed":"r/rust","title":"Rust","subscribers":1000,"subreddit_type":"public","created_utc":1359000000.0}}"#
                } else if line.contains("/r/rust/new") {
                    r#"{"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"sub1","author":"u1","subreddit_name_prefixed":"r/rust","title":"Sub Post","selftext":"Txt","permalink":"/r/rust/comments/sub1/t/","created_utc":1700000300.0,"score":5,"num_comments":0}}]}}"#
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let _env = TempApiEnv::new("api-reddit-deep");
        let vault_cfg =
            EvidenceStorageConfig::new(_env.vault_dir.to_string_lossy().as_ref(), 2 * 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let db_cfg = DatabaseConfig::from_url(&_env.db_url, None).expect("db");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let c_ts = ts("2026-12-10T00:00:00Z");
        let inv_a = InvestigatorIdentity::new(
            InvestigatorId::new("inv-a-red").expect("id"),
            "analyst_red",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv a");
        let inv_b = InvestigatorIdentity::new(
            InvestigatorId::new("inv-b-red").expect("id"),
            "analyst_red_b",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv b");
        InvestigatorRepository::create(&pool, &inv_a, c_ts)
            .await
            .expect("ins a");
        InvestigatorRepository::create(&pool, &inv_b, c_ts)
            .await
            .expect("ins b");
        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "CASE-RED-A",
            "Reddit API Case",
            inv_a.id().clone(),
            CaseStatus::Open,
            c_ts,
        )
        .expect("case a");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("ins case");

        let reddit = anviksha_connectors::RedditConnector::new_loopback_mock(
            format!("http://{addr}/api/v1/access_token"),
            format!("http://{addr}"),
            anviksha_connectors::HttpRequestConfig {
                timeout: Duration::from_secs(2),
                retry: anviksha_connectors::RetryPolicy::default(),
                rate_limit: anviksha_connectors::RateLimitPolicy {
                    min_interval: Duration::ZERO,
                },
                max_response_bytes: 512 * 1024,
                user_agent: "anviksha-api-reddit/0.1".to_owned(),
            },
            anviksha_connectors::RedditCollectionBounds::default(),
            true,
            Some(anviksha_config::SecretString::new("api-red-cid-99").expect("cid")),
            Some(anviksha_config::SecretString::new("api-red-csec-99").expect("csec")),
            Some("linux:anviksha-api:0.1 (by /u/api)"),
        )
        .expect("reddit mock");

        let mut registry = ConnectorRegistry::new();
        registry
            .register_deep(Arc::new(reddit))
            .expect("register reddit");

        let sec_cfg = ApiSecurityConfig::production_default();
        let engine = Arc::new(InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(registry),
            PolicyEngine::new(sec_cfg.environment),
            anviksha_engine::OutboundNetworkPolicy::public_internet_standard(),
        ));

        let mut auth = TestPrincipalAuthProvider::new();
        auth.insert_token(
            "tok-red-a",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_a),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-a").expect("ca")],
                RequestOrigin::Api,
                c_ts,
            ),
        );
        auth.insert_token(
            "tok-red-b",
            AccessContext::new(
                AuthenticatedActor::from_identity(inv_b),
                AuthenticationOutcome::Authenticated,
                vec![CaseId::new("case-b").expect("cb")],
                RequestOrigin::Api,
                c_ts,
            ),
        );

        let app =
            build_router(ApiState::new(pool, engine, sec_cfg).with_auth_provider(Arc::new(auth)));

        // 1. Capabilities endpoint lists reddit-public with zero secrets leaked.
        let cap_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/deep-investigations/capabilities")
            .header(header::AUTHORIZATION, "Bearer tok-red-a")
            .body(Body::empty())
            .expect("req");
        let (st_cap, _, j_cap) =
            read_json_body(app.clone().oneshot(cap_req).await.expect("r")).await;
        assert_eq!(st_cap, StatusCode::OK);
        let j_cap_str = j_cap.to_string();
        assert!(j_cap_str.contains("reddit-public"));
        assert!(!j_cap_str.contains("api-red-cid-99"));
        assert!(!j_cap_str.contains("api-red-csec-99"));

        // 2. Cross-case caller is denied cleanly (HTTP 403).
        let cross_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-red-b")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-red-deny",
                    "capability": "public_post_discovery",
                    "input_kind": "profile_url",
                    "input_value": "https://www.reddit.com/r/rust"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(cross_req).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 3. Valid Reddit post URL and subreddit URL deep investigations succeed with SHA-256.
        let ok_post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-red-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-red-api-post",
                    "capability": "public_comment_collection",
                    "input_kind": "post_url",
                    "input_value": "https://www.reddit.com/r/rust/comments/post7/api_reddit/"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_post, _, j_post) =
            read_json_body(app.clone().oneshot(ok_post_req).await.expect("r")).await;
        assert_eq!(st_post, StatusCode::CREATED);
        assert_eq!(j_post["data"]["findings"][0]["source_id"], "reddit-public");
        assert_eq!(
            j_post["data"]["findings"][0]["evidence_sha256"]
                .as_str()
                .expect("sha")
                .len(),
            64
        );

        let ok_sub_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/deep-investigations")
            .header(header::AUTHORIZATION, "Bearer tok-red-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "investigation_id": "inv-red-api-sub",
                    "capability": "public_post_discovery",
                    "input_kind": "profile_url",
                    "input_value": "https://www.reddit.com/r/rust"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_sub, _, j_sub) = read_json_body(app.oneshot(ok_sub_req).await.expect("r")).await;
        assert_eq!(st_sub, StatusCode::CREATED);
        assert_eq!(j_sub["data"]["findings"][0]["source_id"], "reddit-public");

        srv_handle.abort();
    }

    #[tokio::test]
    async fn api_intel_correlation_review_conflicts_timeline_and_rbac_enforced() {
        use anviksha_core::{
            AttributeValue, CollectionMetadata, ConfidenceAssessment, ConfidenceLevel, DataOrigin,
            EvidenceReference, Finding, FindingAttribute, FindingId, FindingPayload, FindingSpec,
            FindingStatus, FindingType, InvestigationId, InvestigationIdentity, InvestigationMode,
            SourceId, SourceLocator, SourceReference, SourceTimestamp, TimestampUnavailableReason,
        };
        use anviksha_evidence::{
            CollectionMethod, CustodyEventId, CustodyLedger, EmptyPayloadPolicy,
            EvidenceIngestionSpec, EvidenceSourceOrigin, EvidenceVault, OriginalFilename,
        };
        use anviksha_storage::{FindingRepository, InvestigationRepository};

        let (env, pool, app) =
            setup_test_api("p21_api_intel", ApiSecurityConfig::production_default()).await;
        let now = Timestamp::parse_utc_rfc3339("2026-12-12T12:00:00Z").expect("ts");

        let vault_cfg =
            EvidenceStorageConfig::new(env.vault_dir.to_string_lossy().as_ref(), 1024 * 1024)
                .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");

        let invg_id = InvestigationId::new("invg-api-p21").expect("invg");
        InvestigationRepository::create(
            &pool,
            &InvestigationIdentity::new(
                invg_id.clone(),
                CaseId::new("case-a").expect("c"),
                InvestigationMode::DeepSearch,
                InvestigatorId::new("inv-a").expect("inv"),
                now,
            ),
        )
        .await
        .expect("invg");

        let mut ledger = CustodyLedger::new();
        for (idx, (src_id, src_name, url, handle)) in [
            (
                "bluesky-public",
                "Bluesky",
                "https://bsky.app/profile/correl_user.bsky.social",
                "correl_user",
            ),
            (
                "github-public",
                "GitHub",
                "https://github.com/correl_user",
                "correl_user",
            ),
        ]
        .iter()
        .enumerate()
        {
            let ev_id = anviksha_core::EvidenceId::new(format!("ev-api-p21-{idx}")).expect("ev");
            let prov = vault
                .ingest_stream(
                    &pool,
                    &mut ledger,
                    EvidenceIngestionSpec {
                        evidence_id: ev_id.clone(),
                        case_id: CaseId::new("case-a").expect("c"),
                        original_filename: OriginalFilename::new(format!("snap_{idx}.json"))
                            .expect("fn"),
                        media_type: Some("application/json".to_owned()),
                        source_locator: Some(SourceLocator::url(url).expect("url")),
                        collected_at: now,
                        source_timestamp: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        collector_id: InvestigatorId::new("inv-a").expect("inv"),
                        collection_method: CollectionMethod::HttpCapture,
                        origin: EvidenceSourceOrigin::PublicWeb,
                        parent_evidence_id: None,
                        notes: None,
                    },
                    std::io::Cursor::new(b"{\"structured_payload\":null}"),
                    EmptyPayloadPolicy::Reject,
                    RequestOrigin::Api,
                    CustodyEventId::new(format!("ce-api-p21-{idx}")).expect("ce"),
                )
                .await
                .expect("ingest");
            let finding = Finding::try_new(FindingSpec {
                id: FindingId::new(format!("fnd-api-p21-{idx}")).expect("fid"),
                case_id: CaseId::new("case-a").expect("c"),
                finding_type: FindingType::Profile,
                source: SourceReference::new(
                    SourceId::new(src_id).expect("sid"),
                    src_name,
                    SourceLocator::url(url).expect("url"),
                    DataOrigin::PublicWeb,
                )
                .expect("src"),
                collection: CollectionMetadata::new(
                    now,
                    InvestigatorId::new("inv-a").expect("inv"),
                    invg_id.clone(),
                    InvestigationMode::DeepSearch,
                    SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
                    "0.1.0",
                )
                .expect("col"),
                confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Captured")
                    .expect("c"),
                evidence: EvidenceReference::captured(
                    ev_id,
                    prov.sha256,
                    prov.byte_len,
                    Some("application/json"),
                    None,
                )
                .expect("ref"),
                status: FindingStatus::Observed,
                severity: anviksha_core::SeverityLevel::Informational,
                payload: FindingPayload::Present {
                    summary: format!("Captured {src_name}"),
                    attributes: vec![
                        FindingAttribute::new(
                            "username",
                            AttributeValue::Text((*handle).to_owned()),
                        )
                        .expect("a"),
                        FindingAttribute::new(
                            "profile_url",
                            AttributeValue::Text((*url).to_owned()),
                        )
                        .expect("a"),
                    ],
                },
            })
            .expect("finding");
            FindingRepository::create(&pool, &finding)
                .await
                .expect("create finding");
        }

        // 1. Auditor CANNOT trigger correlation (403 Forbidden).
        let aud_corr = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/intel/correlate")
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(aud_corr).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 2. Outsider (case-b) CANNOT access case-a entities or correlate (403 Forbidden).
        let cross_ent = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/cases/case-a/intel/entities")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-b")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(cross_ent).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 3. Analyst runs correlation -> 200 OK.
        let run_corr = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/intel/correlate")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_corr, _, j_corr) =
            read_json_body(app.clone().oneshot(run_corr).await.expect("r")).await;
        assert_eq!(st_corr, StatusCode::OK);
        assert!(j_corr["data"]["entities_persisted"].as_u64().unwrap_or(0) >= 2);
        assert!(
            j_corr["data"]["relationships_persisted"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );

        // 4. Auditor CAN list relationships and entities (FindingView).
        let list_rels = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/cases/case-a/intel/relationships")
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .body(Body::empty())
            .expect("req");
        let (st_rels, _, j_rels) =
            read_json_body(app.clone().oneshot(list_rels).await.expect("r")).await;
        assert_eq!(st_rels, StatusCode::OK);
        let rel_id = j_rels["data"][0]["relationship_id"]
            .as_str()
            .expect("rel id")
            .to_owned();
        let ver = j_rels["data"][0]["version"].as_u64().expect("ver");

        // 5. Auditor CANNOT review relationship (403 Forbidden).
        let aud_rev = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/cases/case-a/intel/relationships/{rel_id}/review"
            ))
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "review_state": "ACCEPTED",
                    "expected_version": ver,
                    "reason": "Auditor attempt"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(aud_rev).await.expect("r").status(),
            StatusCode::FORBIDDEN
        );

        // 6. Analyst rejects relationship -> 200 OK; stale version returns 409 Conflict.
        let ana_rev = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/cases/case-a/intel/relationships/{rel_id}/review"
            ))
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "review_state": "REJECTED",
                    "expected_version": ver,
                    "reason": "Requires corroboration beyond shared handle"
                })
                .to_string(),
            ))
            .expect("req");
        let (st_rev, _, j_rev) =
            read_json_body(app.clone().oneshot(ana_rev).await.expect("r")).await;
        assert_eq!(st_rev, StatusCode::OK);
        assert_eq!(j_rev["data"]["review_state"], "REJECTED");

        let stale_rev = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/cases/case-a/intel/relationships/{rel_id}/review"
            ))
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "review_state": "ACCEPTED",
                    "expected_version": ver,
                    "reason": "Stale"
                })
                .to_string(),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(stale_rev).await.expect("r").status(),
            StatusCode::CONFLICT
        );

        // 7. Re-correlation preserves REJECTED, timeline & query & OpenAPI return 200 OK.
        let rerun = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cases/case-a/intel/correlate")
            .header(header::AUTHORIZATION, "Bearer tok-analyst-a")
            .body(Body::empty())
            .expect("req");
        let (st_rerun, _, j_rerun) =
            read_json_body(app.clone().oneshot(rerun).await.expect("r")).await;
        assert_eq!(st_rerun, StatusCode::OK);
        assert!(
            j_rerun["data"]["rejected_preserved_count"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );

        let tl_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/cases/case-a/timeline")
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(tl_req).await.expect("r").status(),
            StatusCode::OK
        );

        let q_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/cases/case-a/intel/query?kind=profiles_by_username&username=correl_user")
            .header(header::AUTHORIZATION, "Bearer tok-auditor-a")
            .body(Body::empty())
            .expect("req");
        let (st_q, _, j_q) = read_json_body(app.clone().oneshot(q_req).await.expect("r")).await;
        assert_eq!(st_q, StatusCode::OK);
        assert!(!j_q["data"]["entities"].as_array().expect("arr").is_empty());

        let oa_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/openapi.json")
            .body(Body::empty())
            .expect("req");
        let (st_oa, _, j_oa) = read_json_body(app.oneshot(oa_req).await.expect("r")).await;
        assert_eq!(st_oa, StatusCode::OK);
        assert!(j_oa["data"]["paths"]["/api/v1/cases/{case_id}/intel/correlate"].is_object());
        assert!(j_oa["data"]["paths"]["/api/v1/cases/{case_id}/timeline"].is_object());
    }
}
