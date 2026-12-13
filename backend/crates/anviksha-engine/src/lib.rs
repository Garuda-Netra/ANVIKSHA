//! # `anviksha-engine` — Central Investigation Orchestration Engine
//!
//! Coordinates `anviksha-core`, `anviksha-config`, `anviksha-security`, `anviksha-storage`,
//! `anviksha-evidence`, and `anviksha-connectors` into a single shared orchestration layer
//! for both the CLI and Web API.
//!
//! ## Key Guarantees
//!
//! - **Authorization & Case Isolation:** Enforces `anviksha_security::PolicyEngine`
//!   (`InvestigationManage` for execution, `InvestigationView` + `FindingView` for read-only
//!   queries) and case membership before accessing or persisting any record.
//! - **Bounded Concurrency & Failure Isolation:** Runs compatible connectors via a bounded
//!   `Semaphore` + `JoinSet` with per-connector timeouts and cancellation; a single connector
//!   failure never discards valid results from sibling connectors.
//! - **SSRF & Outbound Policy:** `ssrf::OutboundNetworkPolicy` blocks loopback, RFC 1918
//!   private, link-local/metadata, and internal hostnames unless explicitly authorized.
//! - **Epistemic Integrity:** Preserves `VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`,
//!   `UNAVAILABLE`, separate source vs. collection timestamps, and `PUBLIC_OSINT` vs.
//!   `AUTHORIZED_PRIVATE` origins.

pub mod engine;
pub mod error;
pub mod intel_service;
pub mod request;
pub mod ssrf;

pub use engine::{
    ConnectorExecutionReport, ConnectorRunState, InvestigationEngine, InvestigationOutcome,
};
pub use error::{EngineError, EngineResult};
pub use intel_service::{
    CorrelationRunSummary, CrossPlatformQueryKind, CrossPlatformQueryResult, EntityDetail,
    RelationshipDetail,
};
pub use request::{
    CollectionLimits, DeepInvestigationRequest, InvestigationRequest, InvestigationScope,
    MAX_BOUNDED_CONCURRENCY, MAX_BOUNDED_CONNECTORS,
};
pub use ssrf::{
    is_non_public_ip, validate_search_input_network_policy, validate_url_target,
    OutboundNetworkPolicy,
};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-engine`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_storage::crate_descriptor();
    let _ = anviksha_evidence::crate_descriptor();
    let _ = anviksha_connectors::crate_descriptor();
    let _ = anviksha_intel::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-engine",
        purpose: "Unified bounded-concurrency investigation orchestration engine",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use anviksha_config::{AppEnvironment, DatabaseBackend, DatabaseConfig, EvidenceStorageConfig};
    use anviksha_connectors::{
        Connector, ConnectorCapability, ConnectorError, ConnectorExecutionContext,
        ConnectorMetadata, ConnectorRegistry, ConnectorResult, ConnectorSearchOutcome,
        ConnectorStatus, HealthCheckResult, InfrastructureSummary, NormalizedPayload,
        NormalizedResult, ProfileSummary, SearchInput, SearchInputKind,
    };
    use anviksha_core::{
        CaseId, CaseIdentity, CaseStatus, ConfidenceAssessment, ConfidenceLevel, DataOrigin,
        EvidenceClassification, FindingStatus, FindingType, InvestigationId, InvestigationStatus,
        InvestigatorId, InvestigatorIdentity, InvestigatorRole, SeverityLevel, SourceId,
        SourceLocator, SourceReference, SourceTimestamp, Timestamp, TimestampUnavailableReason,
        TimezoneInfo,
    };
    use anviksha_evidence::{CustodyLedger, EvidenceVault};
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };
    use anviksha_storage::{
        AuditRepository, CaseRepository, DatabasePool, FindingRepository, InvestigationRepository,
        InvestigatorRepository, StoragePoolConfig,
    };
    use async_trait::async_trait;
    use tokio::sync::watch;

    use super::*;

    static NEXT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempEnv {
        root: PathBuf,
        vault_dir: PathBuf,
        db_url: String,
    }

    impl TempEnv {
        fn new(label: &str) -> Self {
            let seq = NEXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "anviksha_eng_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            let vault_dir = root.join("vault");
            let db_dir = root.join("db");
            fs::create_dir_all(&db_dir).expect("create temp db dir");
            let db_url = format!("sqlite://{}", db_dir.join("engine.db").display());
            Self {
                root,
                vault_dir,
                db_url,
            }
        }
    }

    impl Drop for TempEnv {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fn unlock(dir: &std::path::Path) {
                    if let Ok(rd) = fs::read_dir(dir) {
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                                unlock(&p);
                            } else {
                                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
                            }
                        }
                    }
                }
                unlock(&self.root);
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc ts")
    }

    #[derive(Clone)]
    enum MockBehavior {
        EmitResults(Vec<NormalizedResult>),
        Fail(ConnectorError),
        Sleep(Duration),
    }

    struct MockConnector {
        metadata: ConnectorMetadata,
        status: ConnectorStatus,
        behavior: MockBehavior,
        calls: Arc<AtomicUsize>,
    }

    impl MockConnector {
        fn new(
            id: &str,
            input_kind: SearchInputKind,
            status: ConnectorStatus,
            behavior: MockBehavior,
        ) -> Self {
            Self {
                metadata: ConnectorMetadata {
                    id: SourceId::new(id).expect("source id"),
                    name: "Mock Connector",
                    description: "Deterministic mock connector",
                    provider_id: "mock",
                    version: "0.1.0",
                    requires_credentials: false,
                    capabilities: vec![ConnectorCapability {
                        input_kind,
                        finding_types: vec![FindingType::Profile],
                        data_origin: DataOrigin::PublicWeb,
                        summary: "Mock capability",
                    }],
                },
                status,
                behavior,
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Connector for MockConnector {
        fn metadata(&self) -> &ConnectorMetadata {
            &self.metadata
        }

        fn status(&self) -> ConnectorStatus {
            self.status
        }

        fn validate_config(&self) -> ConnectorResult<()> {
            Ok(())
        }

        async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
            Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: self.status,
                detail: "mock".to_owned(),
                checked_at: ts("2026-12-11T12:00:00Z"),
            })
        }

        async fn search(
            &self,
            _ctx: &ConnectorExecutionContext,
            input: &SearchInput,
        ) -> ConnectorResult<ConnectorSearchOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.metadata.supports_input(input.kind()) {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: input.kind(),
                });
            }
            match &self.behavior {
                MockBehavior::EmitResults(results) => Ok(ConnectorSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status,
                    results: results.clone(),
                    notes: Vec::new(),
                }),
                MockBehavior::Fail(err) => Err(err.clone()),
                MockBehavior::Sleep(d) => {
                    tokio::time::sleep(*d).await;
                    Ok(ConnectorSearchOutcome {
                        connector_id: self.metadata.id.clone(),
                        connector_status: self.status,
                        results: Vec::new(),
                        notes: Vec::new(),
                    })
                }
            }
        }
    }

    fn make_profile_result(
        connector_id: &str,
        status: FindingStatus,
        origin: DataOrigin,
        source_ts: SourceTimestamp,
    ) -> NormalizedResult {
        let src_id = SourceId::new(connector_id).expect("src id");
        let source = SourceReference::new(
            src_id.clone(),
            "Mock Provider",
            SourceLocator::url("https://example.org/u/test").expect("url"),
            origin,
        )
        .expect("source");

        let payload = match status {
            FindingStatus::Verified | FindingStatus::Observed => {
                NormalizedPayload::Profile(ProfileSummary {
                    display_name: Some("Test User".to_owned()),
                    handle: Some("testuser".to_owned()),
                    profile_url: Some(
                        SourceLocator::url("https://example.org/u/test").expect("url"),
                    ),
                    account_id: Some("42".to_owned()),
                    bio: None,
                    followers_count: Some(10),
                    following_count: None,
                    public_items_count: Some(3),
                    account_created_at: source_ts.clone(),
                })
            }
            FindingStatus::NotFound => NormalizedPayload::Absent {
                query_target: "testuser".to_owned(),
            },
            FindingStatus::Restricted => NormalizedPayload::Restricted {
                reason: "Auth required".to_owned(),
                required_authorization: Some("OAuth".to_owned()),
            },
            FindingStatus::Unavailable => NormalizedPayload::Unavailable {
                reason: "Upstream maintenance".to_owned(),
            },
        };

        NormalizedResult {
            connector_id: src_id,
            finding_type: FindingType::Profile,
            status,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Medium, "Mock observation")
                .expect("conf"),
            severity: SeverityLevel::Informational,
            source,
            collected_at: ts("2026-12-11T12:00:00Z"),
            source_timestamp: source_ts,
            evidence_id: None,
            evidence_sha256: None,
            payload,
        }
    }

    async fn setup_db_and_vault(
        label: &str,
    ) -> (
        TempEnv,
        DatabasePool,
        EvidenceVault,
        InvestigatorIdentity,
        CaseIdentity,
    ) {
        let env = TempEnv::new(label);
        let cfg = EvidenceStorageConfig::new(env.vault_dir.to_string_lossy(), 1024 * 1024)
            .expect("vault cfg");
        let vault = EvidenceVault::new(&cfg).expect("vault");

        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("connect");
        pool.migrate().await.expect("migrate");

        let analyst = InvestigatorIdentity::new(
            InvestigatorId::new("inv-analyst").expect("id"),
            "analyst_1",
            Some("Analyst One"),
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv");
        InvestigatorRepository::create(&pool, &analyst, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("insert analyst");

        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "ANV_ENG_A",
            "Case A",
            analyst.id().clone(),
            CaseStatus::Active,
            ts("2026-12-11T09:00:00Z"),
        )
        .expect("case");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("insert case");

        (env, pool, vault, analyst, case_a)
    }

    fn access_for(inv: &InvestigatorIdentity, cases: Vec<CaseId>) -> AccessContext {
        AccessContext::new(
            AuthenticatedActor::from_identity(inv.clone()),
            AuthenticationOutcome::Authenticated,
            cases,
            RequestOrigin::Api,
            ts("2026-12-11T11:55:00Z"),
        )
    }

    #[tokio::test]
    async fn valid_investigation_request_executes_and_persists_findings() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("valid").await;
        let conn = Arc::new(MockConnector::new(
            "conn-alpha",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::EmitResults(vec![make_profile_result(
                "conn-alpha",
                FindingStatus::Observed,
                DataOrigin::PublicWeb,
                SourceTimestamp::available(ts("2020-01-01T00:00:00Z"), TimezoneInfo::Utc, None)
                    .expect("ts"),
            )]),
        ));
        let mut reg = ConnectorRegistry::new();
        reg.register(conn.clone()).expect("reg");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let req = InvestigationRequest {
            investigation_id: InvestigationId::new("job-001").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };

        let out = engine
            .execute(Some(&ctx), &mut ledger, req)
            .await
            .expect("execution succeeds");
        assert_eq!(out.investigation.status(), InvestigationStatus::Completed);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(conn.call_count(), 1);

        let persisted = FindingRepository::list_by_investigation(&pool, out.investigation.id())
            .await
            .expect("list persisted");
        assert_eq!(persisted, out.findings);
    }

    #[tokio::test]
    async fn invalid_request_is_rejected() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("invalid_req").await;
        let engine = InvestigationEngine::new(
            pool,
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let zero_concurrency = InvestigationRequest {
            investigation_id: InvestigationId::new("job-bad-1").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits {
                max_concurrency: 0,
                ..CollectionLimits::default()
            },
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute(Some(&ctx), &mut ledger, zero_concurrency)
                .await,
            Err(EngineError::InvalidRequest {
                field: "limits.max_concurrency",
                ..
            })
        ));

        let empty_filter = InvestigationRequest {
            investigation_id: InvestigationId::new("job-bad-2").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(Some(Vec::new())),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine.execute(Some(&ctx), &mut ledger, empty_filter).await,
            Err(EngineError::InvalidRequest {
                field: "scope.allowed_connectors",
                ..
            })
        ));

        // Spoofed investigator_id mismatching AccessContext actor is rejected
        let spoofed_actor = InvestigationRequest {
            investigation_id: InvestigationId::new("job-bad-3").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: InvestigatorId::new("inv-other").expect("id"),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine.execute(Some(&ctx), &mut ledger, spoofed_actor).await,
            Err(EngineError::InvalidRequest {
                field: "investigator_id",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn unauthorized_investigator_and_cross_case_access_are_denied() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("authz").await;
        let auditor = InvestigatorIdentity::new(
            InvestigatorId::new("inv-auditor").expect("id"),
            "auditor_1",
            None,
            InvestigatorRole::Auditor,
            true,
        )
        .expect("auditor");
        InvestigatorRepository::create(&pool, &auditor, ts("2026-12-11T08:05:00Z"))
            .await
            .expect("insert auditor");

        let engine = InvestigationEngine::new(
            pool,
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let mut ledger = CustodyLedger::new();

        // Missing AccessContext denied
        let req_missing = InvestigationRequest {
            investigation_id: InvestigationId::new("job-none").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine.execute(None, &mut ledger, req_missing).await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // Read-only Auditor denied executing InvestigationManage
        let auditor_ctx = access_for(&auditor, vec![case_a.id().clone()]);
        let req_auditor = InvestigationRequest {
            investigation_id: InvestigationId::new("job-aud").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: auditor.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute(Some(&auditor_ctx), &mut ledger, req_auditor)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // Analyst authorized only for Case A cannot execute or read Case B
        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let case_b = CaseId::new("case-b").expect("case b");
        let req_cross = InvestigationRequest {
            investigation_id: InvestigationId::new("job-cross").expect("id"),
            case_id: case_b.clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute(Some(&analyst_ctx), &mut ledger, req_cross)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // Analyst executes Case A job, then Auditor (read-only) CAN view Case A results via narrower permission
        let req_a = InvestigationRequest {
            investigation_id: InvestigationId::new("job-viewable").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::username("octocat").expect("u"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        engine
            .execute(Some(&analyst_ctx), &mut ledger, req_a)
            .await
            .expect("analyst runs job");

        let (loaded_inv, _) = engine
            .get_investigation_results(
                Some(&auditor_ctx),
                case_a.id(),
                &InvestigationId::new("job-viewable").expect("id"),
            )
            .await
            .expect("auditor can view authorized case investigation");
        assert_eq!(loaded_inv.id().as_str(), "job-viewable");

        // Auditor with Case B context cannot read Case A investigation
        let auditor_b_ctx = access_for(&auditor, vec![case_b.clone()]);
        assert!(matches!(
            engine
                .get_investigation_results(
                    Some(&auditor_b_ctx),
                    &case_b,
                    &InvestigationId::new("job-viewable").expect("id"),
                )
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));
    }

    #[tokio::test]
    async fn compatible_connector_selection_and_unsupported_inputs() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("selection").await;
        let user_ok = Arc::new(MockConnector::new(
            "conn-user-ok",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::EmitResults(Vec::new()),
        ));
        let user_unavail = Arc::new(MockConnector::new(
            "conn-user-down",
            SearchInputKind::Username,
            ConnectorStatus::Unavailable,
            MockBehavior::EmitResults(Vec::new()),
        ));
        let domain_only = Arc::new(MockConnector::new(
            "conn-domain",
            SearchInputKind::Domain,
            ConnectorStatus::Active,
            MockBehavior::EmitResults(Vec::new()),
        ));

        let mut reg = ConnectorRegistry::new();
        reg.register(user_ok.clone()).expect("reg");
        reg.register(user_unavail.clone()).expect("reg");
        reg.register(domain_only.clone()).expect("reg");

        let engine = InvestigationEngine::new(
            pool,
            vault,
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let out = engine
            .execute(
                Some(&ctx),
                &mut ledger,
                InvestigationRequest {
                    investigation_id: InvestigationId::new("job-sel-1").expect("id"),
                    case_id: case_a.id().clone(),
                    investigator_id: analyst.id().clone(),
                    input: SearchInput::username("octocat").expect("u"),
                    scope: InvestigationScope::normal(None),
                    limits: CollectionLimits::default(),
                    origin: RequestOrigin::Cli,
                    cancel: None,
                },
            )
            .await
            .expect("exec ok");

        assert_eq!(user_ok.call_count(), 1);
        assert_eq!(user_unavail.call_count(), 0);
        assert_eq!(domain_only.call_count(), 0);
        assert_eq!(
            out.skipped_connectors,
            vec![(
                SourceId::new("conn-user-down").expect("id"),
                ConnectorStatus::Unavailable
            )]
        );
        assert_eq!(
            out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );

        // Input kind supported by zero connectors runs cleanly with 0 findings (no fabricated data)
        let phone_out = engine
            .execute(
                Some(&ctx),
                &mut ledger,
                InvestigationRequest {
                    investigation_id: InvestigationId::new("job-sel-2").expect("id"),
                    case_id: case_a.id().clone(),
                    investigator_id: analyst.id().clone(),
                    input: SearchInput::phone_number("+14155552671").expect("phone"),
                    scope: InvestigationScope::normal(None),
                    limits: CollectionLimits::default(),
                    origin: RequestOrigin::Cli,
                    cancel: None,
                },
            )
            .await
            .expect("unsupported input yields empty honest outcome");
        assert!(phone_out.findings.is_empty());
        assert!(phone_out.connector_reports.is_empty());
    }

    #[tokio::test]
    async fn multiple_connectors_and_partial_failure_isolation() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("partial_fail").await;
        let failing = Arc::new(MockConnector::new(
            "a-failing",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::Fail(ConnectorError::ProviderUnavailable {
                connector_id: SourceId::new("a-failing").expect("id"),
                reason: "upstream 503",
            }),
        ));
        let succeeding = Arc::new(MockConnector::new(
            "b-succeeding",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::EmitResults(vec![make_profile_result(
                "b-succeeding",
                FindingStatus::Observed,
                DataOrigin::PublicWeb,
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            )]),
        ));

        let mut reg = ConnectorRegistry::new();
        reg.register(failing).expect("reg");
        reg.register(succeeding).expect("reg");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let out = engine
            .execute(
                Some(&ctx),
                &mut ledger,
                InvestigationRequest {
                    investigation_id: InvestigationId::new("job-partial").expect("id"),
                    case_id: case_a.id().clone(),
                    investigator_id: analyst.id().clone(),
                    input: SearchInput::username("octocat").expect("u"),
                    scope: InvestigationScope::normal(None),
                    limits: CollectionLimits {
                        max_concurrency: 2,
                        ..CollectionLimits::default()
                    },
                    origin: RequestOrigin::Api,
                    cancel: None,
                },
            )
            .await
            .expect("partial failure preserves successful connector findings");

        assert_eq!(
            out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.connector_reports.len(), 2);
        // Deterministic ordering by connector_id
        assert_eq!(out.connector_reports[0].connector_id.as_str(), "a-failing");
        assert!(matches!(
            out.connector_reports[0].state,
            ConnectorRunState::Failed { .. }
        ));
        assert_eq!(
            out.connector_reports[1].connector_id.as_str(),
            "b-succeeding"
        );
        assert!(matches!(
            out.connector_reports[1].state,
            ConnectorRunState::Succeeded { result_count: 1 }
        ));
    }

    #[tokio::test]
    async fn cancellation_aborts_execution_and_persists_cancelled_status() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("cancel").await;
        let slow = Arc::new(MockConnector::new(
            "slow-conn",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::Sleep(Duration::from_secs(5)),
        ));
        let mut reg = ConnectorRegistry::new();
        reg.register(slow).expect("reg");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = cancel_tx.send(true);
        });

        let inv_id = InvestigationId::new("job-cancel").expect("id");
        let res = engine
            .execute(
                Some(&ctx),
                &mut ledger,
                InvestigationRequest {
                    investigation_id: inv_id.clone(),
                    case_id: case_a.id().clone(),
                    investigator_id: analyst.id().clone(),
                    input: SearchInput::username("octocat").expect("u"),
                    scope: InvestigationScope::normal(None),
                    limits: CollectionLimits::default(),
                    origin: RequestOrigin::Cli,
                    cancel: Some(cancel_rx),
                },
            )
            .await;

        assert!(matches!(res, Err(EngineError::Cancelled)));
        let stored_inv = InvestigationRepository::get_by_id(&pool, &inv_id)
            .await
            .expect("investigation persisted");
        assert_eq!(stored_inv.status(), InvestigationStatus::Cancelled);
    }

    #[tokio::test]
    async fn statuses_timestamps_and_public_vs_private_origins_are_preserved() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("epistemic").await;
        let src_ts = SourceTimestamp::available(
            ts("2023-05-10T14:20:00Z"),
            TimezoneInfo::fixed_offset_minutes(330).expect("ist"),
            Some("2023-05-10T19:50:00+05:30"),
        )
        .expect("ts");

        let results = vec![
            NormalizedResult {
                connector_id: SourceId::new("ep-conn").expect("id"),
                finding_type: FindingType::VulnerabilityMatch,
                status: FindingStatus::Verified,
                confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Verified CVE")
                    .expect("c"),
                severity: SeverityLevel::High,
                source: SourceReference::new(
                    SourceId::new("ep-conn").expect("id"),
                    "Public Registry",
                    SourceLocator::url("https://nvd.nist.gov/vuln/detail/CVE-2024-0001")
                        .expect("u"),
                    DataOrigin::PublicRegistry,
                )
                .expect("s"),
                collected_at: ts("2026-12-11T12:00:00Z"),
                source_timestamp: src_ts.clone(),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Infrastructure(InfrastructureSummary {
                    target: "CVE-2024-0001".to_owned(),
                    cve_id: Some("CVE-2024-0001".to_owned()),
                    cvss_base_score_tenths: Some(88),
                    description: Some("Vuln".to_owned()),
                    published_at: src_ts.clone(),
                    last_modified_at: SourceTimestamp::unavailable(
                        TimestampUnavailableReason::NotExposedBySource,
                    ),
                    references: Vec::new(),
                }),
            },
            make_profile_result(
                "ep-conn",
                FindingStatus::Observed,
                DataOrigin::PublicWeb,
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            ),
            make_profile_result(
                "ep-conn",
                FindingStatus::NotFound,
                DataOrigin::PublicWeb,
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            ),
            make_profile_result(
                "ep-conn",
                FindingStatus::Restricted,
                DataOrigin::AuthorizedApi,
                SourceTimestamp::unavailable(TimestampUnavailableReason::RestrictedBySource),
            ),
            make_profile_result(
                "ep-conn",
                FindingStatus::Unavailable,
                DataOrigin::AccountOwnerExport,
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            ),
        ];

        let conn = Arc::new(MockConnector::new(
            "ep-conn",
            SearchInputKind::Username,
            ConnectorStatus::Active,
            MockBehavior::EmitResults(results),
        ));
        let mut reg = ConnectorRegistry::new();
        reg.register(conn).expect("reg");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let out = engine
            .execute(
                Some(&ctx),
                &mut ledger,
                InvestigationRequest {
                    investigation_id: InvestigationId::new("job-ep").expect("id"),
                    case_id: case_a.id().clone(),
                    investigator_id: analyst.id().clone(),
                    input: SearchInput::username("epuser").expect("u"),
                    scope: InvestigationScope::normal(None),
                    limits: CollectionLimits::default(),
                    origin: RequestOrigin::Api,
                    cancel: None,
                },
            )
            .await
            .expect("exec ok");

        assert_eq!(out.findings.len(), 5);
        assert_eq!(out.findings[0].status(), FindingStatus::Verified);
        assert_eq!(
            out.findings[0].classification(),
            EvidenceClassification::PublicOsint
        );
        assert_eq!(out.findings[0].collection().source_timestamp(), &src_ts);

        assert_eq!(out.findings[1].status(), FindingStatus::Observed);
        assert_eq!(out.findings[2].status(), FindingStatus::NotFound);
        assert!(!out.findings[2].status().proves_non_existence());
        assert_eq!(out.findings[3].status(), FindingStatus::Restricted);
        assert_eq!(
            out.findings[3].classification(),
            EvidenceClassification::AuthorizedPrivate
        );
        assert_eq!(out.findings[4].status(), FindingStatus::Unavailable);
        assert_eq!(
            out.findings[4].classification(),
            EvidenceClassification::AuthorizedPrivate
        );
    }

    #[tokio::test]
    async fn sensitive_inputs_are_redacted_in_debug_errors_and_audit_logs() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("redact").await;
        let engine = InvestigationEngine::new(
            pool.clone(),
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::default(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let sensitive_email = "private.target.person@example.org";
        let req = InvestigationRequest {
            investigation_id: InvestigationId::new("job-redact").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::email(sensitive_email).expect("email"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };

        let dbg_req = format!("{req:?}");
        assert!(!dbg_req.contains("private.target.person"));

        let out = engine
            .execute(Some(&ctx), &mut ledger, req)
            .await
            .expect("exec ok");
        let dbg_out = format!("{out:?}");
        assert!(!dbg_out.contains("private.target.person"));

        let audits = AuditRepository::list_by_case(&pool, case_a.id())
            .await
            .expect("audits");
        assert_eq!(audits.len(), 2);
        let audit_dbg = format!("{audits:?}");
        assert!(!audit_dbg.contains("private.target.person"));
    }

    #[tokio::test]
    async fn ssrf_and_outbound_network_policy_blocks_private_targets() {
        let strict = OutboundNetworkPolicy::public_internet_strict();
        for blocked in [
            "http://example.com/profile",
            "https://127.0.0.1/admin",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/internal",
            "https://192.168.1.10/router",
            "https://[::1]/local",
            "https://[::ffff:127.0.0.1]/mapped",
            "https://user@127.0.0.1/trick",
            "https://localhost/panel",
            "https://metadata.internal/token",
        ] {
            assert!(
                matches!(
                    validate_url_target(blocked, strict).await,
                    Err(EngineError::NetworkPolicyBlocked { .. })
                ),
                "policy must block {blocked}"
            );
        }

        // Literal public IP allowed when HTTPS
        assert!(validate_url_target("https://93.184.216.34/public", strict)
            .await
            .is_ok());

        // Engine blocks private ProfileUrl by default, allows only with explicit policy + scope override
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("ssrf_engine").await;
        let engine_blocked = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let blocked_req = InvestigationRequest {
            investigation_id: InvestigationId::new("job-ssrf-1").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::profile_url("http://127.0.0.1:8080/u/root").expect("url"),
            scope: InvestigationScope::normal(None),
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine_blocked
                .execute(Some(&ctx), &mut ledger, blocked_req)
                .await,
            Err(EngineError::NetworkPolicyBlocked { .. })
        ));

        let engine_controlled = InvestigationEngine::new(
            pool,
            vault,
            Arc::new(ConnectorRegistry::new()),
            PolicyEngine::new(AppEnvironment::Development),
            OutboundNetworkPolicy::controlled_deployment_allow_private(),
        );
        let mut controlled_scope = InvestigationScope::normal(None);
        controlled_scope.allow_private_network_targets = true;
        let allowed_req = InvestigationRequest {
            investigation_id: InvestigationId::new("job-ssrf-2").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            input: SearchInput::profile_url("http://127.0.0.1:8080/u/lab").expect("url"),
            scope: controlled_scope,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(engine_controlled
            .execute(Some(&ctx), &mut ledger, allowed_req)
            .await
            .is_ok());
    }

    struct SyntheticMockDeepConnector {
        meta: ConnectorMetadata,
        caps: Vec<anviksha_connectors::DeepSearchCapabilityDescriptor>,
        origin: DataOrigin,
    }

    #[async_trait]
    impl Connector for SyntheticMockDeepConnector {
        fn metadata(&self) -> &ConnectorMetadata {
            &self.meta
        }

        fn status(&self) -> ConnectorStatus {
            ConnectorStatus::Limited
        }

        fn validate_config(&self) -> anviksha_connectors::ConnectorResult<()> {
            Ok(())
        }

        async fn health_check(
            &self,
        ) -> anviksha_connectors::ConnectorResult<anviksha_connectors::HealthCheckResult> {
            Ok(anviksha_connectors::HealthCheckResult {
                connector_id: self.meta.id.clone(),
                status: ConnectorStatus::Limited,
                detail: "synthetic deep mock".to_owned(),
                checked_at: ts("2026-12-12T10:00:00Z"),
            })
        }

        async fn search(
            &self,
            _ctx: &ConnectorExecutionContext,
            _input: &SearchInput,
        ) -> anviksha_connectors::ConnectorResult<ConnectorSearchOutcome> {
            unreachable!("normal search not called in deep mock")
        }
    }

    #[async_trait]
    impl anviksha_connectors::DeepSearchConnector for SyntheticMockDeepConnector {
        fn deep_capabilities(&self) -> &[anviksha_connectors::DeepSearchCapabilityDescriptor] {
            &self.caps
        }

        async fn collect_deep(
            &self,
            ctx: &ConnectorExecutionContext,
            query: &anviksha_connectors::DeepCollectionQuery,
        ) -> anviksha_connectors::ConnectorResult<anviksha_connectors::DeepSearchOutcome> {
            anviksha_connectors::validate_deep_connector_query(self, query)?;

            let source = SourceReference::new(
                self.meta.id.clone(),
                self.meta.name,
                SourceLocator::url("https://synthetic.example.test/u/target/post/1").expect("u"),
                self.origin,
            )
            .expect("src");
            let ev_ref = anviksha_core::EvidenceReference::captured(
                anviksha_core::EvidenceId::new("ev-synth-deep-1").expect("ev"),
                anviksha_core::Sha256Digest::parse(
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                )
                .expect("sha"),
                128,
                Some("application/json"),
                None,
            )
            .expect("ev ref");
            let conf =
                ConfidenceAssessment::new(ConfidenceLevel::Medium, "Synthetic deep post fixture")
                    .expect("conf");
            let pub_ts =
                SourceTimestamp::available(ts("2026-12-10T09:00:00Z"), TimezoneInfo::Utc, None)
                    .expect("ts");

            let post = anviksha_core::PublicPost {
                case_id: ctx.case_id.clone(),
                post_id: "post-synth-1".to_owned(),
                platform: "synthetic-social".to_owned(),
                post_url: Some(source.locator().clone()),
                author: anviksha_core::PlatformAccountRef::try_new(
                    "synthetic-social",
                    None,
                    Some("synth_user"),
                    None,
                )
                .expect("author"),
                content_text: Some("Synthetic public post content".to_owned()),
                published_at: pub_ts.clone(),
                collected_at: ctx.collected_at,
                engagement: None,
                media_references: Vec::new(),
                source: source.clone(),
                evidence: ev_ref.clone(),
                confidence: conf.clone(),
                status: FindingStatus::Observed,
                historical_state: Some(
                    anviksha_core::HistoricalIntegrityState::LastSuccessfullyObserved {
                        last_observed_at: ctx.collected_at,
                    },
                ),
            };

            let snap = anviksha_core::CollectionSnapshot {
                snapshot_id: "snap-synth-1".to_owned(),
                case_id: ctx.case_id.clone(),
                investigation_id: anviksha_core::InvestigationId::new("inv-deep-eng-1")
                    .expect("inv"),
                collected_at: ctx.collected_at,
                collector_source: source.clone(),
                target_locator: source.locator().clone(),
                status: FindingStatus::Observed,
                confidence: conf.clone(),
                evidence: ev_ref,
                posts: vec![post],
                comments: Vec::new(),
                revisions: Vec::new(),
                media_references: Vec::new(),
                historical_records: Vec::new(),
                completeness: None,
            };

            let norm = NormalizedResult {
                connector_id: self.meta.id.clone(),
                finding_type: FindingType::Post,
                status: FindingStatus::Observed,
                confidence: conf,
                severity: SeverityLevel::Informational,
                source,
                collected_at: ctx.collected_at,
                source_timestamp: pub_ts,
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::DeepSnapshot(snap.clone()),
            };

            Ok(anviksha_connectors::DeepSearchOutcome {
                connector_id: self.meta.id.clone(),
                connector_status: ConnectorStatus::Limited,
                capability: query.capability,
                status: FindingStatus::Observed,
                snapshot: Some(snap),
                profile_activity: None,
                historical_activity: None,
                normalized_results: vec![norm],
                notes: vec!["Synthetic deep snapshot fixture".to_owned()],
            })
        }
    }

    #[tokio::test]
    async fn engine_execute_deep_enforces_capabilities_rbac_evidence_vault_and_origins() {
        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("deep_eng").await;
        let case_b = CaseIdentity::new(
            CaseId::new("case-b-deep").expect("cb"),
            "CASE-BD",
            "Unauthorized Deep Case",
            analyst.id().clone(),
            CaseStatus::Open,
            ts("2026-12-12T08:00:00Z"),
        )
        .expect("cb");
        CaseRepository::create(&pool, &case_b)
            .await
            .expect("ins cb");

        let auditor = InvestigatorIdentity::new(
            InvestigatorId::new("inv-aud-deep").expect("aud id"),
            "auditor_deep",
            None,
            InvestigatorRole::Auditor,
            true,
        )
        .expect("aud");
        InvestigatorRepository::create(&pool, &auditor, ts("2026-12-12T08:00:00Z"))
            .await
            .expect("ins aud");

        let deep_conn = Arc::new(SyntheticMockDeepConnector {
            meta: ConnectorMetadata {
                id: SourceId::new("synthetic-deep-post").expect("sid"),
                name: "Synthetic Deep Post Fixture",
                description: "Synthetic test-only Deep Search connector",
                provider_id: "synthetic",
                version: "0.1.0",
                requires_credentials: false,
                capabilities: vec![ConnectorCapability {
                    input_kind: SearchInputKind::PostUrl,
                    finding_types: vec![FindingType::Post],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Synthetic public post lookup",
                }],
            },
            caps: vec![anviksha_connectors::DeepSearchCapabilityDescriptor {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                supported: true,
                data_origin: DataOrigin::PublicWeb,
                media_download_permitted: false,
                description: "Synthetic post discovery fixture",
                limitation_note: None,
            }],
            origin: DataOrigin::PublicWeb,
        });

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(deep_conn).expect("reg deep");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_strict(),
        );

        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let auditor_ctx = access_for(&auditor, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        // 1. Auditor (read-only) & cross-case Analyst denied cleanly.
        let auditor_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-deep-aud-deny").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: auditor.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::post_url("https://93.184.216.34/u/target/post/1")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&auditor_ctx), &mut ledger, auditor_req)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        let cross_case_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-deep-cross-deny").expect("id"),
            case_id: case_b.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::post_url("https://93.184.216.34/u/target/post/1")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&analyst_ctx), &mut ledger, cross_case_req)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // 2. Unsupported capability rejected explicitly without silent downgrade to Normal Search.
        let unsupported_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-deep-unsup").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability:
                    anviksha_connectors::DeepSearchCapabilityKind::PublicEngagementCollection,
                target: SearchInput::post_url("https://93.184.216.34/u/target/post/1")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&analyst_ctx), &mut ledger, unsupported_req)
                .await,
            Err(EngineError::UnsupportedCapability { .. })
        ));

        // 3. Disallowed media download yields failed connector report cleanly without downloading media.
        let media_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-deep-media-block").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::post_url("https://93.184.216.34/u/target/post/1")
                    .expect("url"),
                allow_media_download: true,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let media_out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, media_req)
            .await
            .expect("failed connector returns outcome with Failed state");
        assert_eq!(
            media_out.investigation.status(),
            InvestigationStatus::Failed
        );

        // 4. Valid Deep Search execution captures SHA-256 snapshot in EvidenceVault + persists finding with PublicOsint origin.
        let valid_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-deep-eng-1").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::post_url("https://93.184.216.34/u/target/post/1")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let ok_out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, valid_req)
            .await
            .expect("valid deep search");
        assert_eq!(
            ok_out.investigation.status(),
            InvestigationStatus::Completed
        );
        assert_eq!(ok_out.findings.len(), 1);
        let f = &ok_out.findings[0];
        assert!(f.is_public_osint());
        assert_eq!(f.status(), FindingStatus::Observed);
        assert!(f.evidence().has_captured_payload());
        let ev_verify = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                f.evidence().evidence_id(),
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-deep-verify-1").expect("cid"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("vault integrity check succeeds");
        match ev_verify {
            anviksha_evidence::VerificationStatus::Verified { sha256, .. } => {
                assert_eq!(Some(&sha256), f.evidence().sha256());
            }
            other => panic!("expected Verified status, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bluesky_engine_executes_deep_vaults_sha256_enforces_rbac_and_partial_failures() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let fail_likes = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_ref = Arc::clone(&fail_likes);

        let srv_handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut sock, _)) = listener.accept().await {
                let do_fail = fail_ref.load(std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, body) = if line.contains("getProfile") {
                        (
                            "200 OK",
                            r#"{"did":"did:plc:eng1","handle":"engtest.bsky.social"}"#.to_owned(),
                        )
                    } else if line.contains("getAuthorFeed") {
                        (
                            "200 OK",
                            r#"{
                                "feed": [{
                                    "post": {
                                        "uri": "at://did:plc:eng1/app.bsky.feed.post/p1",
                                        "author": {"did":"did:plc:eng1","handle":"engtest.bsky.social"},
                                        "record": {"text":"Engine deep search fixture","createdAt":"2026-12-12T09:00:00Z"},
                                        "likeCount": 4,
                                        "repostCount": 1
                                    }
                                }]
                            }"#
                            .to_owned(),
                        )
                    } else if line.contains("getLikes") {
                        if do_fail {
                            (
                                "429 Too Many Requests",
                                r#"{"error":"RateLimit"}"#.to_owned(),
                            )
                        } else {
                            (
                                "200 OK",
                                r#"{"likes":[{"createdAt":"2026-12-12T09:05:00Z","actor":{"did":"did:plc:lk1","handle":"lk1.bsky.social"}}]}"#.to_owned(),
                            )
                        }
                    } else if line.contains("getRepostedBy") {
                        ("200 OK", r#"{"repostedBy":[]}"#.to_owned())
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    };
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(raw.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("bsky_eng").await;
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
                user_agent: "anviksha-eng-test/0.1".to_owned(),
            },
            anviksha_connectors::BlueskyCollectionBounds::default(),
        )
        .expect("bsky loopback");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg deep");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        // 1. Cross-case denial on Bluesky Deep Search target.
        let bad_case_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-bsky-cross").expect("id"),
            case_id: CaseId::new("case-other-eng").expect("id"),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::username("engtest.bsky.social").expect("u"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Cli,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&analyst_ctx), &mut ledger, bad_case_req)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // 2. Successful Bluesky Deep Search stores structured snapshot JSON in EvidenceVault with verified SHA-256.
        let ok_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-bsky-ok").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::profile_url("https://bsky.app/profile/engtest.bsky.social")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, ok_req)
            .await
            .expect("ok execute_deep");
        assert_eq!(out.investigation.status(), InvestigationStatus::Completed);
        assert!(!out.findings.is_empty());
        let first_f = &out.findings[0];
        assert!(first_f.is_public_osint());
        assert!(first_f.evidence().has_captured_payload());

        let ver = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                first_f.evidence().evidence_id(),
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-bsky-v-1").expect("ce"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("verify integrity");
        assert!(ver.is_verified());

        // 3. Partial engagement API failure returns CompletedWithRestrictions without fabricating 0 counts or omitting real posts.
        fail_likes.store(true, std::sync::atomic::Ordering::SeqCst);
        let partial_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-bsky-part").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability:
                    anviksha_connectors::DeepSearchCapabilityKind::PublicEngagementCollection,
                target: SearchInput::username("engtest.bsky.social").expect("u"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let part_out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, partial_req)
            .await
            .expect("partial returns outcome");
        assert_eq!(
            part_out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );
        assert!(part_out
            .findings
            .iter()
            .any(|f| f.status() == FindingStatus::Observed));
        assert!(part_out
            .findings
            .iter()
            .any(|f| f.status() == FindingStatus::Unavailable));

        srv_handle.abort();
    }

    #[tokio::test]
    async fn bluesky_partial_snapshot_engine_retains_evidence_notes_and_tampering_check() {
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
                let body = if line.contains("getProfile") {
                    r#"{"did":"did:plc:capeng","handle":"cappedeng.bsky.social"}"#
                } else if line.contains("getAuthorFeed") {
                    r#"{
                        "cursor":"more-pages-available",
                        "feed":[{
                            "post":{
                                "uri":"at://did:plc:capeng/app.bsky.feed.post/3k2p1",
                                "cid":"bafyreicapped01",
                                "author":{"did":"did:plc:capeng","handle":"cappedeng.bsky.social"},
                                "record":{"text":"Page 1 partial post","createdAt":"2026-12-10T10:00:00Z"}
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

        let (env, pool, vault, analyst, case_a) = setup_db_and_vault("bsky_partial_eng").await;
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
                user_agent: "anviksha-eng-partial/0.1".to_owned(),
            },
            anviksha_connectors::BlueskyCollectionBounds {
                feed_page_limit: 1,
                max_feed_pages: 1,
                ..anviksha_connectors::BlueskyCollectionBounds::default()
            },
        )
        .expect("bsky mock");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        let partial_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-bsky-capped").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::username("cappedeng.bsky.social").expect("u"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };

        let out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, partial_req)
            .await
            .expect("capped deep run");

        // Incomplete pagination MUST surface CompletedWithRestrictions + partial_collection=true.
        assert_eq!(
            out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );
        assert!(out.partial_collection);
        assert!(!out.incomplete_reasons.is_empty());

        // Evidence custody metadata and stored JSON preserve partial status cleanly.
        let ev_id = out.findings[0].evidence().evidence_id();
        let custody_ev = ledger.events_for_evidence(ev_id);
        assert!(custody_ev.iter().any(|ev| ev
            .metadata()
            .entries()
            .get("collection_notes")
            .is_some_and(|v| v.contains("collection_status=PARTIAL"))));

        // Unauthorized Analyst export is denied cleanly; untampered verify succeeds; tampered blob fails verify.
        let policy = PolicyEngine::new(AppEnvironment::Production);
        let export_dest = env.root.join("denied_export.json");
        assert!(matches!(
            vault
                .export_evidence(
                    &pool,
                    &mut ledger,
                    &policy,
                    Some(&analyst_ctx),
                    ev_id,
                    &export_dest,
                    anviksha_evidence::CustodyEventId::new("ce-exp-v").expect("ce"),
                    anviksha_evidence::CustodyEventId::new("ce-exp-e").expect("ce"),
                    anviksha_core::Timestamp::now_utc().expect("clock"),
                    "unauthorized analyst export",
                )
                .await,
            Err(anviksha_evidence::EvidenceError::AuthorizationDenied(_))
        ));

        let stored_blob = env
            .vault_dir
            .join("cases")
            .join(case_a.id().as_str())
            .join("objects")
            .join(format!("{}.evd", ev_id.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&stored_blob, fs::Permissions::from_mode(0o644));
        }
        let mut tampered = fs::read(&stored_blob).expect("read vaulted");
        tampered[0] ^= 0xFF;
        fs::write(&stored_blob, tampered).expect("tamper byte");

        let ver = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                ev_id,
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-tamper-chk").expect("ce"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("verify runs cleanly on tampered file");
        assert!(!ver.is_verified());

        srv_handle.abort();
    }

    #[tokio::test]
    async fn mastodon_engine_multi_connector_routing_partial_evidence_and_case_isolation() {
        let masto_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind masto");
        let masto_addr = masto_listener.local_addr().expect("addr");
        let masto_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = masto_listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let (extra_hdr, body) = if line.contains("/api/v1/accounts/lookup") {
                    (
                        "",
                        r#"{"id":"11","username":"mastoeng","acct":"mastoeng","url":"https://mastodon.example/@mastoeng"}"#,
                    )
                } else if line.contains("/api/v1/accounts/11/statuses") {
                    // Emits Link rel="next" header so max_status_pages=1 terminates cleanly as PARTIAL!
                    (
                        "Link: <https://mastodon.example/api/v1/accounts/11/statuses?max_id=next>; rel=\"next\"\r\n",
                        r#"[{"id":"901","created_at":"2026-12-10T10:00:00Z","visibility":"public","content":"<p>Engine Masto post</p>","url":"https://mastodon.example/@mastoeng/901","account":{"id":"11","username":"mastoeng","acct":"mastoeng"}}]"#,
                    )
                } else {
                    ("", "{}")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}",
                    body.len(),
                    extra_hdr,
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let (_env, pool, vault, analyst, case_a) = setup_db_and_vault("masto_eng").await;
        // Register BOTH BlueskyConnector and MastodonConnector cleanly inside one registry.
        let bsky = anviksha_connectors::BlueskyConnector::new_loopback_mock(
            format!("http://{masto_addr}"),
            anviksha_connectors::HttpRequestConfig::default(),
            anviksha_connectors::BlueskyCollectionBounds::default(),
        )
        .expect("bsky mock");
        let masto = anviksha_connectors::MastodonConnector::new_loopback_mock(
            format!("http://{masto_addr}"),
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
                user_agent: "anviksha-eng-masto/0.1".to_owned(),
            },
            anviksha_connectors::MastodonCollectionBounds {
                status_page_limit: 5,
                max_status_pages: 1,
                ..anviksha_connectors::MastodonCollectionBounds::default()
            },
            Some("mastodon.example"),
            &["mastodon.example"],
            None,
        )
        .expect("masto mock");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg bsky");
        reg.register_deep(Arc::new(masto)).expect("reg masto");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let mut ledger = CustodyLedger::new();

        // 1. Unallowlisted target fails with UnsupportedCapability rather than silent fallback.
        let unsupported_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-masto-unsup").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::profile_url("https://untrusted.social/@mastoeng")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&analyst_ctx), &mut ledger, unsupported_req)
                .await,
            Err(EngineError::UnsupportedCapability { .. })
        ));

        // 2. Allowlisted Mastodon profile routes strictly to `mastodon-public` (ignoring Bluesky),
        //    retains partial collection status in vault custody notes, and verifies SHA-256.
        let masto_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-masto-ok").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::profile_url("https://mastodon.example/@mastoeng")
                    .expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, masto_req)
            .await
            .expect("masto deep succeeds");
        assert_eq!(out.connector_reports.len(), 1);
        assert_eq!(
            out.connector_reports[0].connector_id.as_str(),
            "mastodon-public"
        );
        assert_eq!(
            out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );
        assert!(out.partial_collection);
        assert!(out.findings[0].evidence().has_captured_payload());

        let ev_id = out.findings[0].evidence().evidence_id();
        assert!(ledger.events_for_evidence(ev_id).iter().any(|e| {
            e.metadata()
                .entries()
                .get("collection_notes")
                .is_some_and(|n| n.contains("collection_status=PARTIAL"))
        }));
        let ver = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                ev_id,
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-masto-v1").expect("ce"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("verify integrity");
        assert!(ver.is_verified());

        masto_srv.abort();
    }

    #[tokio::test]
    async fn reddit_engine_multi_connector_routing_partial_evidence_tamper_and_case_isolation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind reddit");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let body = if line.starts_with("POST /api/v1/access_token") {
                    r#"{"access_token":"eng-reddit-tok","token_type":"bearer","expires_in":3600}"#
                } else if line.contains("/r/rust/about") {
                    r#"{"kind":"t5","data":{"id":"2qh3l","display_name":"rust","display_name_prefixed":"r/rust","title":"Rust","subscribers":100,"subreddit_type":"public","created_utc":1359000000.0}}"#
                } else if line.contains("/r/rust/new") {
                    // Emits `after` cursor while max_listing_pages=1 -> PARTIAL collection
                    r#"{"kind":"Listing","data":{"after":"t3_nextpage","children":[{"kind":"t3","data":{"id":"rp1","author":"eng_user","subreddit_name_prefixed":"r/rust","title":"Engine Reddit Post","selftext":"Body","permalink":"/r/rust/comments/rp1/engine/","created_utc":1700000100.0,"score":10,"num_comments":0}}]}}"#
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

        let (env, pool, vault, analyst, case_a) = setup_db_and_vault("reddit_eng").await;
        let bsky = anviksha_connectors::BlueskyConnector::new_loopback_mock(
            format!("http://{addr}"),
            anviksha_connectors::HttpRequestConfig::default(),
            anviksha_connectors::BlueskyCollectionBounds::default(),
        )
        .expect("bsky mock");
        let reddit = anviksha_connectors::RedditConnector::new_loopback_mock(
            format!("http://{addr}/api/v1/access_token"),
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
                user_agent: "anviksha-eng-reddit/0.1".to_owned(),
            },
            anviksha_connectors::RedditCollectionBounds {
                listing_page_limit: 5,
                max_listing_pages: 1,
                ..anviksha_connectors::RedditCollectionBounds::default()
            },
            true,
            Some(anviksha_config::SecretString::new("eng-cid").expect("c")),
            Some(anviksha_config::SecretString::new("eng-csec").expect("s")),
            Some("linux:anviksha-eng:0.1 (by /u/eng)"),
        )
        .expect("reddit mock");

        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg bsky");
        reg.register_deep(Arc::new(reddit)).expect("reg reddit");

        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_standard(),
        );
        let analyst_ctx = access_for(&analyst, vec![case_a.id().clone()]);
        let case_b = CaseId::new("case-b-isolated").expect("b");
        let mut ledger = CustodyLedger::new();

        // Cross-case denied cleanly.
        let cross_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-red-cross").expect("id"),
            case_id: case_b.clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::profile_url("https://www.reddit.com/r/rust").expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        assert!(matches!(
            engine
                .execute_deep(Some(&analyst_ctx), &mut ledger, cross_req)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // Valid subreddit investigation routes strictly to `reddit-public`, vaults SHA-256 snapshot,
        // retains partial collection status, and detects storage tampering.
        let red_req = DeepInvestigationRequest {
            investigation_id: InvestigationId::new("inv-red-ok").expect("id"),
            case_id: case_a.id().clone(),
            investigator_id: analyst.id().clone(),
            query: anviksha_connectors::DeepCollectionQuery {
                capability: anviksha_connectors::DeepSearchCapabilityKind::PublicPostDiscovery,
                target: SearchInput::profile_url("https://www.reddit.com/r/rust").expect("url"),
                allow_media_download: false,
                prior_snapshot: None,
                comparison_snapshot: None,
            },
            allowed_connectors: None,
            allow_private_network_targets: false,
            limits: CollectionLimits::default(),
            origin: RequestOrigin::Api,
            cancel: None,
        };
        let out = engine
            .execute_deep(Some(&analyst_ctx), &mut ledger, red_req)
            .await
            .expect("reddit deep ok");
        assert_eq!(out.connector_reports.len(), 1);
        assert_eq!(
            out.connector_reports[0].connector_id.as_str(),
            "reddit-public"
        );
        assert!(out.partial_collection);
        assert_eq!(
            out.investigation.status(),
            InvestigationStatus::CompletedWithRestrictions
        );

        let ev_id = out.findings[0].evidence().evidence_id();
        let ver = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                ev_id,
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-red-v1").expect("ce"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("verify integrity");
        assert!(ver.is_verified());

        // Simulate file tampering inside the vault and confirm tamper detection rejects export!
        let stored_blob = env
            .vault_dir
            .join("cases")
            .join(case_a.id().as_str())
            .join("objects")
            .join(format!("{}.evd", ev_id.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&stored_blob, std::fs::Permissions::from_mode(0o644));
        }
        let mut tampered = std::fs::read(&stored_blob).expect("read vaulted");
        tampered[0] ^= 0xFF;
        std::fs::write(&stored_blob, tampered).expect("tamper byte");
        let ver_tampered = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                ev_id,
                analyst.id(),
                RequestOrigin::Api,
                anviksha_evidence::CustodyEventId::new("ce-red-v2").expect("ce"),
                anviksha_core::Timestamp::now_utc().expect("clock"),
            )
            .await
            .expect("tamper check ran");
        assert!(!ver_tampered.is_verified());

        // Unauthorized Analyst export is also denied cleanly.
        let policy = PolicyEngine::new(AppEnvironment::Production);
        let export_dest = env.root.join("reddit_denied_export.json");
        assert!(matches!(
            vault
                .export_evidence(
                    &pool,
                    &mut ledger,
                    &policy,
                    Some(&analyst_ctx),
                    ev_id,
                    &export_dest,
                    anviksha_evidence::CustodyEventId::new("ce-red-exp-v").expect("ce"),
                    anviksha_evidence::CustodyEventId::new("ce-red-exp-e").expect("ce"),
                    anviksha_core::Timestamp::now_utc().expect("clock"),
                    "unauthorized analyst export",
                )
                .await,
            Err(anviksha_evidence::EvidenceError::AuthorizationDenied(_))
        ));

        srv.abort();
    }

    #[tokio::test]
    async fn engine_correlates_vault_evidence_reviews_safely_and_detects_tampering() {
        use anviksha_connectors::EvidenceImportConnector;
        use anviksha_intel::{EntityType, RelationshipReviewState};

        let dir =
            std::env::temp_dir().join(format!("anviksha_engine_p21_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_dir = dir.join("db");
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&db_dir).expect("db dir");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");

        let db_url = format!("sqlite://{}", db_dir.join("p21.db").display());
        let db_cfg = DatabaseConfig::from_url(&db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let storage_cfg =
            EvidenceStorageConfig::new(vault_dir.to_string_lossy(), 4 * 1024 * 1024).expect("cfg");
        let vault = EvidenceVault::new(&storage_cfg).expect("vault");

        let analyst = InvestigatorIdentity::new(
            InvestigatorId::new("inv-p21-analyst").expect("id"),
            "p21_analyst",
            Some("Analyst"),
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv");
        let auditor = InvestigatorIdentity::new(
            InvestigatorId::new("inv-p21-auditor").expect("id"),
            "p21_auditor",
            Some("Auditor"),
            InvestigatorRole::Auditor,
            true,
        )
        .expect("auditor");

        let now = Timestamp::parse_utc_rfc3339("2026-12-12T15:00:00Z").expect("ts");
        InvestigatorRepository::create(&pool, &analyst, now)
            .await
            .expect("create analyst");
        InvestigatorRepository::create(&pool, &auditor, now)
            .await
            .expect("create auditor");

        let case_a = CaseIdentity::new(
            CaseId::new("case-p21-eng").expect("case"),
            "CASE-P21",
            "Cross-Platform Intel Test",
            analyst.id().clone(),
            CaseStatus::Active,
            now,
        )
        .expect("case");
        let case_other = CaseIdentity::new(
            CaseId::new("case-p21-other").expect("case"),
            "CASE-P21-B",
            "Other Case",
            analyst.id().clone(),
            CaseStatus::Active,
            now,
        )
        .expect("case b");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("create case a");
        CaseRepository::create(&pool, &case_other)
            .await
            .expect("create case b");

        let analyst_ctx = AccessContext::new(
            AuthenticatedActor::from_identity(analyst.clone()),
            AuthenticationOutcome::Authenticated,
            vec![case_a.id().clone()],
            RequestOrigin::Api,
            now,
        );
        let auditor_ctx = AccessContext::new(
            AuthenticatedActor::from_identity(auditor.clone()),
            AuthenticationOutcome::Authenticated,
            vec![case_a.id().clone()],
            RequestOrigin::Api,
            now,
        );

        let invg_id = InvestigationId::new("invg-p21-1").expect("invg");
        let invg = anviksha_core::InvestigationIdentity::new(
            invg_id.clone(),
            case_a.id().clone(),
            anviksha_core::InvestigationMode::DeepSearch,
            analyst.id().clone(),
            now,
        );
        InvestigationRepository::create(&pool, &invg)
            .await
            .expect("invg");

        let mut ledger = CustodyLedger::new();
        let make_finding = |idx: usize,
                            src_id: &str,
                            src_name: &str,
                            url: &str,
                            handle: &str,
                            origin: DataOrigin,
                            email: Option<&str>| {
            let mut attrs = vec![
                anviksha_core::FindingAttribute::new(
                    "username",
                    anviksha_core::AttributeValue::Text(handle.to_owned()),
                )
                .expect("attr"),
                anviksha_core::FindingAttribute::new(
                    "profile_url",
                    anviksha_core::AttributeValue::Text(url.to_owned()),
                )
                .expect("attr"),
            ];
            if let Some(em) = email {
                attrs.push(
                    anviksha_core::FindingAttribute::new(
                        "verified_email",
                        anviksha_core::AttributeValue::Text(em.to_owned()),
                    )
                    .expect("attr"),
                );
            }
            let sha_hex: String = std::iter::repeat_n(
                char::from_digit((idx % 9) as u32 + 1, 10).unwrap_or('1'),
                64,
            )
            .collect();
            let sha = anviksha_core::Sha256Digest::parse(&sha_hex).expect("sha");
            let ev_id = anviksha_core::EvidenceId::new(format!("ev-p21-{idx}")).expect("ev id");
            let ev_ref = anviksha_core::EvidenceReference::captured(
                ev_id,
                sha,
                128,
                Some("application/json"),
                None,
            )
            .expect("ev ref");
            (
                ev_ref.clone(),
                anviksha_core::Finding::try_new(anviksha_core::FindingSpec {
                    id: anviksha_core::FindingId::new(format!("fnd-p21-{idx}")).expect("fid"),
                    case_id: case_a.id().clone(),
                    finding_type: FindingType::Profile,
                    source: SourceReference::new(
                        SourceId::new(src_id).expect("sid"),
                        src_name,
                        SourceLocator::url(url).expect("url"),
                        origin,
                    )
                    .expect("src"),
                    collection: anviksha_core::CollectionMetadata::new(
                        now,
                        analyst.id().clone(),
                        invg_id.clone(),
                        anviksha_core::InvestigationMode::DeepSearch,
                        SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        "0.1.0",
                    )
                    .expect("col"),
                    confidence: ConfidenceAssessment::new(
                        ConfidenceLevel::High,
                        "Captured profile",
                    )
                    .expect("conf"),
                    evidence: ev_ref,
                    status: FindingStatus::Observed,
                    severity: SeverityLevel::Informational,
                    payload: anviksha_core::FindingPayload::Present {
                        summary: format!("Captured {src_name} profile"),
                        attributes: attrs,
                    },
                })
                .expect("finding"),
            )
        };

        // Create 2 vaulted findings (with real SHA-256 blobs in EvidenceVault) across GitHub & Bluesky.
        let mut reg = ConnectorRegistry::new();
        let _ = reg.register(Arc::new(
            EvidenceImportConnector::new(pool.clone()).expect("import conn"),
        ));
        let engine = InvestigationEngine::new(
            pool.clone(),
            vault.clone(),
            Arc::new(reg),
            PolicyEngine::new(AppEnvironment::Production),
            OutboundNetworkPolicy::public_internet_strict(),
        );

        let f1 = make_finding(
            1,
            "bluesky-public",
            "Bluesky",
            "https://bsky.app/profile/sam_dev.bsky.social",
            "sam_dev",
            DataOrigin::PublicWeb,
            Some("sam@example.org"),
        );
        let f2 = make_finding(
            2,
            "github-public",
            "GitHub",
            "https://github.com/sam_dev",
            "sam_dev",
            DataOrigin::PublicWeb,
            Some("sam@example.org"),
        );

        // Ingest actual JSON blobs into EvidenceVault matching their digests!
        for (idx, (_ev, fnd)) in [&f1, &f2].iter().enumerate() {
            let blob = serde_json::json!({
                "connector_id": fnd.source().source_id().as_str(),
                "status": "OBSERVED",
                "structured_payload": serde_json::Value::Null
            })
            .to_string();
            let prov = vault
                .ingest_stream(
                    &pool,
                    &mut ledger,
                    anviksha_evidence::EvidenceIngestionSpec {
                        evidence_id: fnd.evidence().evidence_id().clone(),
                        case_id: case_a.id().clone(),
                        original_filename: anviksha_evidence::OriginalFilename::new(format!(
                            "snap_{idx}.json"
                        ))
                        .expect("fname"),
                        media_type: Some("application/json".to_owned()),
                        source_locator: Some(fnd.source().locator().clone()),
                        collected_at: now,
                        source_timestamp: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        collector_id: analyst.id().clone(),
                        collection_method: anviksha_evidence::CollectionMethod::HttpCapture,
                        origin: anviksha_evidence::EvidenceSourceOrigin::PublicWeb,
                        parent_evidence_id: None,
                        notes: None,
                    },
                    std::io::Cursor::new(blob.as_bytes()),
                    anviksha_evidence::EmptyPayloadPolicy::Reject,
                    RequestOrigin::Api,
                    anviksha_evidence::CustodyEventId::new(format!("ce-seed-{idx}")).expect("ce"),
                )
                .await
                .expect("ingest vault");
            let rebuilt = anviksha_core::Finding::try_new(anviksha_core::FindingSpec {
                id: fnd.id().clone(),
                case_id: fnd.case_id().clone(),
                finding_type: fnd.finding_type().clone(),
                source: fnd.source().clone(),
                collection: fnd.collection().clone(),
                confidence: fnd.confidence().clone(),
                evidence: anviksha_core::EvidenceReference::captured(
                    fnd.evidence().evidence_id().clone(),
                    prov.sha256,
                    prov.byte_len,
                    Some("application/json"),
                    None,
                )
                .expect("ev"),
                status: fnd.status(),
                severity: fnd.severity(),
                payload: fnd.payload().clone(),
            })
            .expect("rebuilt");
            FindingRepository::create(&pool, &rebuilt)
                .await
                .expect("store finding");
        }

        // Auditor is denied correlate_case_intelligence (requires FindingManage).
        assert!(matches!(
            engine
                .correlate_case_intelligence(Some(&auditor_ctx), &mut ledger, case_a.id(), now)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));
        // Cross-case denied cleanly.
        assert!(matches!(
            engine
                .correlate_case_intelligence(Some(&analyst_ctx), &mut ledger, case_other.id(), now)
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        let summary = engine
            .correlate_case_intelligence(Some(&analyst_ctx), &mut ledger, case_a.id(), now)
            .await
            .expect("correlation succeeds");
        assert!(summary.entities_persisted >= 2);
        assert!(summary.relationships_persisted >= 1);

        // Auditor CAN read case entities and relationships (`Permission::FindingView`).
        let profiles = engine
            .list_case_entities(
                Some(&auditor_ctx),
                case_a.id(),
                Some(EntityType::SocialProfile),
                50,
                0,
            )
            .await
            .expect("auditor reads entities");
        assert_eq!(profiles.len(), 2);

        let rels = engine
            .list_case_relationships(Some(&auditor_ctx), case_a.id(), None, None, false, 50, 0)
            .await
            .expect("list rels");
        assert!(!rels.is_empty());
        let target_rel = &rels[0];
        assert_eq!(
            target_rel.review_state(),
            RelationshipReviewState::Suggested
        );

        // Auditor CANNOT submit a review decision.
        assert!(matches!(
            engine
                .review_relationship(
                    Some(&auditor_ctx),
                    case_a.id(),
                    target_rel.id(),
                    RelationshipReviewState::Rejected,
                    target_rel.version(),
                    "Auditor attempt",
                    now,
                )
                .await,
            Err(EngineError::AuthorizationDenied(_))
        ));

        // Analyst rejects relationship -> version advances; stale version returns VersionConflict;
        // re-correlating preserves REJECTED state.
        let reviewed = engine
            .review_relationship(
                Some(&analyst_ctx),
                case_a.id(),
                target_rel.id(),
                RelationshipReviewState::Rejected,
                target_rel.version(),
                "Reviewed and rejected coincidental match",
                now,
            )
            .await
            .expect("review succeeds");
        assert_eq!(reviewed.review_state(), RelationshipReviewState::Rejected);
        assert_eq!(reviewed.version(), target_rel.version() + 1);

        let stale = engine
            .review_relationship(
                Some(&analyst_ctx),
                case_a.id(),
                target_rel.id(),
                RelationshipReviewState::Accepted,
                target_rel.version(),
                "Stale accept",
                now,
            )
            .await
            .expect_err("stale rejected");
        assert!(matches!(
            stale,
            EngineError::StorageFailed(anviksha_storage::StorageError::VersionConflict { .. })
        ));

        let rerun = engine
            .correlate_case_intelligence(
                Some(&analyst_ctx),
                &mut ledger,
                case_a.id(),
                Timestamp::parse_utc_rfc3339("2026-12-13T01:00:00Z").expect("ts"),
            )
            .await
            .expect("rerun succeeds");
        assert!(rerun.rejected_preserved_count >= 1);

        let query_res = engine
            .query_cross_platform(
                Some(&auditor_ctx),
                &mut ledger,
                case_a.id(),
                CrossPlatformQueryKind::ProfilesByUsername {
                    username: "sam_dev".to_owned(),
                },
            )
            .await
            .expect("query succeeds");
        assert!(!query_res.entities.is_empty());

        let timeline = engine
            .build_unified_case_timeline(Some(&auditor_ctx), &mut ledger, case_a.id())
            .await
            .expect("timeline succeeds");
        assert!(!timeline.events.is_empty());
        assert!(timeline.unavailable_timestamp_count >= 1);

        // Tamper with vaulted file -> correlation MUST fail closed with EvidenceFailed(IntegrityMismatch).
        let stored_blob = vault_dir
            .join("cases")
            .join(case_a.id().as_str())
            .join("objects")
            .join("ev-p21-1.evd");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&stored_blob, std::fs::Permissions::from_mode(0o644));
        }
        let mut bytes = std::fs::read(&stored_blob).expect("read blob");
        bytes[0] ^= 0xFF;
        std::fs::write(&stored_blob, bytes).expect("tamper blob");

        let tamper_err = engine
            .correlate_case_intelligence(
                Some(&analyst_ctx),
                &mut ledger,
                case_a.id(),
                Timestamp::parse_utc_rfc3339("2026-12-13T02:00:00Z").expect("ts"),
            )
            .await
            .expect_err("tampered evidence must fail closed");
        assert!(
            matches!(
                tamper_err,
                EngineError::EvidenceFailed(
                    anviksha_evidence::EvidenceError::IntegrityMismatch { .. }
                )
            ),
            "unexpected tamper error: {tamper_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
