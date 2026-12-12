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
pub mod request;
pub mod ssrf;

pub use engine::{
    ConnectorExecutionReport, ConnectorRunState, InvestigationEngine, InvestigationOutcome,
};
pub use error::{EngineError, EngineResult};
pub use request::{
    CollectionLimits, InvestigationRequest, InvestigationScope, MAX_BOUNDED_CONCURRENCY,
    MAX_BOUNDED_CONNECTORS,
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
}
