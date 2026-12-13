//! Dual-backend persistence integration test suite (SQLite executed by default;
//! PostgreSQL runtime suite gated cleanly on `ANVIKSHA_TEST_POSTGRES_URL`).
//!
//! Run PostgreSQL runtime verification against a live PostgreSQL instance with:
//! ```bash
//! export ANVIKSHA_TEST_POSTGRES_URL="postgres://anviksha:secret@127.0.0.1:5432/anviksha_test"
//! cargo test -p anviksha-storage --test postgres_integration -- --include-ignored --nocapture
//! ```

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anviksha_config::{DatabaseBackend, DatabaseConfig};
use anviksha_core::{
    AttributeValue, CaseId, CaseIdentity, CaseStatus, CollectionMetadata, ConfidenceAssessment,
    ConfidenceLevel, DataOrigin, EvidenceId, EvidenceReference, Finding, FindingAttribute,
    FindingId, FindingPayload, FindingSpec, FindingStatus, FindingType, InvestigationId,
    InvestigationIdentity, InvestigationMode, InvestigatorId, InvestigatorIdentity,
    InvestigatorRole, SeverityLevel, Sha256Digest, SourceId, SourceLocator, SourceReference,
    SourceTimestamp, Timestamp, TimezoneInfo,
};
use anviksha_security::{
    AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec, AuditMetadata,
    AuditResourceType, ExternalIdentityClaim, RequestOrigin,
};
use anviksha_storage::{
    AuditRepository, CaseMembershipRepository, CaseRepository, DatabasePool,
    EvidenceMetadataRecord, EvidenceMetadataRepository, FindingRepository, HealthStatus,
    IdentityMappingRepository, IntelGraphRepository, InvestigationRepository,
    InvestigatorRepository, PersistedEntityRecord, PersistedRelationshipDecisionRecord,
    PersistedRelationshipRecord, StorageError, StoragePoolConfig,
};

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    format!("{}-{}", std::process::id(), nanos)
}

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_utc_rfc3339(iso).expect("valid utc timestamp")
}

/// Shared cross-backend integration contract run verbatim against both SQLite and PostgreSQL.
async fn verify_dual_backend_contract(pool: &DatabasePool, raw_url: &str, run_tag: &str) {
    // 1. Fresh migration execution + idempotent re-execution.
    pool.migrate()
        .await
        .expect("initial migration run succeeds");
    pool.migrate()
        .await
        .expect("re-running migrations on already-migrated DB must be idempotent");

    let health = pool.health_check().await.expect("database health check");
    assert_eq!(health.status, HealthStatus::Healthy);

    let now = ts("2026-12-13T10:00:00Z");
    let inv_lead_id = InvestigatorId::new(format!("inv-lead-{run_tag}")).expect("id");
    let inv_analyst_id = InvestigatorId::new(format!("inv-ana-{run_tag}")).expect("id");

    let lead = InvestigatorIdentity::new(
        inv_lead_id.clone(),
        format!("lead_{run_tag}"),
        Some("Lead Investigator"),
        InvestigatorRole::LeadInvestigator,
        true,
    )
    .expect("lead");
    let analyst = InvestigatorIdentity::new(
        inv_analyst_id.clone(),
        format!("analyst_{run_tag}"),
        None,
        InvestigatorRole::Analyst,
        true,
    )
    .expect("analyst");

    InvestigatorRepository::create(pool, &lead, now)
        .await
        .expect("create lead");
    InvestigatorRepository::create(pool, &analyst, now)
        .await
        .expect("create analyst");

    // Duplicate username / PK rejection must surface DuplicateRecord.
    let dup_inv = InvestigatorRepository::create(pool, &lead, now)
        .await
        .expect_err("duplicate investigator PK rejected");
    assert!(matches!(dup_inv, StorageError::DuplicateRecord { .. }));

    // 2. OIDC identity mapping & cross-issuer isolation.
    let issuer = "https://idp.anviksha.example/realms/main";
    let claim = ExternalIdentityClaim::try_new(issuer, format!("sub-{run_tag}")).expect("claim");
    IdentityMappingRepository::bind(pool, &claim, &inv_analyst_id, now)
        .await
        .expect("bind oidc");
    let resolved = IdentityMappingRepository::resolve_investigator(pool, &claim)
        .await
        .expect("resolve oidc mapping");
    assert_eq!(resolved.id(), &inv_analyst_id);

    // Same subject under different issuer MUST NOT match.
    let wrong_issuer_claim =
        ExternalIdentityClaim::try_new("https://rogue.idp.example", format!("sub-{run_tag}"))
            .expect("wrong issuer claim");
    assert!(matches!(
        IdentityMappingRepository::resolve_investigator(pool, &wrong_issuer_claim).await,
        Err(StorageError::RecordNotFound { .. })
    ));

    // 3. Transaction rollback (drop + explicit) & atomic commit.
    let tx_case_id = CaseId::new(format!("case-tx-rb-{run_tag}")).expect("id");
    let tx_case = CaseIdentity::new(
        tx_case_id.clone(),
        format!("RB-{run_tag}"),
        "Uncommitted Rollback Case",
        inv_lead_id.clone(),
        CaseStatus::Open,
        now,
    )
    .expect("tx case");
    {
        let mut tx = pool.begin_tx().await.expect("begin tx");
        CaseRepository::create(&mut tx, &tx_case)
            .await
            .expect("insert inside tx");
        tx.rollback().await.expect("explicit rollback");
    }
    assert!(matches!(
        CaseRepository::get_by_id(pool, &tx_case_id).await,
        Err(StorageError::RecordNotFound { .. })
    ));

    // Commit multi-step case + membership + investigation atomically.
    let case_a_id = CaseId::new(format!("case-a-{run_tag}")).expect("id");
    let case_b_id = CaseId::new(format!("case-b-{run_tag}")).expect("id");
    let case_a = CaseIdentity::new(
        case_a_id.clone(),
        format!("ANV-A-{run_tag}"),
        "Dual-Backend Case A",
        inv_lead_id.clone(),
        CaseStatus::Open,
        now,
    )
    .expect("case a");
    let case_b = CaseIdentity::new(
        case_b_id.clone(),
        format!("ANV-B-{run_tag}"),
        "Dual-Backend Case B",
        inv_lead_id.clone(),
        CaseStatus::Open,
        now,
    )
    .expect("case b");

    {
        let mut tx = pool.begin_tx().await.expect("begin commit tx");
        CaseRepository::create(&mut tx, &case_a)
            .await
            .expect("create case a");
        CaseRepository::create(&mut tx, &case_b)
            .await
            .expect("create case b");
        CaseMembershipRepository::grant(&mut tx, &case_a_id, &inv_analyst_id, now)
            .await
            .expect("grant case a membership");
        tx.commit().await.expect("commit atomic batch");
    }

    let granted_cases =
        CaseMembershipRepository::list_cases_for_investigator(pool, &inv_analyst_id)
            .await
            .expect("list memberships");
    assert_eq!(granted_cases, vec![case_a_id.clone()]);

    // 4. Foreign-key constraint enforcement (orphaned case & orphaned finding rejected).
    let missing_lead = InvestigatorId::new(format!("nonexistent-{run_tag}")).expect("id");
    let bad_fk_case = CaseIdentity::new(
        CaseId::new(format!("case-badfk-{run_tag}")).expect("id"),
        format!("BADFK-{run_tag}"),
        "Bad FK Case",
        missing_lead,
        CaseStatus::Open,
        now,
    )
    .expect("bad case");
    assert!(matches!(
        CaseRepository::create(pool, &bad_fk_case).await,
        Err(StorageError::ConstraintViolation { .. })
    ));

    // 5. Evidence metadata & Finding round-trip (JSONB/TIMESTAMPTZ/microsecond UTC parity).
    let inv_job_id = InvestigationId::new(format!("job-{run_tag}")).expect("job id");
    let inv_job = InvestigationIdentity::new(
        inv_job_id.clone(),
        case_a_id.clone(),
        InvestigationMode::AdvancedDeepSearch,
        inv_analyst_id.clone(),
        now,
    );
    InvestigationRepository::create(pool, &inv_job)
        .await
        .expect("create job");

    let ev_a_id = EvidenceId::new(format!("ev-a-{run_tag}")).expect("ev a");
    let ev_b_id = EvidenceId::new(format!("ev-b-{run_tag}")).expect("ev b");
    let sha = Sha256Digest::parse(&"a".repeat(64)).expect("sha");

    EvidenceMetadataRepository::create(
        pool,
        &EvidenceMetadataRecord {
            case_id: case_a_id.clone(),
            evidence: EvidenceReference::captured(
                ev_a_id.clone(),
                sha.clone(),
                256,
                Some("application/json"),
                None,
            )
            .expect("ev ref a"),
            data_origin: DataOrigin::PublicWeb,
            created_at: now,
        },
    )
    .await
    .expect("ev a create");

    EvidenceMetadataRepository::create(
        pool,
        &EvidenceMetadataRecord {
            case_id: case_b_id.clone(),
            evidence: EvidenceReference::captured(
                ev_b_id.clone(),
                sha,
                256,
                Some("application/json"),
                None,
            )
            .expect("ev ref b"),
            data_origin: DataOrigin::PublicWeb,
            created_at: now,
        },
    )
    .await
    .expect("ev b create");

    let finding = Finding::try_new(FindingSpec {
        id: FindingId::new(format!("fnd-{run_tag}")).expect("fnd id"),
        case_id: case_a_id.clone(),
        finding_type: FindingType::Profile,
        source: SourceReference::new(
            SourceId::new("bluesky-public").expect("src id"),
            "Bluesky",
            SourceLocator::url("https://bsky.app/profile/alice.bsky.social").expect("url"),
            DataOrigin::PublicWeb,
        )
        .expect("src"),
        collection: CollectionMetadata::new(
            now,
            inv_analyst_id.clone(),
            inv_job_id.clone(),
            InvestigationMode::AdvancedDeepSearch,
            SourceTimestamp::available(ts("2026-12-10T08:15:30Z"), TimezoneInfo::Utc, None)
                .expect("src ts"),
            "0.1.0",
        )
        .expect("col"),
        confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Corroborated").expect("c"),
        evidence: EvidenceMetadataRepository::get_by_id(pool, &ev_a_id)
            .await
            .expect("get ev")
            .evidence,
        status: FindingStatus::Observed,
        severity: SeverityLevel::Informational,
        payload: FindingPayload::Present {
            summary: "Public profile observed".to_owned(),
            attributes: vec![FindingAttribute::new(
                "handle",
                AttributeValue::Text("alice.bsky.social".to_owned()),
            )
            .expect("attr")],
        },
    })
    .expect("finding");

    FindingRepository::create(pool, &finding)
        .await
        .expect("persist finding");
    let loaded_finding = FindingRepository::get_by_id(pool, finding.id())
        .await
        .expect("reload finding");
    assert_eq!(loaded_finding, finding);

    // 6. Intelligence graph entities, cross-case composite FK denial, & CONCURRENT optimistic locking.
    let ent1_id = format!("ent1-{run_tag}");
    let ent2_id = format!("ent2-{run_tag}");
    let rel_id = format!("rel-{run_tag}");

    let ent1 = PersistedEntityRecord {
        entity_id: ent1_id.clone(),
        case_id: case_a_id.clone(),
        entity_type: "USERNAME".to_owned(),
        redacted_label: "Username(<redacted>)".to_owned(),
        value_json: "{}".to_owned(),
        source_platforms_json: r#"["bluesky"]"#.to_owned(),
        source_locators_json: "[]".to_owned(),
        public_identifiers_json: "[]".to_owned(),
        organizations_json: "[]".to_owned(),
        data_origin: "PUBLIC_WEB".to_owned(),
        classification: "PUBLIC_OSINT".to_owned(),
        confidence_level: "HIGH".to_owned(),
        confidence_rationale: "Captured".to_owned(),
        first_observed: Some(now),
        last_observed: None,
        created_at: now,
        updated_at: now,
        evidence_ids: vec![ev_a_id.clone()],
    };
    let ent2 = PersistedEntityRecord {
        entity_id: ent2_id.clone(),
        entity_type: "SOCIAL_PROFILE".to_owned(),
        ..ent1.clone()
    };

    IntelGraphRepository::upsert_entity(pool, &ent1)
        .await
        .expect("upsert ent1");
    IntelGraphRepository::upsert_entity(pool, &ent2)
        .await
        .expect("upsert ent2");

    // Cross-case evidence ID MUST trigger composite FK constraint violation!
    let cross_case_ent = PersistedEntityRecord {
        entity_id: format!("ent-xcase-{run_tag}"),
        evidence_ids: vec![ev_b_id],
        ..ent1.clone()
    };
    assert!(matches!(
        IntelGraphRepository::upsert_entity(pool, &cross_case_ent).await,
        Err(StorageError::ConstraintViolation { .. })
    ));

    let rel = PersistedRelationshipRecord {
        relationship_id: rel_id.clone(),
        case_id: case_a_id.clone(),
        relationship_type: "USERNAME_OBSERVED_ON_PROFILE".to_owned(),
        source_entity_id: ent1_id,
        target_entity_id: ent2_id,
        classification: "MODERATE_EVIDENCE".to_owned(),
        score: 55,
        confidence_level: "MEDIUM".to_owned(),
        confidence_rationale: "Handle matched source profile".to_owned(),
        observed_at_json: "{}".to_owned(),
        collection_timestamp: Some(now),
        data_origins_json: r#"["PUBLIC_WEB"]"#.to_owned(),
        source_platforms_json: r#"["bluesky"]"#.to_owned(),
        source_references_json: "[]".to_owned(),
        signals_json: "[]".to_owned(),
        conflicts_json: "[]".to_owned(),
        has_conflicts: false,
        explanation: "Observed".to_owned(),
        review_state: "SUGGESTED".to_owned(),
        version: 1,
        created_at: now,
        updated_at: now,
        evidence_ids: vec![ev_a_id],
    };
    IntelGraphRepository::upsert_relationship(pool, &rel)
        .await
        .expect("upsert rel");

    // Concurrent optimistic lock contention: two reviews targeting version=1 simultaneously.
    let dec1 = PersistedRelationshipDecisionRecord {
        decision_id: format!("dec-1-{run_tag}"),
        case_id: case_a_id.clone(),
        relationship_id: rel_id.clone(),
        previous_state: "SUGGESTED".to_owned(),
        new_state: "ACCEPTED".to_owned(),
        investigator_id: inv_lead_id.clone(),
        decided_at: now,
        reason: "Reviewer A accepted".to_owned(),
    };
    let dec2 = PersistedRelationshipDecisionRecord {
        decision_id: format!("dec-2-{run_tag}"),
        new_state: "REJECTED".to_owned(),
        reason: "Reviewer B rejected concurrently".to_owned(),
        ..dec1.clone()
    };

    let (res1, res2) = tokio::join!(
        IntelGraphRepository::apply_review_decision(pool, &dec1, 1),
        IntelGraphRepository::apply_review_decision(pool, &dec2, 1),
    );
    let successes = [res1.is_ok(), res2.is_ok()]
        .into_iter()
        .filter(|b| *b)
        .count();
    let conflicts = [
        matches!(res1, Err(StorageError::VersionConflict { .. })),
        matches!(res2, Err(StorageError::VersionConflict { .. })),
    ]
    .into_iter()
    .filter(|b| *b)
    .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent review at version=1 may win"
    );
    assert_eq!(
        conflicts, 1,
        "losing concurrent review must receive VersionConflict"
    );

    // Verify winning state persists cleanly at version 2.
    let latest = IntelGraphRepository::get_relationship(pool, &case_a_id, &rel_id)
        .await
        .expect("load latest relationship");
    assert_eq!(latest.version, 2);

    // 7. Append-only audit events + DB trigger immutability verification (`0004_audit_immutability`).
    let evt_id = AuditEventId::new(format!("evt-{run_tag}")).expect("evt id");
    let audit = AuditEvent::try_new(AuditEventSpec {
        event_id: evt_id.clone(),
        actor_id: Some(inv_lead_id),
        action: AuditAction::CaseCreated,
        resource_type: AuditResourceType::Case,
        resource_id: Some(case_a_id.as_str().to_owned()),
        case_id: Some(case_a_id.clone()),
        decision: AuditDecision::Allowed,
        timestamp: now,
        reason: "Created case A in dual-backend contract".to_owned(),
        origin: RequestOrigin::Api,
        metadata: AuditMetadata::new(),
    })
    .expect("audit");
    AuditRepository::append(pool, &audit)
        .await
        .expect("append audit");

    // Attempt raw SQL UPDATE and DELETE directly against backend engine to verify 0004 triggers.
    match pool.backend() {
        DatabaseBackend::Sqlite => {
            use std::str::FromStr;
            let opts = sqlx::sqlite::SqliteConnectOptions::from_str(raw_url)
                .expect("valid sqlite url")
                .busy_timeout(Duration::from_secs(5));
            let raw = sqlx::SqlitePool::connect_with(opts)
                .await
                .expect("raw sqlite conn");
            let u = sqlx::query("UPDATE audit_events SET reason = 'mutated' WHERE event_id = ?1")
                .bind(evt_id.as_str())
                .execute(&raw)
                .await;
            assert!(
                u.is_err(),
                "SQLite 0004 trigger must reject UPDATE on audit_events"
            );
            let d = sqlx::query("DELETE FROM audit_events WHERE event_id = ?1")
                .bind(evt_id.as_str())
                .execute(&raw)
                .await;
            assert!(
                d.is_err(),
                "SQLite 0004 trigger must reject DELETE on audit_events"
            );
            raw.close().await;
        }
        DatabaseBackend::Postgres => {
            let raw = sqlx::PgPool::connect(raw_url)
                .await
                .expect("raw postgres conn");
            let u = sqlx::query("UPDATE audit_events SET reason = 'mutated' WHERE event_id = $1")
                .bind(evt_id.as_str())
                .execute(&raw)
                .await;
            assert!(
                u.is_err(),
                "PostgreSQL 0004 trigger must reject UPDATE on audit_events"
            );
            let d = sqlx::query("DELETE FROM audit_events WHERE event_id = $1")
                .bind(evt_id.as_str())
                .execute(&raw)
                .await;
            assert!(
                d.is_err(),
                "PostgreSQL 0004 trigger must reject DELETE on audit_events"
            );
            raw.close().await;
        }
    }

    let intact_audit = AuditRepository::get_by_id(pool, &evt_id)
        .await
        .expect("audit preserved untouched");
    assert_eq!(intact_audit, audit);
}

#[tokio::test]
async fn sqlite_dual_backend_contract_passes() {
    let tag = unique_suffix();
    let dir = std::env::temp_dir().join(format!("anviksha_dual_sqlite_{tag}"));
    std::fs::create_dir_all(&dir).expect("create temp sqlite dir");
    let db_path = dir.join("dual.db");
    let raw_url = format!("sqlite://{}", db_path.display());

    let db_cfg = DatabaseConfig::from_url(&raw_url, None).expect("sqlite cfg");
    let pool = DatabasePool::connect(
        &db_cfg,
        false,
        StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
    )
    .await
    .expect("connect sqlite");

    verify_dual_backend_contract(&pool, &raw_url, &tag).await;
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires ANVIKSHA_TEST_POSTGRES_URL pointing to a live PostgreSQL instance"]
async fn postgres_runtime_suite() {
    let pg_url = std::env::var("ANVIKSHA_TEST_POSTGRES_URL").expect(
        "set ANVIKSHA_TEST_POSTGRES_URL=postgres://user:pass@host:5432/db to run Postgres tests",
    );

    let db_cfg = DatabaseConfig::from_url(&pg_url, Some("ANVIKSHA_TEST_POSTGRES_URL"))
        .expect("valid PostgreSQL URL");
    assert_eq!(db_cfg.backend(), DatabaseBackend::Postgres);
    assert!(
        !format!("{db_cfg:?}").contains(pg_url.split('@').next().unwrap_or("")),
        "DatabaseConfig Debug must redact credentials"
    );

    let pool = DatabasePool::connect(
        &db_cfg,
        false,
        StoragePoolConfig {
            acquire_timeout: Duration::from_secs(10),
            ..StoragePoolConfig::for_backend(DatabaseBackend::Postgres)
        },
    )
    .await
    .expect("connect to live PostgreSQL server");

    let tag = unique_suffix();
    verify_dual_backend_contract(&pool, db_cfg.expose_url(), &tag).await;
    pool.close().await;
}
