//! # `anviksha-storage` — Asynchronous Database & Persistence Foundation
//!
//! Provides SQLx-backed asynchronous persistence for **ANVIKSHA (अन्वीक्षा)** across:
//! - **PostgreSQL** (production multi-investigator deployments)
//! - **SQLite** (local development and isolated testing with `PRAGMA foreign_keys = ON` and WAL mode)
//!
//! Raw evidence payload bytes are **not** stored in these tables; the database tracks
//! `evidence_metadata` references and SHA-256 digests only. Audit events are persisted in
//! an append-oriented `audit_events` table without cryptographic hash-chaining yet.

pub mod codec;
pub mod error;
pub mod pool;
pub mod repos;
pub mod tx;

pub use error::{StorageError, StorageResult};
pub use pool::{DatabaseHealth, DatabasePool, HealthStatus, StoragePoolConfig};
pub use repos::{
    AuditRepository, CaseMembershipRepository, CaseRepository, EvidenceMetadataRecord,
    EvidenceMetadataRepository, FindingRepository, IdentityMappingRepository,
    InvestigationRepository, InvestigatorRepository, QueryExecutor,
};
pub use tx::StorageTransaction;

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-storage`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-storage",
        purpose: "PostgreSQL and SQLite pools, migrations, transactions, and repositories",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use anviksha_config::{DatabaseBackend, DatabaseConfig};
    use anviksha_core::{
        AttributeValue, CaseId, CaseIdentity, CaseStatus, CollectionMetadata, ConfidenceAssessment,
        ConfidenceLevel, DataOrigin, EvidenceId, EvidenceReference, Finding, FindingAttribute,
        FindingId, FindingPayload, FindingSpec, FindingStatus, FindingType, InvestigationId,
        InvestigationIdentity, InvestigationMode, InvestigatorId, InvestigatorIdentity,
        InvestigatorRole, SeverityLevel, Sha256Digest, SourceId, SourceLocator, SourceReference,
        SourceTimestamp, Timestamp, TimestampUnavailableReason, TimezoneInfo,
    };
    use anviksha_security::{
        AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec, AuditMetadata,
        AuditResourceType, RequestOrigin,
    };

    use super::*;

    static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDbDir {
        path: PathBuf,
    }

    impl TempDbDir {
        fn new(label: &str) -> Self {
            let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "anviksha_storage_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }

        fn db_url(&self, filename: &str) -> String {
            let file_path = self.path.join(filename);
            format!("sqlite://{}", file_path.display())
        }
    }

    impl Drop for TempDbDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    async fn setup_migrated_sqlite(label: &str) -> (TempDbDir, DatabasePool) {
        let dir = TempDbDir::new(label);
        let url = dir.db_url("test.db");
        let db_cfg = DatabaseConfig::from_url(&url, None).expect("valid sqlite url");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("sqlite connection should succeed");
        pool.migrate().await.expect("migrations should succeed");
        (dir, pool)
    }

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc timestamp")
    }

    fn sample_investigator(
        id: &str,
        username: &str,
        role: InvestigatorRole,
    ) -> InvestigatorIdentity {
        InvestigatorIdentity::new(
            InvestigatorId::new(id).expect("id"),
            username,
            Some("Test Investigator"),
            role,
            true,
        )
        .expect("valid investigator")
    }

    fn sample_case(id: &str, code: &str, lead: InvestigatorId) -> CaseIdentity {
        CaseIdentity::new(
            CaseId::new(id).expect("case id"),
            code,
            "Sample OSINT Case",
            lead,
            CaseStatus::Open,
            ts("2026-12-11T10:00:00Z"),
        )
        .expect("valid case")
    }

    #[tokio::test]
    async fn sqlite_connection_succeeds() {
        let dir = TempDbDir::new("connect");
        let db_cfg = DatabaseConfig::from_url(&dir.db_url("conn.db"), None).expect("valid url");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("sqlite connection succeeds");

        assert_eq!(pool.backend(), DatabaseBackend::Sqlite);
        assert!(!pool.is_closed());
        pool.close().await;
        assert!(pool.is_closed());
    }

    #[tokio::test]
    async fn invalid_database_configuration_fails_safely() {
        let mem_cfg = DatabaseConfig::from_url("sqlite::memory:", None).expect("valid url");
        let prod_mem_err = DatabasePool::connect(
            &mem_cfg,
            true,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect_err("production in-memory sqlite must fail");
        assert!(matches!(
            prod_mem_err,
            StorageError::UnsupportedConfiguration { .. }
        ));

        let bad_pool_cfg = StoragePoolConfig {
            max_connections: 0,
            ..StoragePoolConfig::for_backend(DatabaseBackend::Sqlite)
        };
        let valid_dev = DatabaseConfig::development_default().expect("dev default");
        let pool_err = DatabasePool::connect(&valid_dev, false, bad_pool_cfg)
            .await
            .expect_err("zero max_connections must fail");
        assert!(matches!(
            pool_err,
            StorageError::UnsupportedConfiguration { .. }
        ));

        let missing_dir_cfg = DatabaseConfig::from_url(
            "sqlite:///nonexistent_anviksha_parent_dir_xyz/test.db",
            None,
        )
        .expect("valid syntax");
        let io_err = DatabasePool::connect(
            &missing_dir_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect_err("non-existent parent directory must fail safely");
        assert!(matches!(
            io_err,
            StorageError::ConnectionFailure {
                backend: "sqlite",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn migrations_execute_successfully_and_are_idempotent() {
        let (_dir, pool) = setup_migrated_sqlite("migrations").await;
        // Re-running migrations must be safe and succeed.
        pool.migrate()
            .await
            .expect("re-running migrations must succeed");
        pool.close().await;
    }

    #[tokio::test]
    async fn investigator_records_persist_and_retrieve() {
        let (_dir, pool) = setup_migrated_sqlite("investigators").await;
        let inv = sample_investigator("inv-1", "anviksha_lead", InvestigatorRole::LeadInvestigator);
        InvestigatorRepository::create(&pool, &inv, ts("2026-12-11T09:00:00Z"))
            .await
            .expect("create investigator");

        let by_id = InvestigatorRepository::get_by_id(&pool, inv.id())
            .await
            .expect("fetch by id");
        assert_eq!(by_id, inv);

        let by_username = InvestigatorRepository::get_by_username(&pool, "anviksha_lead")
            .await
            .expect("fetch by username");
        assert_eq!(by_username, inv);

        let missing = InvestigatorRepository::get_by_id(
            &pool,
            &InvestigatorId::new("inv-missing").expect("id"),
        )
        .await
        .expect_err("missing investigator must return RecordNotFound");
        assert!(matches!(
            missing,
            StorageError::RecordNotFound {
                entity: "InvestigatorIdentity"
            }
        ));
    }

    #[tokio::test]
    async fn case_records_persist_and_retrieve() {
        let (_dir, pool) = setup_migrated_sqlite("cases").await;
        let lead = sample_investigator("inv-lead", "lead_user", InvestigatorRole::LeadInvestigator);
        InvestigatorRepository::create(&pool, &lead, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("create lead");

        let case = sample_case("case-001", "ANV_2026_001", lead.id().clone());
        CaseRepository::create(&pool, &case)
            .await
            .expect("create case");

        let fetched = CaseRepository::get_by_id(&pool, case.id())
            .await
            .expect("get case");
        assert_eq!(fetched, case);

        CaseRepository::update_status(&pool, case.id(), CaseStatus::Active)
            .await
            .expect("update status");
        let updated = CaseRepository::get_by_id(&pool, case.id())
            .await
            .expect("get updated case");
        assert_eq!(updated.status(), CaseStatus::Active);

        let all = CaseRepository::list_all(&pool).await.expect("list cases");
        assert_eq!(all.len(), 1);
    }

    #[tokio::test]
    async fn foreign_key_constraints_prevent_orphaned_records() {
        let (_dir, pool) = setup_migrated_sqlite("fk_constraints").await;
        let orphan_case = sample_case(
            "case-orphan",
            "ANV_ORPHAN_1",
            InvestigatorId::new("inv-nonexistent").expect("id"),
        );

        let err = CaseRepository::create(&pool, &orphan_case)
            .await
            .expect_err("orphaned case must be rejected by foreign key");
        assert!(matches!(
            err,
            StorageError::ConstraintViolation {
                entity: "CaseIdentity",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn duplicate_records_are_handled_explicitly() {
        let (_dir, pool) = setup_migrated_sqlite("duplicates").await;
        let inv1 = sample_investigator("inv-1", "same_user", InvestigatorRole::Analyst);
        InvestigatorRepository::create(&pool, &inv1, ts("2026-12-11T09:00:00Z"))
            .await
            .expect("first insert succeeds");

        let dup_id = InvestigatorRepository::create(&pool, &inv1, ts("2026-12-11T09:05:00Z"))
            .await
            .expect_err("duplicate id must fail");
        assert!(matches!(
            dup_id,
            StorageError::DuplicateRecord {
                entity: "InvestigatorIdentity"
            }
        ));

        let inv2_same_username = sample_investigator("inv-2", "same_user", InvestigatorRole::Admin);
        let dup_username =
            InvestigatorRepository::create(&pool, &inv2_same_username, ts("2026-12-11T09:06:00Z"))
                .await
                .expect_err("duplicate username must fail");
        assert!(matches!(
            dup_username,
            StorageError::DuplicateRecord {
                entity: "InvestigatorIdentity"
            }
        ));

        // Original record must remain unmodified
        let stored = InvestigatorRepository::get_by_id(&pool, inv1.id())
            .await
            .expect("original survives");
        assert_eq!(stored.role(), InvestigatorRole::Analyst);
    }

    #[tokio::test]
    async fn transactions_roll_back_on_failure_and_commit_on_success() {
        let (_dir, pool) = setup_migrated_sqlite("transactions").await;

        let inv_rolled_back =
            sample_investigator("inv-rb", "rolled_back_user", InvestigatorRole::Analyst);
        {
            let mut tx = pool.begin_tx().await.expect("begin tx");
            InvestigatorRepository::create(&mut tx, &inv_rolled_back, ts("2026-12-11T10:00:00Z"))
                .await
                .expect("insert inside tx");
            tx.rollback().await.expect("explicit rollback");
        }
        let missing = InvestigatorRepository::get_by_id(&pool, inv_rolled_back.id())
            .await
            .expect_err("rolled back investigator must not exist");
        assert!(matches!(missing, StorageError::RecordNotFound { .. }));

        // Dropping an uncommitted transaction also rolls back automatically
        let inv_dropped =
            sample_investigator("inv-drop", "dropped_user", InvestigatorRole::Analyst);
        {
            let mut tx = pool.begin_tx().await.expect("begin tx");
            InvestigatorRepository::create(&mut tx, &inv_dropped, ts("2026-12-11T10:01:00Z"))
                .await
                .expect("insert inside dropped tx");
        }
        assert!(matches!(
            InvestigatorRepository::get_by_id(&pool, inv_dropped.id()).await,
            Err(StorageError::RecordNotFound { .. })
        ));

        // Multi-step commit persists atomically
        let lead = sample_investigator(
            "inv-ok",
            "committed_lead",
            InvestigatorRole::LeadInvestigator,
        );
        let case = sample_case("case-tx-1", "ANV_TX_1", lead.id().clone());
        let mut tx = pool.begin_tx().await.expect("begin commit tx");
        InvestigatorRepository::create(&mut tx, &lead, ts("2026-12-11T10:02:00Z"))
            .await
            .expect("create lead in tx");
        CaseRepository::create(&mut tx, &case)
            .await
            .expect("create case in tx");
        tx.commit().await.expect("commit tx");

        assert_eq!(
            CaseRepository::get_by_id(&pool, case.id())
                .await
                .expect("committed case exists"),
            case
        );
    }

    #[tokio::test]
    async fn finding_persistence_preserves_status_timestamps_and_origin() {
        let (_dir, pool) = setup_migrated_sqlite("findings").await;
        let lead = sample_investigator("inv-1", "lead", InvestigatorRole::LeadInvestigator);
        InvestigatorRepository::create(&pool, &lead, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("create lead");
        let case = sample_case("case-1", "ANV_FND_1", lead.id().clone());
        CaseRepository::create(&pool, &case)
            .await
            .expect("create case");
        let job = InvestigationIdentity::new(
            InvestigationId::new("job-1").expect("job id"),
            case.id().clone(),
            InvestigationMode::DeepSearch,
            lead.id().clone(),
            ts("2026-12-11T09:00:00Z"),
        );
        InvestigationRepository::create(&pool, &job)
            .await
            .expect("create investigation");

        let digest =
            Sha256Digest::parse("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .expect("digest");
        let ev_captured = EvidenceReference::captured(
            EvidenceId::new("ev-cap").expect("ev id"),
            digest,
            2048,
            Some("application/json"),
            None,
        )
        .expect("captured");
        EvidenceMetadataRepository::create(
            &pool,
            &EvidenceMetadataRecord {
                case_id: case.id().clone(),
                evidence: ev_captured.clone(),
                data_origin: DataOrigin::PublicRegistry,
                created_at: ts("2026-12-11T09:05:00Z"),
            },
        )
        .await
        .expect("record evidence metadata");

        let collected_at = ts("2026-12-11T09:05:10Z");
        let original_ts = SourceTimestamp::available(
            ts("2024-06-01T14:30:00Z"),
            TimezoneInfo::fixed_offset_minutes(330).expect("ist offset"),
            Some("2024-06-01T20:00:00+05:30"),
        )
        .expect("source ts");

        let observed = Finding::try_new(FindingSpec {
            id: FindingId::new("fnd-obs").expect("id"),
            case_id: case.id().clone(),
            finding_type: FindingType::DomainRecord,
            source: SourceReference::new(
                SourceId::new("rdap").expect("src"),
                "ICANN RDAP",
                SourceLocator::url("https://rdap.example.org/domain/example.org").expect("url"),
                DataOrigin::PublicRegistry,
            )
            .expect("source"),
            collection: CollectionMetadata::new(
                collected_at,
                lead.id().clone(),
                job.id().clone(),
                InvestigationMode::DeepSearch,
                original_ts,
                "0.1.0",
            )
            .expect("collection"),
            confidence: ConfidenceAssessment::new(
                ConfidenceLevel::High,
                "Authoritative RDAP response archived",
            )
            .expect("conf"),
            evidence: ev_captured,
            status: FindingStatus::Observed,
            severity: SeverityLevel::Informational,
            payload: FindingPayload::Present {
                summary: "Domain registration record observed".to_owned(),
                attributes: vec![
                    FindingAttribute::new(
                        "registrar",
                        AttributeValue::Text("Example Registrar".to_owned()),
                    )
                    .expect("attr"),
                    FindingAttribute::new(
                        "likes_count",
                        AttributeValue::Unavailable {
                            reason: "Not applicable to RDAP".to_owned(),
                        },
                    )
                    .expect("attr"),
                ],
            },
        })
        .expect("valid observed finding");

        // Second finding: RESTRICTED Authorized Private record with Unavailable source timestamp
        let ev_none = EvidenceReference::no_payload(
            EvidenceId::new("ev-none").expect("ev id"),
            "Platform withheld third-party liker timestamps",
        )
        .expect("no payload");
        EvidenceMetadataRepository::create(
            &pool,
            &EvidenceMetadataRecord {
                case_id: case.id().clone(),
                evidence: ev_none.clone(),
                data_origin: DataOrigin::AccountOwnerExport,
                created_at: ts("2026-12-11T09:06:00Z"),
            },
        )
        .await
        .expect("record restricted metadata");

        let restricted = Finding::try_new(FindingSpec {
            id: FindingId::new("fnd-rest").expect("id"),
            case_id: case.id().clone(),
            finding_type: FindingType::ReactionSummary,
            source: SourceReference::new(
                SourceId::new("owner-export").expect("src"),
                "Account Owner Archive",
                SourceLocator::archive_entry("likes/liked_posts.json").expect("entry"),
                DataOrigin::AccountOwnerExport,
            )
            .expect("source"),
            collection: CollectionMetadata::new(
                ts("2026-12-11T09:06:05Z"),
                lead.id().clone(),
                job.id().clone(),
                InvestigationMode::DeepSearch,
                SourceTimestamp::unavailable(TimestampUnavailableReason::RestrictedBySource),
                "0.1.0",
            )
            .expect("collection"),
            confidence: ConfidenceAssessment::new(
                ConfidenceLevel::Medium,
                "Export contains count only, no timestamps",
            )
            .expect("conf"),
            evidence: ev_none,
            status: FindingStatus::Restricted,
            severity: SeverityLevel::Unknown,
            payload: FindingPayload::Restricted {
                reason: "Third-party reaction timestamps restricted by platform".to_owned(),
                required_authorization: Some("Platform Official API".to_owned()),
            },
        })
        .expect("valid restricted finding");

        FindingRepository::create(&pool, &observed)
            .await
            .expect("persist observed finding");
        FindingRepository::create(&pool, &restricted)
            .await
            .expect("persist restricted finding");

        let loaded_obs = FindingRepository::get_by_id(&pool, observed.id())
            .await
            .expect("load observed finding");
        assert_eq!(loaded_obs, observed);
        assert!(loaded_obs.is_public_osint());

        let loaded_rest = FindingRepository::get_by_id(&pool, restricted.id())
            .await
            .expect("load restricted finding");
        assert_eq!(loaded_rest, restricted);
        assert!(loaded_rest.is_authorized_private());
        assert!(matches!(
            loaded_rest.collection().source_timestamp(),
            SourceTimestamp::Unavailable {
                reason: TimestampUnavailableReason::RestrictedBySource
            }
        ));

        let by_inv = FindingRepository::list_by_investigation(&pool, job.id())
            .await
            .expect("list by investigation");
        assert_eq!(by_inv.len(), 2);
    }

    #[tokio::test]
    async fn audit_events_append_retrieve_and_cannot_be_overwritten() {
        let (_dir, pool) = setup_migrated_sqlite("audit").await;
        let actor = sample_investigator("inv-aud", "lead_aud", InvestigatorRole::LeadInvestigator);
        InvestigatorRepository::create(&pool, &actor, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("create actor");
        let case = sample_case("case-aud", "ANV_AUD_1", actor.id().clone());
        CaseRepository::create(&pool, &case)
            .await
            .expect("create case");

        let mut meta = AuditMetadata::new();
        meta.insert("module", "evidence_export").expect("safe meta");

        let event = AuditEvent::try_new(AuditEventSpec {
            event_id: AuditEventId::new("evt-001").expect("event id"),
            actor_id: Some(actor.id().clone()),
            action: AuditAction::EvidenceExported,
            resource_type: AuditResourceType::Evidence,
            resource_id: Some("ev-123".to_owned()),
            case_id: Some(case.id().clone()),
            decision: AuditDecision::Allowed,
            timestamp: ts("2026-12-11T11:00:00Z"),
            reason: "permission EVIDENCE_EXPORT granted".to_owned(),
            origin: RequestOrigin::Cli,
            metadata: meta,
        })
        .expect("valid audit event");

        AuditRepository::append(&pool, &event)
            .await
            .expect("append audit event");

        let loaded = AuditRepository::get_by_id(&pool, event.event_id())
            .await
            .expect("retrieve audit event");
        assert_eq!(loaded, event);

        let by_case = AuditRepository::list_by_case(&pool, case.id())
            .await
            .expect("list audit events by case");
        assert_eq!(by_case, vec![event.clone()]);

        // Re-appending with the same event_id must fail cleanly without modifying existing row.
        let mut alt_meta = AuditMetadata::new();
        alt_meta.insert("attempt", "overwrite").expect("meta");
        let conflicting = AuditEvent::try_new(AuditEventSpec {
            event_id: AuditEventId::new("evt-001").expect("same event id"),
            actor_id: Some(actor.id().clone()),
            action: AuditAction::CaseClosed,
            resource_type: AuditResourceType::Case,
            resource_id: Some("case-aud".to_owned()),
            case_id: Some(case.id().clone()),
            decision: AuditDecision::Denied,
            timestamp: ts("2026-12-11T11:05:00Z"),
            reason: "attempted overwrite".to_owned(),
            origin: RequestOrigin::Api,
            metadata: alt_meta,
        })
        .expect("valid conflicting spec");

        let dup_err = AuditRepository::append(&pool, &conflicting)
            .await
            .expect_err("duplicate audit event id must be rejected");
        assert!(matches!(
            dup_err,
            StorageError::DuplicateRecord {
                entity: "AuditEvent"
            }
        ));

        let preserved = AuditRepository::get_by_id(&pool, event.event_id())
            .await
            .expect("original audit event remains untouched");
        assert_eq!(preserved, event);
    }

    #[tokio::test]
    async fn storage_errors_and_debug_never_reveal_credentials() {
        let secret_pw = "super_secret_pg_password_98765";
        let dsn = format!("postgres://anviksha:{secret_pw}@127.0.0.1:1/anviksha");
        let pg_cfg = DatabaseConfig::from_url(&dsn, None).expect("valid postgres url syntax");
        let pool_cfg = StoragePoolConfig {
            acquire_timeout: Duration::from_millis(300),
            ..StoragePoolConfig::for_backend(DatabaseBackend::Postgres)
        };

        let err = DatabasePool::connect(&pg_cfg, true, pool_cfg)
            .await
            .expect_err("connecting to closed port must fail");

        let err_display = err.to_string();
        let err_debug = format!("{err:?}");
        assert!(!err_display.contains(secret_pw));
        assert!(!err_debug.contains(secret_pw));
        assert!(!err_display.contains("postgres://"));

        let (_dir, sqlite_pool) = setup_migrated_sqlite("debug_check").await;
        let pool_debug = format!("{sqlite_pool:?}");
        assert!(pool_debug.contains("DatabasePool"));
        assert!(!pool_debug.contains("sqlite://"));
    }

    #[tokio::test]
    async fn database_health_check_reports_open_and_closed_states() {
        let (_dir, pool) = setup_migrated_sqlite("health").await;
        let health = pool.health_check().await.expect("open pool is healthy");
        assert_eq!(
            health,
            DatabaseHealth {
                backend: DatabaseBackend::Sqlite,
                status: HealthStatus::Healthy,
            }
        );

        pool.close().await;
        let closed_err = pool
            .health_check()
            .await
            .expect_err("closed pool must report unhealthy connection failure");
        assert!(matches!(closed_err, StorageError::ConnectionFailure { .. }));
    }

    #[tokio::test]
    async fn oidc_identity_mappings_and_case_memberships_enforce_isolation() {
        use anviksha_security::ExternalIdentityClaim;

        let (_dir, pool) = setup_migrated_sqlite("oidc_mappings").await;
        let created = ts("2026-12-12T10:00:00Z");

        let inv = sample_investigator("inv-map-1", "mapped_analyst", InvestigatorRole::Analyst);
        InvestigatorRepository::create(&pool, &inv, created)
            .await
            .expect("insert inv");

        let case_a = sample_case("case-map-a", "MAP-A", inv.id().clone());
        let case_b = sample_case("case-map-b", "MAP-B", inv.id().clone());
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("case a");
        CaseRepository::create(&pool, &case_b)
            .await
            .expect("case b");

        let claim_iss_a =
            ExternalIdentityClaim::try_new("https://idp-a.example", "same-sub-42").expect("ca");
        let claim_iss_b =
            ExternalIdentityClaim::try_new("https://idp-b.example", "same-sub-42").expect("cb");

        IdentityMappingRepository::bind(&pool, &claim_iss_a, inv.id(), created)
            .await
            .expect("bind issuer a");

        // Same subject on issuer A resolves; identical subject on issuer B MUST NOT collide.
        let resolved_a = IdentityMappingRepository::resolve_investigator(&pool, &claim_iss_a)
            .await
            .expect("resolve a");
        assert_eq!(resolved_a.id(), inv.id());
        assert!(matches!(
            IdentityMappingRepository::resolve_investigator(&pool, &claim_iss_b).await,
            Err(StorageError::RecordNotFound { .. })
        ));

        // Role & active state updates persist in DB.
        IdentityMappingRepository::update_role(&pool, inv.id(), InvestigatorRole::LeadInvestigator)
            .await
            .expect("role update");
        IdentityMappingRepository::set_active(&pool, inv.id(), false)
            .await
            .expect("disable");
        let refreshed = IdentityMappingRepository::resolve_investigator(&pool, &claim_iss_a)
            .await
            .expect("re-resolve");
        assert_eq!(refreshed.role(), InvestigatorRole::LeadInvestigator);
        assert!(!refreshed.is_active());

        // Case memberships isolate cases per investigator.
        CaseMembershipRepository::grant(&pool, case_a.id(), inv.id(), created)
            .await
            .expect("grant case a");
        let cases = CaseMembershipRepository::list_cases_for_investigator(&pool, inv.id())
            .await
            .expect("list cases");
        assert_eq!(cases, vec![case_a.id().clone()]);
    }
}
