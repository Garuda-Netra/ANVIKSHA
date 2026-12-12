//! # `anviksha-evidence` — Forensic Evidence Vault, SHA-256 Integrity & Chain of Custody
//!
//! Manages file-based digital evidence storage, streaming SHA-256 digest computation and
//! verification, typed provenance records, and append-oriented Chain-of-Custody events.
//!
//! ## Architecture & Boundaries
//!
//! - **File Vault (`vault`, `fs_guard`):** Stores raw payloads outside the database using
//!   generated internal paths (`cases/<case_id>/objects/<evidence_id>.evd`), atomic
//!   exclusive staging writes, restrictive POSIX permissions (`0440` sealed objects,
//!   `0750` directories), and symlink/traversal guards.
//! - **Integrity (`integrity`):** Streams reads/writes in 64 KiB chunks through SHA-256
//!   without loading entire artifacts into memory.
//! - **Storage Integration:** Persists metadata via `anviksha_storage::EvidenceMetadataRepository`.
//!   If database persistence fails after file ingestion, the file is moved to `quarantine/`
//!   rather than silently discarded.
//! - **Authorization:** Export workflows enforce `anviksha_security::PolicyEngine` checks
//!   (`Permission::EvidenceExport` + case membership) before reading or writing destinations.
//! - **Custody Limitation:** Chain-of-custody events are append-oriented domain records;
//!   cryptographic tamper-proofing across database tables is deferred to later stages.

pub mod custody;
pub mod error;
pub mod fs_guard;
pub mod integrity;
pub mod provenance;
pub mod vault;

pub use custody::{
    CustodyAction, CustodyEvent, CustodyEventId, CustodyEventSpec, CustodyLedger, CustodyMetadata,
};
pub use error::{EvidenceError, EvidenceResult, FileDisposition};
pub use integrity::{
    compute_sha256_streaming, copy_and_hash_streaming, EmptyPayloadPolicy, VerificationStatus,
};
pub use provenance::{
    CollectionMethod, EvidenceIngestionSpec, EvidenceProvenance, EvidenceSourceOrigin,
    OriginalFilename, VaultStorageRef,
};
pub use vault::{ControlledEvidenceReader, EvidenceVault, ExportReceipt};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-evidence`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_storage::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-evidence",
        purpose: "SHA-256 immutable evidence vault, provenance, and custody ledger",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Cursor, Read};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use anviksha_config::{AppEnvironment, DatabaseBackend, DatabaseConfig, EvidenceStorageConfig};
    use anviksha_core::{
        CaseId, CaseIdentity, CaseStatus, DataOrigin, EvidenceCaptureState, EvidenceId,
        InvestigatorId, InvestigatorIdentity, InvestigatorRole, SourceLocator, SourceTimestamp,
        Timestamp, TimezoneInfo,
    };
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };
    use anviksha_storage::{
        CaseRepository, DatabasePool, EvidenceMetadataRecord, InvestigatorRepository,
        StoragePoolConfig,
    };

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TempEnv {
        root: PathBuf,
        vault_dir: PathBuf,
        db_url: String,
    }

    impl TempEnv {
        fn new(label: &str) -> Self {
            let seq = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "anviksha_ev_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            let vault_dir = root.join("vault");
            let db_dir = root.join("db");
            fs::create_dir_all(&db_dir).expect("create temp db dir");
            let db_url = format!("sqlite://{}", db_dir.join("test.db").display());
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
                // Restore write perms recursively so cleanup removes 0440/0400 files cleanly
                if self.root.exists() {
                    let _ = make_writable_recursive(&self.root);
                }
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    fn make_writable_recursive(dir: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let _ = fs::remove_file(&path);
            } else if meta.is_dir() {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
                let _ = make_writable_recursive(&path);
            } else {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
            }
        }
        Ok(())
    }

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc timestamp")
    }

    async fn setup_vault_and_db(
        label: &str,
        max_bytes: u64,
    ) -> (TempEnv, EvidenceVault, DatabasePool, InvestigatorId, CaseId) {
        let env = TempEnv::new(label);
        let storage_cfg = EvidenceStorageConfig::new(env.vault_dir.to_string_lossy(), max_bytes)
            .expect("valid storage config");
        let vault = EvidenceVault::new(&storage_cfg).expect("create vault");

        let db_cfg = DatabaseConfig::from_url(&env.db_url, None).expect("valid sqlite url");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("connect sqlite");
        pool.migrate().await.expect("migrate sqlite");

        let inv = InvestigatorIdentity::new(
            InvestigatorId::new("inv-lead").expect("id"),
            "lead_forensics",
            Some("Lead Forensics"),
            InvestigatorRole::LeadInvestigator,
            true,
        )
        .expect("valid investigator");
        InvestigatorRepository::create(&pool, &inv, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("insert investigator");

        let case = CaseIdentity::new(
            CaseId::new("case-001").expect("id"),
            "ANV_EV_001",
            "Evidence Vault Test Case",
            inv.id().clone(),
            CaseStatus::Active,
            ts("2026-12-11T09:00:00Z"),
        )
        .expect("valid case");
        CaseRepository::create(&pool, &case)
            .await
            .expect("insert case");

        (env, vault, pool, inv.id().clone(), case.id().clone())
    }

    fn sample_spec(
        ev_id: &str,
        case_id: CaseId,
        collector_id: InvestigatorId,
        filename: &str,
    ) -> EvidenceIngestionSpec {
        EvidenceIngestionSpec {
            evidence_id: EvidenceId::new(ev_id).expect("ev id"),
            case_id,
            original_filename: OriginalFilename::new(filename).expect("filename"),
            media_type: Some("text/plain".to_owned()),
            source_locator: Some(
                SourceLocator::url("https://example.org/public/post/42").expect("url"),
            ),
            collected_at: ts("2026-12-11T10:00:00Z"),
            source_timestamp: SourceTimestamp::available(
                ts("2026-12-10T18:00:00Z"),
                TimezoneInfo::Utc,
                Some("2026-12-10T18:00:00Z"),
            )
            .expect("source ts"),
            collector_id,
            collection_method: CollectionMethod::HttpCapture,
            origin: EvidenceSourceOrigin::PublicWeb,
            parent_evidence_id: None,
            notes: Some("Captured public page body".to_owned()),
        }
    }

    #[tokio::test]
    async fn evidence_ingestion_succeeds_and_preserves_provenance() {
        let (env, vault, pool, inv_id, case_id) = setup_vault_and_db("ingest", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();
        let payload = b"ANVIKSHA public capture sample bytes";

        let spec = sample_spec("ev-001", case_id.clone(), inv_id.clone(), "capture.txt");
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(payload),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("cust-1").expect("cust id"),
            )
            .await
            .expect("ingestion succeeds");

        assert_eq!(prov.original_filename.as_str(), "capture.txt");
        assert_eq!(prov.byte_len, payload.len() as u64);
        assert_eq!(
            prov.storage_ref.relative_path(),
            "cases/case-001/objects/ev-001.evd"
        );
        // Stored filename uses internal ID, never user filename
        assert!(!prov.storage_ref.relative_path().contains("capture.txt"));

        let stored_file = env.vault_dir.join(prov.storage_ref.relative_path());
        assert_eq!(fs::read(&stored_file).expect("read stored"), payload);
        assert_eq!(ledger.events().len(), 1);
        assert_eq!(ledger.events()[0].action(), CustodyAction::EvidenceCreated);
    }

    #[test]
    fn sha256_streaming_matches_known_vectors_and_handles_empty_policy() {
        // Standard NIST vector for "abc"
        let (abc_digest, len) =
            compute_sha256_streaming(Cursor::new(b"abc"), None, EmptyPayloadPolicy::Reject)
                .expect("hash abc");
        assert_eq!(len, 3);
        assert_eq!(
            abc_digest.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Identical content produces identical hash; different content produces different hash
        let (abc_digest_2, _) =
            compute_sha256_streaming(Cursor::new(b"abc"), None, EmptyPayloadPolicy::Reject)
                .expect("hash abc again");
        let (abd_digest, _) =
            compute_sha256_streaming(Cursor::new(b"abd"), None, EmptyPayloadPolicy::Reject)
                .expect("hash abd");
        assert_eq!(abc_digest, abc_digest_2);
        assert_ne!(abc_digest, abd_digest);

        // Empty input rejected under EmptyPayloadPolicy::Reject, accepted when allowed
        let empty_err =
            compute_sha256_streaming(Cursor::new(b""), None, EmptyPayloadPolicy::Reject)
                .expect_err("empty must fail under Reject");
        assert!(matches!(
            empty_err,
            EvidenceError::InvalidInput {
                field: "payload",
                ..
            }
        ));

        let (empty_digest, empty_len) =
            compute_sha256_streaming(Cursor::new(b""), None, EmptyPayloadPolicy::Allow)
                .expect("empty allowed");
        assert_eq!(empty_len, 0);
        assert_eq!(
            empty_digest.as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[tokio::test]
    async fn modified_stored_evidence_fails_verification_without_altering_file() {
        let (env, vault, pool, inv_id, case_id) = setup_vault_and_db("tamper", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();
        let spec = sample_spec("ev-tamper", case_id, inv_id.clone(), "doc.bin");
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(b"original-forensic-bytes"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Api,
                CustodyEventId::new("c-1").expect("id"),
            )
            .await
            .expect("ingest ok");

        let stored_path = env.vault_dir.join(prov.storage_ref.relative_path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stored_path, fs::Permissions::from_mode(0o640))
                .expect("temporarily unlock for tamper simulation");
        }
        fs::write(&stored_path, b"tampered-forensic-bytes").expect("simulate tampering");

        let status = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                &prov.evidence_id,
                &inv_id,
                RequestOrigin::Cli,
                CustodyEventId::new("c-2").expect("id"),
                ts("2026-12-11T10:15:00Z"),
            )
            .await
            .expect("verification returns structured mismatch");

        assert!(matches!(status, VerificationStatus::Mismatch { .. }));
        // File must NOT be rewritten to fix hash or content
        assert_eq!(
            fs::read(&stored_path).expect("read"),
            b"tampered-forensic-bytes"
        );
        assert_eq!(
            ledger.events().last().expect("event").action(),
            CustodyAction::EvidenceIntegrityFailed
        );
    }

    #[tokio::test]
    async fn oversized_evidence_is_rejected_cleanly() {
        let (env, vault, pool, inv_id, case_id) = setup_vault_and_db("oversized", 16).await;
        let mut ledger = CustodyLedger::new();
        let spec = sample_spec("ev-big", case_id, inv_id, "huge.bin");

        let err = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(b"this payload clearly exceeds sixteen bytes"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-big").expect("id"),
            )
            .await
            .expect_err("oversized payload must fail");

        assert!(matches!(
            err,
            EvidenceError::OversizedPayload { max_bytes: 16, .. }
        ));
        assert!(!env
            .vault_dir
            .join("cases/case-001/objects/ev-big.evd")
            .exists());
        assert_eq!(
            fs::read_dir(env.vault_dir.join("tmp"))
                .expect("tmp dir")
                .count(),
            0
        );
        assert!(ledger.events().is_empty());
    }

    #[test]
    fn path_traversal_and_unsafe_filenames_are_rejected() {
        assert!(matches!(
            OriginalFilename::new("../secret.txt"),
            Err(EvidenceError::PathSecurityViolation { .. })
        ));
        assert!(matches!(
            OriginalFilename::new("dir/file.txt"),
            Err(EvidenceError::PathSecurityViolation { .. })
        ));
        assert!(matches!(
            EvidenceStorageConfig::new("/tmp/anviksha/../escape", 1024),
            Err(anviksha_config::ConfigError::InvalidValue { .. })
        ));
        assert!(matches!(
            fs_guard::validate_no_traversal(std::path::Path::new("/tmp/../etc/passwd")),
            Err(EvidenceError::PathSecurityViolation { .. })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escape_attempts_are_rejected() {
        let (env, vault, pool, inv_id, case_id) = setup_vault_and_db("symlink", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();

        // Plant an external file and symlink it as if it were a stored vault object
        let outside = env.root.join("outside_secret.txt");
        fs::write(&outside, b"outside data").expect("write outside");
        let obj_dir = env.vault_dir.join("cases/case-001/objects");
        fs::create_dir_all(&obj_dir).expect("create objects dir");
        let symlink_obj = obj_dir.join("ev-sym.evd");
        std::os::unix::fs::symlink(&outside, &symlink_obj).expect("create symlink");

        // Record matching DB metadata pointing at ev-sym
        let (digest, len) = compute_sha256_streaming(
            Cursor::new(b"outside data"),
            None,
            EmptyPayloadPolicy::Reject,
        )
        .expect("hash");
        let rec = EvidenceMetadataRecord {
            case_id,
            evidence: anviksha_core::EvidenceReference::captured(
                EvidenceId::new("ev-sym").expect("id"),
                digest,
                len,
                Some("text/plain"),
                None,
            )
            .expect("ref"),
            data_origin: DataOrigin::PublicWeb,
            created_at: ts("2026-12-11T10:00:00Z"),
        };
        anviksha_storage::EvidenceMetadataRepository::create(&pool, &rec)
            .await
            .expect("insert db metadata");

        let err = vault
            .verify_integrity(
                &pool,
                &mut ledger,
                &EvidenceId::new("ev-sym").expect("id"),
                &inv_id,
                RequestOrigin::Cli,
                CustodyEventId::new("c-sym").expect("id"),
                ts("2026-12-11T10:05:00Z"),
            )
            .await
            .expect_err("symlink object inside vault must be rejected");
        assert!(matches!(err, EvidenceError::PathSecurityViolation { .. }));

        // Also ensure symlink destination during export is rejected
        let symlink_dest = env.root.join("export_sym.txt");
        std::os::unix::fs::symlink(&outside, &symlink_dest).expect("create dest symlink");
        assert!(matches!(
            fs_guard::validate_export_destination(&symlink_dest),
            Err(EvidenceError::PathSecurityViolation { .. })
        ));
    }

    #[tokio::test]
    async fn existing_evidence_is_never_overwritten() {
        let (_env, vault, pool, inv_id, case_id) =
            setup_vault_and_db("no_overwrite", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();

        let spec1 = sample_spec("ev-dup", case_id.clone(), inv_id.clone(), "first.txt");
        vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec1,
                Cursor::new(b"first-content"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-1").expect("id"),
            )
            .await
            .expect("first ingest succeeds");

        let spec2 = sample_spec("ev-dup", case_id, inv_id, "second.txt");
        let err = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec2,
                Cursor::new(b"second-content"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-2").expect("id"),
            )
            .await
            .expect_err("duplicate evidence id must not overwrite");

        assert!(matches!(
            err,
            EvidenceError::AlreadyExists {
                entity: "EvidenceObject"
            }
        ));
    }

    #[tokio::test]
    async fn evidence_metadata_is_persisted_and_retrievable() {
        let (_env, vault, pool, inv_id, case_id) =
            setup_vault_and_db("metadata", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();
        let spec = sample_spec("ev-meta", case_id.clone(), inv_id, "meta.json");
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(b"{\"ok\":true}"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Api,
                CustodyEventId::new("c-meta").expect("id"),
            )
            .await
            .expect("ingest succeeds");

        let fetched = vault
            .get_metadata(&pool, &prov.evidence_id)
            .await
            .expect("metadata retrievable");
        assert_eq!(fetched.case_id, case_id);
        assert_eq!(fetched.data_origin, DataOrigin::PublicWeb);
        assert!(matches!(
            fetched.evidence.capture_state(),
            EvidenceCaptureState::Captured { sha256, byte_len: 11, .. } if sha256 == &prov.sha256
        ));
    }

    #[tokio::test]
    async fn metadata_persistence_failure_quarantines_evidence_without_losing_it() {
        let (env, vault, pool, inv_id, _case_id) =
            setup_vault_and_db("quarantine", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();

        // Use a non-existent case_id so EvidenceMetadataRepository::create fails FK constraint
        let bad_case = CaseId::new("case-nonexistent").expect("id");
        let payload = b"critical-evidence-must-not-vanish";
        let spec = sample_spec("ev-quar", bad_case, inv_id, "critical.bin");

        let err = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(payload),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-quar").expect("id"),
            )
            .await
            .expect_err("db failure must surface explicitly");

        match err {
            EvidenceError::StoragePersistenceFailed {
                file_disposition: FileDisposition::Quarantined { quarantine_path },
                ..
            } => {
                assert!(quarantine_path.exists(), "quarantined file must exist");
                assert_eq!(
                    fs::read(&quarantine_path).expect("read quarantined"),
                    payload
                );
            }
            other => panic!("expected quarantined persistence error, got {other:?}"),
        }
        assert!(ledger.events().is_empty());
        assert!(!env
            .vault_dir
            .join("cases/case-nonexistent/objects/ev-quar.evd")
            .exists());
    }

    #[tokio::test]
    async fn custody_events_are_append_oriented_and_distinguish_verify_vs_access() {
        let (_env, vault, pool, inv_id, case_id) = setup_vault_and_db("custody", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();
        let spec = sample_spec("ev-cust", case_id, inv_id.clone(), "log.txt");

        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(b"custody payload"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-1").expect("id"),
            )
            .await
            .expect("ingest ok");

        let reader = vault
            .open_controlled_read(
                &pool,
                &mut ledger,
                &prov.evidence_id,
                &inv_id,
                RequestOrigin::Cli,
                CustodyEventId::new("c-2").expect("id"),
                CustodyEventId::new("c-3").expect("id"),
                ts("2026-12-11T10:10:00Z"),
                "analyst inspection",
            )
            .await
            .expect("controlled read succeeds");

        let mut out = Vec::new();
        reader
            .into_reader()
            .read_to_end(&mut out)
            .expect("read stream");
        assert_eq!(out, b"custody payload");

        let events = ledger.events_for_evidence(&prov.evidence_id);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].action(), CustodyAction::EvidenceCreated);
        assert_eq!(events[1].action(), CustodyAction::EvidenceVerified);
        assert_eq!(events[2].action(), CustodyAction::EvidenceAccessed);
        assert_eq!(events[2].previous_event_id(), Some(events[1].event_id()));

        // Duplicate custody event ID is rejected
        let dup = CustodyEvent::try_new(CustodyEventSpec {
            event_id: CustodyEventId::new("c-1").expect("dup id"),
            evidence_id: prov.evidence_id.clone(),
            actor_id: inv_id,
            action: CustodyAction::EvidenceAccessed,
            timestamp: ts("2026-12-11T10:20:00Z"),
            reason: "dup attempt".to_owned(),
            origin: RequestOrigin::Api,
            metadata: CustodyMetadata::new(),
            previous_event_id: Some(CustodyEventId::new("c-3").expect("id")),
        })
        .expect("valid spec");
        assert!(matches!(
            ledger.append(dup),
            Err(EvidenceError::AlreadyExists {
                entity: "CustodyEvent"
            })
        ));
    }

    #[tokio::test]
    async fn export_verifies_integrity_enforces_auth_and_refuses_destination_overwrite() {
        let (env, vault, pool, inv_id, case_id) = setup_vault_and_db("export", 1024 * 1024).await;
        let mut ledger = CustodyLedger::new();
        let spec = sample_spec("ev-exp", case_id.clone(), inv_id.clone(), "evidence.dat");
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(b"verified export payload"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Api,
                CustodyEventId::new("c-1").expect("id"),
            )
            .await
            .expect("ingest ok");

        let policy = PolicyEngine::new(AppEnvironment::Production);

        // Unauthorized Analyst cannot export evidence
        let analyst_id = InvestigatorIdentity::new(
            InvestigatorId::new("inv-analyst").expect("id"),
            "analyst_user",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("id");
        let analyst_ctx = AccessContext::new(
            AuthenticatedActor::from_identity(analyst_id),
            AuthenticationOutcome::Authenticated,
            [case_id.clone()],
            RequestOrigin::Cli,
            ts("2026-12-11T10:05:00Z"),
        );
        let export_dir = env.root.join("exports");
        fs::create_dir_all(&export_dir).expect("create exports dir");
        let dest = export_dir.join("out.dat");

        let denied = vault
            .export_evidence(
                &pool,
                &mut ledger,
                &policy,
                Some(&analyst_ctx),
                &prov.evidence_id,
                &dest,
                CustodyEventId::new("c-deny-v").expect("id"),
                CustodyEventId::new("c-deny-e").expect("id"),
                ts("2026-12-11T10:06:00Z"),
                "unauthorized export test",
            )
            .await
            .expect_err("analyst export must be denied");
        assert!(matches!(denied, EvidenceError::AuthorizationDenied(_)));
        assert!(!dest.exists());

        // Authorized LeadInvestigator exports cleanly
        let lead_id = InvestigatorIdentity::new(
            inv_id,
            "lead_forensics",
            None,
            InvestigatorRole::LeadInvestigator,
            true,
        )
        .expect("id");
        let lead_ctx = AccessContext::new(
            AuthenticatedActor::from_identity(lead_id),
            AuthenticationOutcome::Authenticated,
            [case_id],
            RequestOrigin::Cli,
            ts("2026-12-11T10:07:00Z"),
        );

        let receipt = vault
            .export_evidence(
                &pool,
                &mut ledger,
                &policy,
                Some(&lead_ctx),
                &prov.evidence_id,
                &dest,
                CustodyEventId::new("c-2").expect("id"),
                CustodyEventId::new("c-3").expect("id"),
                ts("2026-12-11T10:08:00Z"),
                "authorized case export",
            )
            .await
            .expect("authorized export succeeds");
        assert_eq!(receipt.sha256, prov.sha256);
        assert_eq!(
            fs::read(&dest).expect("read export"),
            b"verified export payload"
        );

        // Re-exporting to existing destination must fail without overwriting
        let overwrite_err = vault
            .export_evidence(
                &pool,
                &mut ledger,
                &policy,
                Some(&lead_ctx),
                &prov.evidence_id,
                &dest,
                CustodyEventId::new("c-4").expect("id"),
                CustodyEventId::new("c-5").expect("id"),
                ts("2026-12-11T10:09:00Z"),
                "overwrite attempt",
            )
            .await
            .expect_err("existing export destination must not be overwritten");
        assert!(matches!(
            overwrite_err,
            EvidenceError::AlreadyExists {
                entity: "ExportDestination"
            }
        ));

        // Tamper stored object and confirm export fails IntegrityMismatch before writing new destination
        let stored_path = env.vault_dir.join(prov.storage_ref.relative_path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stored_path, fs::Permissions::from_mode(0o640))
                .expect("unlock for tamper test");
        }
        fs::write(&stored_path, b"corrupted export source").expect("tamper");
        let dest2 = export_dir.join("out2.dat");
        let tamper_err = vault
            .export_evidence(
                &pool,
                &mut ledger,
                &policy,
                Some(&lead_ctx),
                &prov.evidence_id,
                &dest2,
                CustodyEventId::new("c-6").expect("id"),
                CustodyEventId::new("c-7").expect("id"),
                ts("2026-12-11T10:10:00Z"),
                "tampered export attempt",
            )
            .await
            .expect_err("tampered evidence must fail export");
        assert!(matches!(
            tamper_err,
            EvidenceError::IntegrityMismatch { .. }
        ));
        assert!(!dest2.exists());
    }

    #[tokio::test]
    async fn errors_and_custody_reject_secrets_and_raw_payloads() {
        let mut meta = CustodyMetadata::new();
        assert!(matches!(
            meta.insert("api_key", "secret_123"),
            Err(EvidenceError::CustodyViolation { .. })
        ));
        assert!(matches!(
            meta.insert("raw_payload", "raw bytes"),
            Err(EvidenceError::CustodyViolation { .. })
        ));

        let (_env, vault, pool, inv_id, case_id) = setup_vault_and_db("redaction", 10).await;
        let mut ledger = CustodyLedger::new();
        let sensitive_body = b"SENSITIVE_RAW_EVIDENCE_BODY_999";
        let mut spec = sample_spec("ev-sec", case_id, inv_id, "secret.txt");
        spec.notes = Some("Contains password=12345".to_owned());

        let note_err = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec.clone(),
                Cursor::new(b"short"),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-note").expect("id"),
            )
            .await
            .expect_err("notes with credential markers must be rejected");
        assert!(!note_err.to_string().contains("12345"));

        spec.notes = None;
        let size_err = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                spec,
                Cursor::new(sensitive_body),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("c-size").expect("id"),
            )
            .await
            .expect_err("oversized payload must fail");
        let rendered = format!("{size_err} | {size_err:?}");
        assert!(!rendered.contains("SENSITIVE_RAW_EVIDENCE_BODY_999"));
    }
}
