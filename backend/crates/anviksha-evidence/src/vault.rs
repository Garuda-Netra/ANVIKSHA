//! File-based evidence vault integrating SHA-256 integrity, storage metadata, and custody.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anviksha_config::EvidenceStorageConfig;
use anviksha_core::{
    CaseId, EvidenceCaptureState, EvidenceId, EvidenceReference, InvestigatorId, Sha256Digest,
    Timestamp,
};
use anviksha_security::{
    AccessContext, AuthorizationRequest, Permission, PolicyEngine, RequestOrigin,
};
use anviksha_storage::{DatabasePool, EvidenceMetadataRecord, EvidenceMetadataRepository};

use crate::custody::{
    CustodyAction, CustodyEvent, CustodyEventId, CustodyEventSpec, CustodyLedger, CustodyMetadata,
};
use crate::error::{EvidenceError, EvidenceResult, FileDisposition};
use crate::fs_guard::{
    ensure_secure_dir, open_regular_file_within_root, set_file_permissions,
    validate_export_destination, verify_within_root_no_symlinks, StagingFile,
};
use crate::integrity::{
    compute_sha256_streaming, copy_and_hash_streaming, EmptyPayloadPolicy, VerificationStatus,
};
use crate::provenance::{EvidenceIngestionSpec, EvidenceProvenance, VaultStorageRef};

const SEALED_FILE_MODE: u32 = 0o440;
const QUARANTINE_FILE_MODE: u32 = 0o400;
const EXPORT_FILE_MODE: u32 = 0o640;

/// Controlled read-only handle returned after verifying stored evidence integrity.
pub struct ControlledEvidenceReader {
    pub metadata: EvidenceMetadataRecord,
    pub sha256: Sha256Digest,
    pub byte_len: u64,
    reader: BufReader<File>,
}

impl ControlledEvidenceReader {
    /// Returns a buffered read-only stream over the verified evidence artifact.
    pub fn into_reader(self) -> BufReader<File> {
        self.reader
    }
}

/// Receipt emitted after verifying integrity and exporting evidence to a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReceipt {
    pub evidence_id: EvidenceId,
    pub case_id: CaseId,
    pub destination: PathBuf,
    pub sha256: Sha256Digest,
    pub byte_len: u64,
}

/// File-based evidence vault backed by `EvidenceStorageConfig` and `anviksha-storage`.
#[derive(Debug, Clone)]
pub struct EvidenceVault {
    root_path: PathBuf,
    max_capture_bytes: u64,
}

impl EvidenceVault {
    /// Initializes and validates the vault directory structure without requiring root privileges.
    pub fn new(config: &EvidenceStorageConfig) -> EvidenceResult<Self> {
        let root = config.root_path().to_path_buf();
        ensure_secure_dir(&root)?;
        ensure_secure_dir(&root.join("cases"))?;
        ensure_secure_dir(&root.join("tmp"))?;
        ensure_secure_dir(&root.join("quarantine"))?;

        Ok(Self {
            root_path: root,
            max_capture_bytes: config.max_capture_bytes(),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub const fn max_capture_bytes(&self) -> u64 {
        self.max_capture_bytes
    }

    /// Streams `reader` into an immutable vault object, computes SHA-256, persists metadata
    /// via `anviksha-storage`, and appends an `EvidenceCreated` custody event.
    ///
    /// If file creation succeeds but database persistence fails, the unindexed file is moved
    /// into `quarantine/` rather than silently discarded or left indexed-less in `objects/`.
    pub async fn ingest_stream<R: Read>(
        &self,
        pool: &DatabasePool,
        ledger: &mut CustodyLedger,
        spec: EvidenceIngestionSpec,
        reader: R,
        empty_policy: EmptyPayloadPolicy,
        origin: RequestOrigin,
        custody_event_id: CustodyEventId,
    ) -> EvidenceResult<EvidenceProvenance> {
        spec.validate()?;

        let rel_path = format!(
            "cases/{}/objects/{}.evd",
            spec.case_id.as_str(),
            spec.evidence_id.as_str()
        );
        let obj_dir = self
            .root_path
            .join("cases")
            .join(spec.case_id.as_str())
            .join("objects");
        let dest_path = self.root_path.join(&rel_path);

        verify_within_root_no_symlinks(&self.root_path, &obj_dir)?;
        ensure_secure_dir(&obj_dir)?;
        verify_within_root_no_symlinks(&self.root_path, &dest_path)?;

        if fs::symlink_metadata(&dest_path).is_ok() {
            return Err(EvidenceError::AlreadyExists {
                entity: "EvidenceObject",
            });
        }

        let mut staging =
            StagingFile::create_exclusive(&self.root_path.join("tmp"), spec.evidence_id.as_str())?;

        let (sha256, byte_len) = copy_and_hash_streaming(
            reader,
            staging.file_mut()?,
            Some(self.max_capture_bytes),
            empty_policy,
        )?;

        staging.commit_exclusive(&dest_path, SEALED_FILE_MODE)?;

        let evidence_ref = EvidenceReference::captured(
            spec.evidence_id.clone(),
            sha256.clone(),
            byte_len,
            spec.media_type.as_deref(),
            spec.parent_evidence_id.clone(),
        )
        .map_err(|_| EvidenceError::InvalidInput {
            field: "evidence_reference",
            reason: "failed constructing captured evidence reference",
        })?;

        let db_record = EvidenceMetadataRecord {
            case_id: spec.case_id.clone(),
            evidence: evidence_ref,
            data_origin: spec.origin.to_data_origin(),
            created_at: spec.collected_at,
        };

        if let Err(_db_err) = EvidenceMetadataRepository::create(pool, &db_record).await {
            let disposition = self.quarantine_unindexed_object(&dest_path, &spec.evidence_id);
            return Err(EvidenceError::StoragePersistenceFailed {
                reason: "failed persisting evidence metadata record",
                file_disposition: disposition,
            });
        }

        let mut custody_meta = CustodyMetadata::new();
        let _ = custody_meta.insert("sha256", sha256.as_str());
        let _ = custody_meta.insert("byte_len", &byte_len.to_string());
        let _ = custody_meta.insert("original_filename", spec.original_filename.as_str());
        if let Some(ref notes) = spec.notes {
            let _ = custody_meta.insert("collection_notes", notes);
        }

        let created_event = CustodyEvent::try_new(CustodyEventSpec {
            event_id: custody_event_id,
            evidence_id: spec.evidence_id.clone(),
            actor_id: spec.collector_id.clone(),
            action: CustodyAction::EvidenceCreated,
            timestamp: spec.collected_at,
            reason: "evidence stream ingested and SHA-256 sealed".to_owned(),
            origin,
            metadata: custody_meta,
            previous_event_id: None,
        })?;
        ledger.append(created_event)?;

        Ok(EvidenceProvenance {
            evidence_id: spec.evidence_id,
            case_id: spec.case_id,
            original_filename: spec.original_filename,
            media_type: spec.media_type,
            source_locator: spec.source_locator,
            collected_at: spec.collected_at,
            source_timestamp: spec.source_timestamp,
            collector_id: spec.collector_id,
            collection_method: spec.collection_method,
            origin: spec.origin,
            sha256,
            byte_len,
            storage_ref: VaultStorageRef::new(rel_path),
            notes: spec.notes,
        })
    }

    /// Retrieves persisted metadata without touching raw file bytes.
    pub async fn get_metadata(
        &self,
        pool: &DatabasePool,
        evidence_id: &EvidenceId,
    ) -> EvidenceResult<EvidenceMetadataRecord> {
        EvidenceMetadataRepository::get_by_id(pool, evidence_id)
            .await
            .map_err(|e| match e {
                anviksha_storage::StorageError::RecordNotFound { .. } => EvidenceError::NotFound {
                    entity: "EvidenceMetadataRecord",
                },
                _ => EvidenceError::IoFailure {
                    operation: "fetch_evidence_metadata",
                    reason: "failed querying evidence metadata repository",
                },
            })
    }

    /// Computes SHA-256 directly from the stored object file and records verification outcome.
    ///
    /// Never modifies stored evidence bytes.
    pub async fn verify_integrity(
        &self,
        pool: &DatabasePool,
        ledger: &mut CustodyLedger,
        evidence_id: &EvidenceId,
        actor_id: &InvestigatorId,
        origin: RequestOrigin,
        custody_event_id: CustodyEventId,
        checked_at: Timestamp,
    ) -> EvidenceResult<VerificationStatus> {
        let record = self.get_metadata(pool, evidence_id).await?;
        let (expected_sha, expected_len) = match record.evidence.capture_state() {
            EvidenceCaptureState::Captured {
                sha256, byte_len, ..
            } => (sha256.clone(), *byte_len),
            EvidenceCaptureState::NoPayloadCaptured { reason } => {
                return Ok(VerificationStatus::Unavailable {
                    reason: reason.clone(),
                });
            }
        };

        let obj_path = self.object_path(&record.case_id, evidence_id);
        let file = match open_regular_file_within_root(&self.root_path, &obj_path) {
            Ok(f) => f,
            Err(EvidenceError::NotFound { .. }) => {
                return Ok(VerificationStatus::Unavailable {
                    reason: "stored evidence file is missing from vault".to_owned(),
                });
            }
            Err(e) => return Err(e),
        };

        let (actual_sha, actual_len) =
            compute_sha256_streaming(file, None, EmptyPayloadPolicy::Allow)?;

        let prev_id = ledger.latest_event_id_for(evidence_id).cloned();
        let mut meta = CustodyMetadata::new();
        let _ = meta.insert("expected_sha256", expected_sha.as_str());
        let _ = meta.insert("actual_sha256", actual_sha.as_str());

        if actual_sha == expected_sha && actual_len == expected_len {
            let evt = CustodyEvent::try_new(CustodyEventSpec {
                event_id: custody_event_id,
                evidence_id: evidence_id.clone(),
                actor_id: actor_id.clone(),
                action: CustodyAction::EvidenceVerified,
                timestamp: checked_at,
                reason: "stored evidence SHA-256 matched metadata record".to_owned(),
                origin,
                metadata: meta,
                previous_event_id: prev_id,
            })?;
            ledger.append(evt)?;
            Ok(VerificationStatus::Verified {
                sha256: actual_sha,
                byte_len: actual_len,
            })
        } else {
            let evt = CustodyEvent::try_new(CustodyEventSpec {
                event_id: custody_event_id,
                evidence_id: evidence_id.clone(),
                actor_id: actor_id.clone(),
                action: CustodyAction::EvidenceIntegrityFailed,
                timestamp: checked_at,
                reason: "stored evidence SHA-256 mismatch detected".to_owned(),
                origin,
                metadata: meta,
                previous_event_id: prev_id,
            })?;
            ledger.append(evt)?;
            Ok(VerificationStatus::Mismatch {
                expected: expected_sha,
                actual: actual_sha,
                actual_byte_len: actual_len,
            })
        }
    }

    /// Verifies integrity first and returns a controlled read-only reader, recording
    /// distinct verification and access custody events.
    pub async fn open_controlled_read(
        &self,
        pool: &DatabasePool,
        ledger: &mut CustodyLedger,
        evidence_id: &EvidenceId,
        actor_id: &InvestigatorId,
        origin: RequestOrigin,
        verify_event_id: CustodyEventId,
        access_event_id: CustodyEventId,
        accessed_at: Timestamp,
        access_reason: &str,
    ) -> EvidenceResult<ControlledEvidenceReader> {
        let status = self
            .verify_integrity(
                pool,
                ledger,
                evidence_id,
                actor_id,
                origin,
                verify_event_id,
                accessed_at,
            )
            .await?;

        let (sha256, byte_len) = match status {
            VerificationStatus::Verified { sha256, byte_len } => (sha256, byte_len),
            VerificationStatus::Mismatch { .. } => {
                return Err(EvidenceError::IntegrityMismatch {
                    evidence_id: evidence_id.clone(),
                });
            }
            VerificationStatus::Unavailable { .. } => {
                return Err(EvidenceError::VerificationUnavailable {
                    evidence_id: evidence_id.clone(),
                    reason: "payload unavailable for controlled read",
                });
            }
        };

        let metadata = self.get_metadata(pool, evidence_id).await?;
        let obj_path = self.object_path(&metadata.case_id, evidence_id);
        let file = open_regular_file_within_root(&self.root_path, &obj_path)?;

        let prev_id = ledger.latest_event_id_for(evidence_id).cloned();
        let access_evt = CustodyEvent::try_new(CustodyEventSpec {
            event_id: access_event_id,
            evidence_id: evidence_id.clone(),
            actor_id: actor_id.clone(),
            action: CustodyAction::EvidenceAccessed,
            timestamp: accessed_at,
            reason: access_reason.to_owned(),
            origin,
            metadata: CustodyMetadata::new(),
            previous_event_id: prev_id,
        })?;
        ledger.append(access_evt)?;

        Ok(ControlledEvidenceReader {
            metadata,
            sha256,
            byte_len,
            reader: BufReader::new(file),
        })
    }

    /// Enforces `anviksha-security` export authorization, verifies SHA-256 integrity,
    /// streams bytes safely without overwriting existing destinations, and records export custody.
    pub async fn export_evidence(
        &self,
        pool: &DatabasePool,
        ledger: &mut CustodyLedger,
        policy: &PolicyEngine,
        access_ctx: Option<&AccessContext>,
        evidence_id: &EvidenceId,
        destination: &Path,
        verify_event_id: CustodyEventId,
        export_event_id: CustodyEventId,
        exported_at: Timestamp,
        reason: &str,
    ) -> EvidenceResult<ExportReceipt> {
        let metadata = self.get_metadata(pool, evidence_id).await?;

        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(
                    Permission::EvidenceExport,
                    metadata.case_id.clone(),
                ),
            )
            .map_err(EvidenceError::AuthorizationDenied)?;

        let actor = access_ctx.ok_or(EvidenceError::AuthorizationDenied(
            anviksha_security::SecurityError::MissingAccessContext,
        ))?;

        validate_export_destination(destination)?;

        let status = self
            .verify_integrity(
                pool,
                ledger,
                evidence_id,
                actor.actor().id(),
                actor.origin(),
                verify_event_id,
                exported_at,
            )
            .await?;

        let (sha256, byte_len) = match status {
            VerificationStatus::Verified { sha256, byte_len } => (sha256, byte_len),
            VerificationStatus::Mismatch { .. } => {
                return Err(EvidenceError::IntegrityMismatch {
                    evidence_id: evidence_id.clone(),
                });
            }
            VerificationStatus::Unavailable { .. } => {
                return Err(EvidenceError::VerificationUnavailable {
                    evidence_id: evidence_id.clone(),
                    reason: "payload unavailable for export",
                });
            }
        };

        let obj_path = self.object_path(&metadata.case_id, evidence_id);
        let src_file = open_regular_file_within_root(&self.root_path, &obj_path)?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(EXPORT_FILE_MODE);
        }
        let mut dest_file = opts.open(destination).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                EvidenceError::AlreadyExists {
                    entity: "ExportDestination",
                }
            } else {
                EvidenceError::IoFailure {
                    operation: "create_export_destination",
                    reason: "unable to create export destination file",
                }
            }
        })?;

        let (export_sha, export_len) = match copy_and_hash_streaming(
            src_file,
            &mut dest_file,
            None,
            EmptyPayloadPolicy::Allow,
        ) {
            Ok(res) => res,
            Err(e) => {
                drop(dest_file);
                let _ = fs::remove_file(destination);
                return Err(e);
            }
        };

        if export_sha != sha256 || export_len != byte_len {
            drop(dest_file);
            let _ = fs::remove_file(destination);
            return Err(EvidenceError::IntegrityMismatch {
                evidence_id: evidence_id.clone(),
            });
        }

        dest_file.sync_all().map_err(|_| EvidenceError::IoFailure {
            operation: "sync_export_destination",
            reason: "failed syncing exported evidence file",
        })?;

        let prev_id = ledger.latest_event_id_for(evidence_id).cloned();
        let mut export_meta = CustodyMetadata::new();
        let _ = export_meta.insert("sha256", export_sha.as_str());
        let _ = export_meta.insert("byte_len", &export_len.to_string());

        let export_evt = CustodyEvent::try_new(CustodyEventSpec {
            event_id: export_event_id,
            evidence_id: evidence_id.clone(),
            actor_id: actor.actor().id().clone(),
            action: CustodyAction::EvidenceExported,
            timestamp: exported_at,
            reason: reason.to_owned(),
            origin: actor.origin(),
            metadata: export_meta,
            previous_event_id: prev_id,
        })?;
        ledger.append(export_evt)?;

        Ok(ExportReceipt {
            evidence_id: evidence_id.clone(),
            case_id: metadata.case_id,
            destination: destination.to_path_buf(),
            sha256: export_sha,
            byte_len: export_len,
        })
    }

    fn object_path(&self, case_id: &CaseId, evidence_id: &EvidenceId) -> PathBuf {
        self.root_path
            .join("cases")
            .join(case_id.as_str())
            .join("objects")
            .join(format!("{}.evd", evidence_id.as_str()))
    }

    fn quarantine_unindexed_object(
        &self,
        obj_path: &Path,
        evidence_id: &EvidenceId,
    ) -> FileDisposition {
        let quarantine_path = self
            .root_path
            .join("quarantine")
            .join(format!("{}.evd.quarantine", evidence_id.as_str()));

        let moved = fs::hard_link(obj_path, &quarantine_path).is_ok()
            && fs::remove_file(obj_path).is_ok()
            && set_file_permissions(&quarantine_path, QUARANTINE_FILE_MODE).is_ok();

        if moved {
            FileDisposition::Quarantined { quarantine_path }
        } else {
            FileDisposition::RetainedAtObjectPath {
                object_path: obj_path.to_path_buf(),
            }
        }
    }
}
