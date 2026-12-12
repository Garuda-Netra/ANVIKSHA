//! Connector for investigator-provided and vaulted evidence references.

use anviksha_core::{
    compare_post_revisions, ConfidenceAssessment, ConfidenceLevel, DataOrigin,
    EvidenceCaptureState, FindingStatus, FindingType, HistoricalActivity, HistoricalIntegrityState,
    RevisionComparison, SeverityLevel, SourceId, SourceLocator, SourceReference, SourceTimestamp,
    TimestampUnavailableReason,
};
use anviksha_storage::{DatabasePool, EvidenceMetadataRepository, StorageError};
use async_trait::async_trait;

use crate::deep_search::{
    validate_deep_connector_query, DeepCollectionQuery, DeepSearchCapabilityDescriptor,
    DeepSearchCapabilityKind, DeepSearchConnector, DeepSearchOutcome,
};
use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::result::{ConnectorSearchOutcome, NormalizedPayload, NormalizedResult};
use crate::status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
use crate::traits::{Connector, ConnectorExecutionContext};

const EVIDENCE_IMPORT_DEEP_CAPABILITIES: [DeepSearchCapabilityDescriptor; 6] = [
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
        supported: false,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Live remote social post discovery",
        limitation_note: Some("EvidenceImportConnector reads vaulted/imported evidence only; no live platform scraping"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicCommentCollection,
        supported: false,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Live remote comment collection",
        limitation_note: Some("Requires live source connector or investigator export"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicEngagementCollection,
        supported: false,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Live remote engagement collection",
        limitation_note: Some("Requires authorized source API or export archive"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicMediaReferences,
        supported: false,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Live remote media extraction",
        limitation_note: Some("External media download disabled on local evidence import connector"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::HistoricalSnapshots,
        supported: true,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Imports case-scoped historical evidence metadata from EvidenceVault storage",
        limitation_note: Some("Preserves SHA-256 and original capture timestamps without fabricating missing history"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
        supported: true,
        data_origin: DataOrigin::AccountOwnerExport,
        media_download_permitted: false,
        description: "Deterministically compares investigator-supplied prior and current post snapshots",
        limitation_note: Some("Never marks uncaptured or missing snapshots as confirmed deleted"),
    },
];

/// Connector resolving existing investigator-provided or vaulted evidence metadata records.
///
/// Makes zero external network requests and enforces strict case isolation.
pub struct EvidenceImportConnector {
    metadata: ConnectorMetadata,
    pool: DatabasePool,
}

impl EvidenceImportConnector {
    pub fn new(pool: DatabasePool) -> ConnectorResult<Self> {
        let id = SourceId::new("evidence-import").map_err(|_| ConnectorError::InvalidInput {
            field: "source_id",
            reason: "failed constructing static connector id",
        })?;
        let metadata = ConnectorMetadata {
            id,
            name: "Investigator Evidence Import",
            description: "Resolves authorized investigator-provided and vaulted evidence records",
            provider_id: "anviksha-local-evidence",
            version: "0.1.0",
            requires_credentials: false,
            capabilities: vec![ConnectorCapability {
                input_kind: SearchInputKind::EvidenceReference,
                finding_types: vec![FindingType::Custom("EVIDENCE_IMPORT".to_owned())],
                data_origin: DataOrigin::AccountOwnerExport,
                summary: "Validates case-scoped evidence references from storage",
            }],
        };
        Ok(Self { metadata, pool })
    }
}

#[async_trait]
impl Connector for EvidenceImportConnector {
    fn metadata(&self) -> &ConnectorMetadata {
        &self.metadata
    }

    fn status(&self) -> ConnectorStatus {
        ConnectorStatus::EvidenceImport
    }

    fn validate_config(&self) -> ConnectorResult<()> {
        if self.pool.is_closed() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "backing evidence metadata pool is closed",
            });
        }
        Ok(())
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = anviksha_core::Timestamp::now_utc().map_err(|_| {
            ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "system clock unavailable",
            }
        })?;
        match self.pool.health_check().await {
            Ok(_) => Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::EvidenceImport,
                detail: "evidence metadata storage healthy (local import mode)".to_owned(),
                checked_at,
            }),
            Err(_) => Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::Unavailable,
                detail: "backing evidence metadata storage is unreachable".to_owned(),
                checked_at,
            }),
        }
    }

    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome> {
        let (evidence_id, expected_case_id) = match input {
            SearchInput::EvidenceReference {
                evidence_id,
                expected_case_id,
            } => (evidence_id, expected_case_id),
            _ => {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: input.kind(),
                })
            }
        };

        if let Some(expected_case) = expected_case_id {
            if expected_case != &ctx.case_id {
                return Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "evidence case filter does not match execution case context",
                });
            }
        }

        let record = match EvidenceMetadataRepository::get_by_id(&self.pool, evidence_id).await {
            Ok(rec) => rec,
            Err(StorageError::RecordNotFound { .. }) => {
                let source = SourceReference::new(
                    self.metadata.id.clone(),
                    self.metadata.name,
                    SourceLocator::identifier(evidence_id.as_str()).map_err(|_| {
                        ConnectorError::InvalidInput {
                            field: "evidence_id",
                            reason: "invalid evidence locator",
                        }
                    })?,
                    DataOrigin::AccountOwnerExport,
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid source reference",
                })?;

                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Evidence metadata table queried cleanly; matching ID was not found",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let res = NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::Custom("EVIDENCE_IMPORT".to_owned()),
                    status: FindingStatus::NotFound,
                    confidence,
                    severity: SeverityLevel::Informational,
                    source,
                    collected_at: ctx.collected_at,
                    source_timestamp: SourceTimestamp::unavailable(
                        TimestampUnavailableReason::NotExposedBySource,
                    ),
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::Absent {
                        query_target: evidence_id.as_str().to_owned(),
                    },
                };

                return Ok(ConnectorSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    results: vec![res],
                    notes: vec![
                        "Evidence reference not found in metadata repository; non-existence outside this vault is not inferred.".to_owned(),
                    ],
                });
            }
            Err(_) => {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed querying evidence metadata repository",
                })
            }
        };

        // Enforce strict case boundary: never expose another case's evidence record.
        if record.case_id != ctx.case_id {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "evidence belongs to a different case boundary",
            });
        }

        let locator =
            SourceLocator::archive_entry(format!("vault:evidence/{}", evidence_id.as_str()))
                .map_err(|_| ConnectorError::InvalidInput {
                    field: "evidence_id",
                    reason: "invalid archive locator",
                })?;
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            locator,
            record.data_origin,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid source reference",
        })?;

        let (status, confidence, sha256, byte_len, payload) = match record.evidence.capture_state()
        {
            EvidenceCaptureState::Captured {
                sha256, byte_len, ..
            } => (
                FindingStatus::Verified,
                ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Investigator evidence metadata verified from storage with SHA-256 reference",
                ),
                Some(sha256.clone()),
                Some(*byte_len),
                NormalizedPayload::EvidenceRecord {
                    original_filename: None,
                    sha256: Some(sha256.clone()),
                    byte_len: Some(*byte_len),
                    data_origin: record.data_origin,
                    notes: Some(
                        "Metadata record imported without inventing unrecorded filename".to_owned(),
                    ),
                },
            ),
            EvidenceCaptureState::NoPayloadCaptured { reason } => (
                FindingStatus::Unavailable,
                ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Evidence metadata exists without captured payload bytes",
                ),
                None,
                None,
                NormalizedPayload::Unavailable {
                    reason: reason.clone(),
                },
            ),
        };

        let confidence = confidence.map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid confidence assessment",
        })?;

        let result = NormalizedResult {
            connector_id: self.metadata.id.clone(),
            finding_type: FindingType::Custom("EVIDENCE_IMPORT".to_owned()),
            status,
            confidence,
            severity: SeverityLevel::Informational,
            source,
            collected_at: ctx.collected_at,
            source_timestamp: SourceTimestamp::available(
                record.created_at,
                anviksha_core::TimezoneInfo::Utc,
                None,
            )
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "invalid persisted evidence timestamp",
            })?,
            evidence_id: Some(record.evidence.evidence_id().clone()),
            evidence_sha256: sha256,
            payload,
        };

        let _ = byte_len;
        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec!["Resolved local authorized evidence metadata record.".to_owned()],
        })
    }
}

#[async_trait]
impl DeepSearchConnector for EvidenceImportConnector {
    fn deep_capabilities(&self) -> &[DeepSearchCapabilityDescriptor] {
        &EVIDENCE_IMPORT_DEEP_CAPABILITIES
    }

    fn accepts_target(&self, input: &SearchInput) -> bool {
        matches!(input, SearchInput::EvidenceReference { .. })
    }

    async fn collect_deep(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
    ) -> ConnectorResult<DeepSearchOutcome> {
        validate_deep_connector_query(self, query)?;

        let (evidence_id, expected_case_id) = match &query.target {
            SearchInput::EvidenceReference {
                evidence_id,
                expected_case_id,
            } => (evidence_id, expected_case_id),
            _ => {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: self.metadata.id.clone(),
                    input_kind: query.target.kind(),
                });
            }
        };

        if let Some(expected_case) = expected_case_id {
            if expected_case != &ctx.case_id {
                return Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "evidence case filter does not match execution case context",
                });
            }
        }

        let record = match EvidenceMetadataRepository::get_by_id(&self.pool, evidence_id).await {
            Ok(rec) => rec,
            Err(StorageError::RecordNotFound { .. }) => {
                let source = SourceReference::new(
                    self.metadata.id.clone(),
                    self.metadata.name,
                    SourceLocator::identifier(evidence_id.as_str()).map_err(|_| {
                        ConnectorError::InvalidInput {
                            field: "evidence_id",
                            reason: "invalid evidence locator",
                        }
                    })?,
                    DataOrigin::AccountOwnerExport,
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid source reference",
                })?;

                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Evidence metadata repository queried cleanly; imported snapshot ID not found",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let res = NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::HistoricalSnapshot,
                    status: FindingStatus::NotFound,
                    confidence,
                    severity: SeverityLevel::Informational,
                    source,
                    collected_at: ctx.collected_at,
                    source_timestamp: SourceTimestamp::unavailable(
                        TimestampUnavailableReason::NotExposedBySource,
                    ),
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::Absent {
                        query_target: evidence_id.as_str().to_owned(),
                    },
                };

                return Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: FindingStatus::NotFound,
                    snapshot: None,
                    profile_activity: None,
                    historical_activity: None,
                    normalized_results: vec![res],
                    notes: vec![
                        "Imported historical evidence reference not found in metadata repository; does not prove absence.".to_owned(),
                    ],
                });
            }
            Err(_) => {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed querying evidence metadata repository",
                });
            }
        };

        if record.case_id != ctx.case_id {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "historical evidence belongs to a different case boundary",
            });
        }

        let locator =
            SourceLocator::archive_entry(format!("vault:evidence/{}", evidence_id.as_str()))
                .map_err(|_| ConnectorError::InvalidInput {
                    field: "evidence_id",
                    reason: "invalid archive locator",
                })?;
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            locator,
            record.data_origin,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid source reference",
        })?;

        let (finding_status, sha256, confidence) = match record.evidence.capture_state() {
            EvidenceCaptureState::Captured { sha256, .. } => (
                FindingStatus::Verified,
                Some(sha256.clone()),
                ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Verified SHA-256 captured historical evidence in local repository",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?,
            ),
            EvidenceCaptureState::NoPayloadCaptured { .. } => (
                FindingStatus::Unavailable,
                None,
                ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Evidence metadata record exists without captured payload bytes",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?,
            ),
        };

        let capture_ts =
            SourceTimestamp::available(record.created_at, anviksha_core::TimezoneInfo::Utc, None)
                .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "invalid persisted evidence timestamp",
            })?;

        match query.capability {
            DeepSearchCapabilityKind::HistoricalSnapshots => {
                let hist = HistoricalActivity {
                    case_id: ctx.case_id.clone(),
                    subject_id: evidence_id.as_str().to_owned(),
                    platform: "anviksha-vault".to_owned(),
                    account: None,
                    integrity_state: HistoricalIntegrityState::ImportedHistoricalEvidence {
                        original_evidence_id: evidence_id.clone(),
                        original_capture_at: capture_ts.clone(),
                    },
                    revisions: Vec::new(),
                    snapshot_ids: vec![evidence_id.as_str().to_owned()],
                    first_observed_at: Some(record.created_at),
                    last_successfully_observed_at: Some(record.created_at),
                    first_detected_missing_at: None,
                    confirmed_deleted_at: None,
                    imported_from_authorized_evidence: true,
                    collected_at: ctx.collected_at,
                    source: source.clone(),
                    evidence: record.evidence.clone(),
                    confidence: confidence.clone(),
                    status: finding_status,
                };
                hist.validate().map_err(|_| ConnectorError::InvalidInput {
                    field: "historical_activity",
                    reason: "constructed historical activity failed domain invariants",
                })?;

                let norm = NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::HistoricalSnapshot,
                    status: finding_status,
                    confidence,
                    severity: SeverityLevel::Informational,
                    source,
                    collected_at: ctx.collected_at,
                    source_timestamp: capture_ts,
                    evidence_id: Some(evidence_id.clone()),
                    evidence_sha256: sha256,
                    payload: NormalizedPayload::Historical(hist.clone()),
                };

                Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: finding_status,
                    snapshot: None,
                    profile_activity: None,
                    historical_activity: Some(hist),
                    normalized_results: vec![norm],
                    notes: vec![
                        "Imported historical evidence preserved with SHA-256 and original capture timestamp."
                            .to_owned(),
                    ],
                })
            }
            DeepSearchCapabilityKind::ContentRevisionComparison => {
                let (prior_snap, curr_snap) = match (
                    query.prior_snapshot.as_ref(),
                    query.comparison_snapshot.as_ref(),
                ) {
                    (Some(p), Some(c)) => (p, c),
                    _ => {
                        return Err(ConnectorError::InvalidInput {
                            field: "prior_snapshot|comparison_snapshot",
                            reason: "ContentRevisionComparison requires both prior_snapshot and comparison_snapshot",
                        });
                    }
                };
                if prior_snap.case_id != ctx.case_id || curr_snap.case_id != ctx.case_id {
                    return Err(ConnectorError::ProviderRestricted {
                        connector_id: self.metadata.id.clone(),
                        reason: "snapshot comparison violates case isolation boundary",
                    });
                }

                let mut revisions = Vec::new();
                let mut integrity_state = HistoricalIntegrityState::LastSuccessfullyObserved {
                    last_observed_at: curr_snap.collected_at,
                };
                for (idx, prior_post) in prior_snap.posts.iter().enumerate() {
                    if let Some(curr_post) = curr_snap.posts.iter().find(|cp| {
                        cp.post_id == prior_post.post_id && cp.platform == prior_post.platform
                    }) {
                        let rev_id = format!("rev-{}-{idx}", evidence_id.as_str());
                        match compare_post_revisions(
                            prior_post,
                            curr_post,
                            rev_id,
                            ctx.collected_at,
                            true,
                        )
                        .map_err(|_| ConnectorError::InvalidInput {
                            field: "comparison_snapshot",
                            reason: "supplied snapshot posts failed domain revision validation",
                        })? {
                            RevisionComparison::Modified(rev) => revisions.push(rev),
                            RevisionComparison::NoLongerVisibleObserved(hs) => {
                                integrity_state = hs;
                            }
                            RevisionComparison::ConfirmedDeletedObserved(hs) => {
                                integrity_state = hs;
                            }
                            RevisionComparison::Unchanged { .. }
                            | RevisionComparison::InsufficientEvidence { .. } => {}
                        }
                    }
                }

                let confirmed_deleted_at = match &integrity_state {
                    HistoricalIntegrityState::ConfirmedDeleted { confirmed_at, .. } => {
                        Some(confirmed_at.clone())
                    }
                    _ => None,
                };

                if !revisions.is_empty() && confirmed_deleted_at.is_none() {
                    let latest_ts = revisions
                        .last()
                        .map(|r| r.revision_timestamp.clone())
                        .unwrap_or_else(|| capture_ts.clone());
                    integrity_state = HistoricalIntegrityState::EditedWithConfirmedRevisions {
                        revision_count: revisions.len(),
                        latest_revision_at: latest_ts,
                    };
                }

                let hist = HistoricalActivity {
                    case_id: ctx.case_id.clone(),
                    subject_id: evidence_id.as_str().to_owned(),
                    platform: "anviksha-vault".to_owned(),
                    account: None,
                    integrity_state,
                    revisions,
                    snapshot_ids: vec![
                        prior_snap.snapshot_id.clone(),
                        curr_snap.snapshot_id.clone(),
                    ],
                    first_observed_at: Some(prior_snap.collected_at),
                    last_successfully_observed_at: Some(curr_snap.collected_at),
                    first_detected_missing_at: None,
                    confirmed_deleted_at,
                    imported_from_authorized_evidence: true,
                    collected_at: ctx.collected_at,
                    source: source.clone(),
                    evidence: record.evidence.clone(),
                    confidence: confidence.clone(),
                    status: finding_status,
                };
                hist.validate().map_err(|_| ConnectorError::InvalidInput {
                    field: "historical_activity",
                    reason: "comparison historical record failed domain invariants",
                })?;

                let norm = NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::HistoricalSnapshot,
                    status: finding_status,
                    confidence,
                    severity: SeverityLevel::Informational,
                    source,
                    collected_at: ctx.collected_at,
                    source_timestamp: capture_ts,
                    evidence_id: Some(evidence_id.clone()),
                    evidence_sha256: sha256,
                    payload: NormalizedPayload::Historical(hist.clone()),
                };

                Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: finding_status,
                    snapshot: Some(curr_snap.clone()),
                    profile_activity: None,
                    historical_activity: Some(hist),
                    normalized_results: vec![norm],
                    notes: vec![
                        "Completed deterministic revision comparison across case-scoped evidence snapshots."
                            .to_owned(),
                    ],
                })
            }
            _ => Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "capability not supported by EvidenceImportConnector",
            }),
        }
    }
}
