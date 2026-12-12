//! Connector for investigator-provided and vaulted evidence references.

use anviksha_core::{
    ConfidenceAssessment, ConfidenceLevel, DataOrigin, EvidenceCaptureState, FindingStatus,
    FindingType, SeverityLevel, SourceId, SourceLocator, SourceReference, SourceTimestamp,
    TimestampUnavailableReason,
};
use anviksha_storage::{DatabasePool, EvidenceMetadataRepository, StorageError};
use async_trait::async_trait;

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::result::{ConnectorSearchOutcome, NormalizedPayload, NormalizedResult};
use crate::status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
use crate::traits::{Connector, ConnectorExecutionContext};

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
