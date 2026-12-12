//! Source references, evidence references, and collection metadata primitives.

use serde::{Deserialize, Serialize};

use crate::epistemic::{DataOrigin, EvidenceClassification};
use crate::error::{CoreError, CoreResult};
use crate::identity::InvestigationMode;
use crate::ids::{EvidenceId, InvestigationId, InvestigatorId, Sha256Digest, SourceId};
use crate::time::{SourceTimestamp, Timestamp};

/// Typed locator identifying where a finding was observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceLocator {
    Url(String),
    Identifier(String),
    ArchiveEntry(String),
}

impl SourceLocator {
    pub fn url(raw: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "SourceLocator",
                field: "url",
            });
        }
        if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
            return Err(CoreError::InvalidDomainData {
                field: "SourceLocator.url",
                reason: "URL locator must start with http:// or https://",
            });
        }
        Ok(Self::Url(trimmed.to_owned()))
    }

    pub fn identifier(raw: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "SourceLocator",
                field: "identifier",
            });
        }
        Ok(Self::Identifier(trimmed.to_owned()))
    }

    pub fn archive_entry(raw: impl AsRef<str>) -> CoreResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "SourceLocator",
                field: "archive_entry",
            });
        }
        Ok(Self::ArchiveEntry(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Url(v) | Self::Identifier(v) | Self::ArchiveEntry(v) => v,
        }
    }
}

/// Reference to the originating platform, registry, or authorized archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReference {
    source_id: SourceId,
    source_name: String,
    locator: SourceLocator,
    data_origin: DataOrigin,
}

impl SourceReference {
    /// Creates a validated source reference.
    pub fn new(
        source_id: SourceId,
        source_name: impl AsRef<str>,
        locator: SourceLocator,
        data_origin: DataOrigin,
    ) -> CoreResult<Self> {
        let name = source_name.as_ref().trim();
        if name.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "SourceReference",
                field: "source_name",
            });
        }
        Ok(Self {
            source_id,
            source_name: name.to_owned(),
            locator,
            data_origin,
        })
    }

    pub fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    pub fn source_name(&self) -> &str {
        &self.source_name
    }

    pub fn locator(&self) -> &SourceLocator {
        &self.locator
    }

    pub const fn data_origin(&self) -> DataOrigin {
        self.data_origin
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.data_origin.classification()
    }
}

/// Explicit capture state of an evidence artifact.
///
/// Prevents inventing placeholder digests when no payload could be collected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceCaptureState {
    /// Raw evidence payload was captured and hashed.
    Captured {
        sha256: Sha256Digest,
        byte_len: u64,
        media_type: Option<String>,
    },
    /// No payload was captured (valid only for `NotFound`, `Restricted`, or `Unavailable`).
    NoPayloadCaptured { reason: String },
}

/// Reference linking a finding to its evidentiary record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReference {
    evidence_id: EvidenceId,
    capture_state: EvidenceCaptureState,
    parent_evidence_id: Option<EvidenceId>,
}

impl EvidenceReference {
    /// Creates an evidence reference for a captured artifact with verified SHA-256 digest.
    pub fn captured(
        evidence_id: EvidenceId,
        sha256: Sha256Digest,
        byte_len: u64,
        media_type: Option<&str>,
        parent_evidence_id: Option<EvidenceId>,
    ) -> CoreResult<Self> {
        let cleaned_media = match media_type {
            Some(mt) => {
                let t = mt.trim();
                if t.is_empty() {
                    return Err(CoreError::InvalidDomainData {
                        field: "EvidenceReference.media_type",
                        reason: "media_type cannot be blank when provided",
                    });
                }
                Some(t.to_owned())
            }
            None => None,
        };
        Ok(Self {
            evidence_id,
            capture_state: EvidenceCaptureState::Captured {
                sha256,
                byte_len,
                media_type: cleaned_media,
            },
            parent_evidence_id,
        })
    }

    /// Creates an evidence reference explicitly recording that no payload bytes were captured.
    pub fn no_payload(evidence_id: EvidenceId, reason: impl AsRef<str>) -> CoreResult<Self> {
        let r = reason.as_ref().trim();
        if r.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "EvidenceReference",
                field: "reason",
            });
        }
        Ok(Self {
            evidence_id,
            capture_state: EvidenceCaptureState::NoPayloadCaptured {
                reason: r.to_owned(),
            },
            parent_evidence_id: None,
        })
    }

    pub fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }

    pub fn capture_state(&self) -> &EvidenceCaptureState {
        &self.capture_state
    }

    pub fn parent_evidence_id(&self) -> Option<&EvidenceId> {
        self.parent_evidence_id.as_ref()
    }

    pub fn has_captured_payload(&self) -> bool {
        matches!(self.capture_state, EvidenceCaptureState::Captured { .. })
    }

    pub fn sha256(&self) -> Option<&Sha256Digest> {
        match &self.capture_state {
            EvidenceCaptureState::Captured { sha256, .. } => Some(sha256),
            EvidenceCaptureState::NoPayloadCaptured { .. } => None,
        }
    }
}

/// Collection provenance metadata attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionMetadata {
    collected_at: Timestamp,
    collected_by: InvestigatorId,
    investigation_id: InvestigationId,
    mode: InvestigationMode,
    source_timestamp: SourceTimestamp,
    collector_version: String,
}

impl CollectionMetadata {
    /// Creates validated collection metadata.
    pub fn new(
        collected_at: Timestamp,
        collected_by: InvestigatorId,
        investigation_id: InvestigationId,
        mode: InvestigationMode,
        source_timestamp: SourceTimestamp,
        collector_version: impl AsRef<str>,
    ) -> CoreResult<Self> {
        let version = collector_version.as_ref().trim();
        if version.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "CollectionMetadata",
                field: "collector_version",
            });
        }
        Ok(Self {
            collected_at,
            collected_by,
            investigation_id,
            mode,
            source_timestamp,
            collector_version: version.to_owned(),
        })
    }

    pub fn collected_at(&self) -> Timestamp {
        self.collected_at
    }

    pub fn collected_by(&self) -> &InvestigatorId {
        &self.collected_by
    }

    pub fn investigation_id(&self) -> &InvestigationId {
        &self.investigation_id
    }

    pub fn mode(&self) -> InvestigationMode {
        self.mode
    }

    pub fn source_timestamp(&self) -> &SourceTimestamp {
        &self.source_timestamp
    }

    pub fn collector_version(&self) -> &str {
        &self.collector_version
    }
}
