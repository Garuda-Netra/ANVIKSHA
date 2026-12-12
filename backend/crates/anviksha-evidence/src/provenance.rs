//! Typed evidence provenance models preserving collection vs. source origin details.

use anviksha_core::{
    CaseId, DataOrigin, EvidenceId, InvestigatorId, Sha256Digest, SourceLocator, SourceTimestamp,
    Timestamp,
};

use crate::error::{EvidenceError, EvidenceResult};

const MAX_FILENAME_LEN: usize = 255;
const MAX_NOTES_LEN: usize = 512;

const FORBIDDEN_NOTE_TERMS: &[&str] = &[
    "password=",
    "api_key=",
    "apikey=",
    "secret=",
    "token=",
    "bearer ",
    "authorization:",
];

/// How the evidence artifact was acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionMethod {
    HttpCapture,
    RegistryLookup,
    AuthorizedApiPull,
    OwnerExportImport,
    InvestigatorSubmission,
    DocumentedOther(String),
}

impl CollectionMethod {
    pub fn documented_other(label: impl AsRef<str>) -> EvidenceResult<Self> {
        let trimmed = label.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
            return Err(EvidenceError::InvalidInput {
                field: "collection_method",
                reason: "custom collection method must be 1..=64 printable characters",
            });
        }
        Ok(Self::DocumentedOther(trimmed.to_owned()))
    }
}

/// Origin classification distinguishing public sources from authorized private inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceSourceOrigin {
    PublicWeb,
    PublicRegistry,
    AuthorizedApi,
    AccountOwnerExport,
    InvestigatorProvidedFile,
    LegalSubmission,
    OtherDocumented(String),
}

impl EvidenceSourceOrigin {
    pub fn other_documented(label: impl AsRef<str>) -> EvidenceResult<Self> {
        let trimmed = label.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
            return Err(EvidenceError::InvalidInput {
                field: "origin",
                reason: "documented source origin must be 1..=64 printable characters",
            });
        }
        Ok(Self::OtherDocumented(trimmed.to_owned()))
    }

    /// Maps into `anviksha-core`'s canonical `DataOrigin` for database persistence.
    pub fn to_data_origin(&self) -> DataOrigin {
        match self {
            Self::PublicWeb => DataOrigin::PublicWeb,
            Self::PublicRegistry => DataOrigin::PublicRegistry,
            Self::AuthorizedApi => DataOrigin::AuthorizedApi,
            Self::AccountOwnerExport => DataOrigin::AccountOwnerExport,
            Self::InvestigatorProvidedFile | Self::LegalSubmission | Self::OtherDocumented(_) => {
                DataOrigin::LegalSubmission
            }
        }
    }

    pub fn is_public_source(&self) -> bool {
        matches!(self, Self::PublicWeb | Self::PublicRegistry)
    }
}

/// Opaque internal vault storage reference (never derived from user-supplied filenames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultStorageRef {
    relative_path: String,
}

impl VaultStorageRef {
    pub(crate) fn new(relative_path: String) -> Self {
        Self { relative_path }
    }

    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }
}

/// Validated metadata-only original filename (never used as a vault filesystem path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalFilename(String);

impl OriginalFilename {
    pub fn new(raw: impl AsRef<str>) -> EvidenceResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > MAX_FILENAME_LEN {
            return Err(EvidenceError::InvalidInput {
                field: "original_filename",
                reason: "original filename must be 1..=255 characters",
            });
        }
        if trimmed.contains('\0')
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed == "."
            || trimmed.chars().any(char::is_control)
        {
            return Err(EvidenceError::PathSecurityViolation {
                reason: "original_filename must be a basename without path separators or traversal",
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Complete provenance record describing a stored evidence artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceProvenance {
    pub evidence_id: EvidenceId,
    pub case_id: CaseId,
    pub original_filename: OriginalFilename,
    pub media_type: Option<String>,
    pub source_locator: Option<SourceLocator>,
    pub collected_at: Timestamp,
    pub source_timestamp: SourceTimestamp,
    pub collector_id: InvestigatorId,
    pub collection_method: CollectionMethod,
    pub origin: EvidenceSourceOrigin,
    pub sha256: Sha256Digest,
    pub byte_len: u64,
    pub storage_ref: VaultStorageRef,
    pub notes: Option<String>,
}

/// Caller-supplied ingestion descriptor prior to vault hashing and storage allocation.
#[derive(Debug, Clone)]
pub struct EvidenceIngestionSpec {
    pub evidence_id: EvidenceId,
    pub case_id: CaseId,
    pub original_filename: OriginalFilename,
    pub media_type: Option<String>,
    pub source_locator: Option<SourceLocator>,
    pub collected_at: Timestamp,
    pub source_timestamp: SourceTimestamp,
    pub collector_id: InvestigatorId,
    pub collection_method: CollectionMethod,
    pub origin: EvidenceSourceOrigin,
    pub parent_evidence_id: Option<EvidenceId>,
    pub notes: Option<String>,
}

impl EvidenceIngestionSpec {
    /// Validates optional media type and notes (preventing secrets/raw dumps in notes).
    pub fn validate(&self) -> EvidenceResult<()> {
        if let Some(ref mt) = self.media_type {
            let t = mt.trim();
            if t.is_empty() || t.len() > 128 || t.chars().any(char::is_control) {
                return Err(EvidenceError::InvalidInput {
                    field: "media_type",
                    reason: "media_type must be 1..=128 printable characters when provided",
                });
            }
        }
        if let Some(ref notes) = self.notes {
            let trimmed = notes.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_NOTES_LEN {
                return Err(EvidenceError::InvalidInput {
                    field: "notes",
                    reason: "notes must be 1..=512 characters when provided",
                });
            }
            if trimmed.chars().any(char::is_control) {
                return Err(EvidenceError::InvalidInput {
                    field: "notes",
                    reason: "notes cannot contain control characters",
                });
            }
            let lower = trimmed.to_ascii_lowercase();
            if FORBIDDEN_NOTE_TERMS.iter().any(|term| lower.contains(term)) {
                return Err(EvidenceError::InvalidInput {
                    field: "notes",
                    reason: "notes must not contain credentials or authorization headers",
                });
            }
        }
        Ok(())
    }
}
