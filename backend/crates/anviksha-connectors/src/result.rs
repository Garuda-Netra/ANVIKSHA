//! Normalized connector results preserving provenance, timestamps, and explicit gaps.

use anviksha_core::{
    CollectionMetadata, CollectionSnapshot, ConfidenceAssessment, CoreResult, DataOrigin,
    EvidenceClassification, EvidenceId, EvidenceReference, Finding, FindingId, FindingPayload,
    FindingSpec, FindingStatus, FindingType, HistoricalActivity, SeverityLevel, Sha256Digest,
    SourceId, SourceLocator, SourceReference, SourceTimestamp, Timestamp,
};
use anviksha_evidence::OriginalFilename;

use crate::status::ConnectorStatus;

/// Normalized public profile data (missing fields remain `None` or `Unavailable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub display_name: Option<String>,
    pub handle: Option<String>,
    pub profile_url: Option<SourceLocator>,
    pub account_id: Option<String>,
    pub bio: Option<String>,
    pub followers_count: Option<u64>,
    pub following_count: Option<u64>,
    pub public_items_count: Option<u64>,
    pub account_created_at: SourceTimestamp,
}

/// Normalized public comment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentSummary {
    pub author_handle: Option<String>,
    pub comment_text: Option<String>,
    pub commented_at: SourceTimestamp,
}

/// Normalized public post and engagement summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostSummary {
    pub post_url: Option<SourceLocator>,
    pub author_handle: Option<String>,
    pub published_at: SourceTimestamp,
    pub content_excerpt: Option<String>,
    pub likes_count: Option<u64>,
    pub comments_count: Option<u64>,
    pub comments: Vec<CommentSummary>,
}

/// Normalized domain, infrastructure, or vulnerability intelligence observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfrastructureSummary {
    pub target: String,
    pub cve_id: Option<String>,
    pub cvss_base_score_tenths: Option<u16>,
    pub description: Option<String>,
    pub published_at: SourceTimestamp,
    pub last_modified_at: SourceTimestamp,
    pub references: Vec<SourceLocator>,
}

/// Normalized evidentiary payload emitted by a connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedPayload {
    Profile(ProfileSummary),
    Post(PostSummary),
    Infrastructure(InfrastructureSummary),
    EvidenceRecord {
        original_filename: Option<OriginalFilename>,
        sha256: Option<Sha256Digest>,
        byte_len: Option<u64>,
        data_origin: DataOrigin,
        notes: Option<String>,
    },
    DeepSnapshot(CollectionSnapshot),
    Historical(HistoricalActivity),
    Absent {
        query_target: String,
    },
    Restricted {
        reason: String,
        required_authorization: Option<String>,
    },
    Unavailable {
        reason: String,
    },
}

/// Normalized single result produced by a connector execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedResult {
    pub connector_id: SourceId,
    pub finding_type: FindingType,
    pub status: FindingStatus,
    pub confidence: ConfidenceAssessment,
    pub severity: SeverityLevel,
    pub source: SourceReference,
    pub collected_at: Timestamp,
    pub source_timestamp: SourceTimestamp,
    pub evidence_id: Option<EvidenceId>,
    pub evidence_sha256: Option<Sha256Digest>,
    pub payload: NormalizedPayload,
}

impl NormalizedResult {
    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }

    /// Converts this normalized result into a validated `anviksha_core::Finding`.
    pub fn into_finding(
        self,
        finding_id: FindingId,
        case_id: anviksha_core::CaseId,
        collection: CollectionMetadata,
        evidence: EvidenceReference,
        summary_text: String,
    ) -> CoreResult<Finding> {
        let finding_payload = match self.payload {
            NormalizedPayload::Profile(_)
            | NormalizedPayload::Post(_)
            | NormalizedPayload::Infrastructure(_)
            | NormalizedPayload::EvidenceRecord { .. }
            | NormalizedPayload::DeepSnapshot(_)
            | NormalizedPayload::Historical(_) => FindingPayload::Present {
                summary: summary_text,
                attributes: Vec::new(),
            },
            NormalizedPayload::Absent { query_target } => FindingPayload::Absent { query_target },
            NormalizedPayload::Restricted {
                reason,
                required_authorization,
            } => FindingPayload::Restricted {
                reason,
                required_authorization,
            },
            NormalizedPayload::Unavailable { reason } => FindingPayload::Unavailable { reason },
        };

        Finding::try_new(FindingSpec {
            id: finding_id,
            case_id,
            finding_type: self.finding_type,
            source: self.source,
            collection,
            confidence: self.confidence,
            evidence,
            status: self.status,
            severity: self.severity,
            payload: finding_payload,
        })
    }
}

/// Complete outcome returned from a connector search invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorSearchOutcome {
    pub connector_id: SourceId,
    pub connector_status: ConnectorStatus,
    pub results: Vec<NormalizedResult>,
    pub notes: Vec<String>,
}
