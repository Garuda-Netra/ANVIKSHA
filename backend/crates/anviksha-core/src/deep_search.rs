//! Deep Search evidentiary domain models and historical integrity invariants.
//!
//! Covers:
//! - [`PublicPost`], [`PublicComment`], [`PublicEngagement`], [`PublicMediaReference`]
//! - [`PublicProfileActivity`], [`HistoricalActivity`], [`ContentRevision`], [`CollectionSnapshot`]
//! - Strict historical distinction between [`HistoricalIntegrityState::ConfirmedDeleted`] and
//!   [`HistoricalIntegrityState::NoLongerVisible`] / [`HistoricalIntegrityState::FirstDetectedMissing`].
//!
//! Missing or inaccessible attributes stay `None` or [`FindingStatus::Unavailable`] /
//! [`FindingStatus::Restricted`] — never invented, and missing content never proves deletion.

use serde::{Deserialize, Serialize};

use crate::epistemic::{
    ConfidenceAssessment, ConfidenceLevel, DataOrigin, EvidenceClassification, FindingStatus,
};
use crate::error::{CoreError, CoreResult};
use crate::evidence::{EvidenceReference, SourceLocator, SourceReference};
use crate::ids::{CaseId, EvidenceId, InvestigationId, Sha256Digest};
use crate::time::{SourceTimestamp, Timestamp};

/// Account/author reference on an external platform or imported archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAccountRef {
    platform: String,
    account_id: Option<String>,
    handle: Option<String>,
    profile_url: Option<SourceLocator>,
}

impl PlatformAccountRef {
    pub fn try_new(
        platform: impl AsRef<str>,
        account_id: Option<&str>,
        handle: Option<&str>,
        profile_url: Option<SourceLocator>,
    ) -> CoreResult<Self> {
        let p = req_non_empty("PlatformAccountRef", "platform", platform.as_ref())?;
        let aid = opt_non_empty("PlatformAccountRef.account_id", account_id)?;
        let h = opt_non_empty("PlatformAccountRef.handle", handle)?;
        if aid.is_none() && h.is_none() && profile_url.is_none() {
            return Err(CoreError::MissingRequiredField {
                entity: "PlatformAccountRef",
                field: "account_id|handle|profile_url",
            });
        }
        Ok(Self {
            platform: p,
            account_id: aid,
            handle: h,
            profile_url,
        })
    }

    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    pub fn handle(&self) -> Option<&str> {
        self.handle.as_deref()
    }

    pub fn profile_url(&self) -> Option<&SourceLocator> {
        self.profile_url.as_ref()
    }
}

/// Categorized official public engagement actor action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngagementActionKind {
    Like,
    Repost,
}

/// Actor-level engagement record populated only when explicitly returned by an official source API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicEngagementRecord {
    pub action: EngagementActionKind,
    pub actor: PlatformAccountRef,
    pub action_timestamp: SourceTimestamp,
}

/// Public engagement counts and explicit timestamp availability status.
///
/// Withheld metrics (such as private like lists or like timestamps) stay `None` and
/// record an explicit [`FindingStatus`] rather than inventing `0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicEngagement {
    pub likes_count: Option<u64>,
    pub replies_count: Option<u64>,
    pub shares_count: Option<u64>,
    pub views_count: Option<u64>,
    pub bookmarks_count: Option<u64>,
    pub like_timestamps_status: FindingStatus,
    pub availability_note: Option<String>,
    #[serde(default)]
    pub engagement_records: Vec<PublicEngagementRecord>,
}

impl PublicEngagement {
    pub fn validate(&self) -> CoreResult<()> {
        if matches!(
            self.like_timestamps_status,
            FindingStatus::Restricted | FindingStatus::Unavailable
        ) && self
            .availability_note
            .as_deref()
            .is_none_or(|n| n.trim().is_empty())
        {
            return Err(CoreError::MissingRequiredField {
                entity: "PublicEngagement",
                field: "availability_note",
            });
        }
        Ok(())
    }
}

/// Categorized public or archived media artifact type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaKind {
    Image,
    Video,
    Audio,
    Document,
    Thumbnail,
    Other(String),
}

/// Reference to media attached to a post or profile without forcing unauthorized downloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMediaReference {
    pub case_id: CaseId,
    pub media_id: Option<String>,
    pub media_url: Option<SourceLocator>,
    pub media_type: MediaKind,
    pub mime_type: Option<String>,
    pub download_permitted_by_source: bool,
    pub downloaded_evidence: Option<EvidenceReference>,
    pub alt_text: Option<String>,
    pub observed_at: Timestamp,
    pub source_timestamp: SourceTimestamp,
    pub source: SourceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
}

impl PublicMediaReference {
    pub fn validate(&self) -> CoreResult<()> {
        if self
            .media_id
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(CoreError::InvalidDomainData {
                field: "PublicMediaReference.media_id",
                reason: "media_id cannot be blank when provided",
            });
        }
        if self.media_id.is_none() && self.media_url.is_none() && self.downloaded_evidence.is_none()
        {
            return Err(CoreError::MissingRequiredField {
                entity: "PublicMediaReference",
                field: "media_id|media_url|downloaded_evidence",
            });
        }
        if let Some(ref ev) = self.downloaded_evidence {
            if !self.download_permitted_by_source {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicMediaReference.downloaded_evidence",
                    reason: "media evidence cannot be downloaded when source/platform permissions forbid download",
                });
            }
            if !ev.has_captured_payload() {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicMediaReference.downloaded_evidence",
                    reason:
                        "downloaded_evidence must carry verified SHA-256 captured payload metadata",
                });
            }
        }
        Ok(())
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Historical integrity state strictly separating confirmed deletion from unconfirmed absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HistoricalIntegrityState {
    /// Source authoritatively confirmed deletion (explicit tombstone or owner confirmation).
    ConfirmedDeleted {
        confirmed_at: SourceTimestamp,
        confirmation_source: String,
    },
    /// Content previously observed is no longer visible (may be private, hidden, geo-gated, or removed; NOT proof of deletion).
    NoLongerVisible {
        last_observed_at: Timestamp,
        first_detected_missing_at: Option<Timestamp>,
        explanation: String,
    },
    /// Content observed over a documented historical span.
    PreviouslyObserved {
        first_observed_at: Timestamp,
        last_observed_at: Timestamp,
    },
    /// First time a previously observed record failed a clean check (NOT proof of deletion).
    FirstDetectedMissing {
        first_detected_missing_at: Timestamp,
        last_successfully_observed_at: Option<Timestamp>,
        reason: String,
    },
    /// Most recent successful collection timestamp.
    LastSuccessfullyObserved { last_observed_at: Timestamp },
    /// Content underwent confirmed edits documented across revisions.
    EditedWithConfirmedRevisions {
        revision_count: usize,
        latest_revision_at: SourceTimestamp,
    },
    /// Historical content imported from investigator-supplied or authorized archival evidence.
    ImportedHistoricalEvidence {
        original_evidence_id: EvidenceId,
        original_capture_at: SourceTimestamp,
    },
}

impl HistoricalIntegrityState {
    pub const fn is_confirmed_deleted(&self) -> bool {
        matches!(self, Self::ConfirmedDeleted { .. })
    }

    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::ConfirmedDeleted {
                confirmation_source,
                ..
            } => {
                if confirmation_source.trim().is_empty() {
                    return Err(CoreError::MissingRequiredField {
                        entity: "HistoricalIntegrityState::ConfirmedDeleted",
                        field: "confirmation_source",
                    });
                }
            }
            Self::NoLongerVisible {
                last_observed_at,
                first_detected_missing_at,
                explanation,
            } => {
                if explanation.trim().is_empty() {
                    return Err(CoreError::MissingRequiredField {
                        entity: "HistoricalIntegrityState::NoLongerVisible",
                        field: "explanation",
                    });
                }
                if let Some(missing_at) = first_detected_missing_at {
                    if missing_at < last_observed_at {
                        return Err(CoreError::InvalidDomainData {
                            field: "HistoricalIntegrityState.first_detected_missing_at",
                            reason: "first_detected_missing_at cannot precede last_observed_at",
                        });
                    }
                }
            }
            Self::PreviouslyObserved {
                first_observed_at,
                last_observed_at,
            } => {
                if last_observed_at < first_observed_at {
                    return Err(CoreError::InvalidDomainData {
                        field: "HistoricalIntegrityState.last_observed_at",
                        reason: "last_observed_at cannot precede first_observed_at",
                    });
                }
            }
            Self::FirstDetectedMissing {
                first_detected_missing_at,
                last_successfully_observed_at,
                reason,
            } => {
                if reason.trim().is_empty() {
                    return Err(CoreError::MissingRequiredField {
                        entity: "HistoricalIntegrityState::FirstDetectedMissing",
                        field: "reason",
                    });
                }
                if let Some(last_ok) = last_successfully_observed_at {
                    if first_detected_missing_at < last_ok {
                        return Err(CoreError::InvalidDomainData {
                            field: "HistoricalIntegrityState.first_detected_missing_at",
                            reason: "first_detected_missing_at cannot precede last_successfully_observed_at",
                        });
                    }
                }
            }
            Self::EditedWithConfirmedRevisions { revision_count, .. } => {
                if *revision_count == 0 {
                    return Err(CoreError::InvalidDomainData {
                        field: "HistoricalIntegrityState.revision_count",
                        reason: "EditedWithConfirmedRevisions requires at least 1 revision",
                    });
                }
            }
            Self::LastSuccessfullyObserved { .. } | Self::ImportedHistoricalEvidence { .. } => {}
        }
        Ok(())
    }

    /// Ensures deleted-content recovery cannot be claimed unless captured evidence actually exists.
    pub fn allows_recovered_content_claim(&self, evidence: &EvidenceReference) -> bool {
        evidence.has_captured_payload()
    }
}

/// Deep Search model for a public or evidence-imported post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicPost {
    pub case_id: CaseId,
    pub post_id: String,
    pub platform: String,
    pub post_url: Option<SourceLocator>,
    pub author: PlatformAccountRef,
    pub content_text: Option<String>,
    pub published_at: SourceTimestamp,
    pub collected_at: Timestamp,
    pub engagement: Option<PublicEngagement>,
    pub media_references: Vec<PublicMediaReference>,
    pub source: SourceReference,
    pub evidence: EvidenceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
    pub historical_state: Option<HistoricalIntegrityState>,
}

impl PublicPost {
    pub fn validate(&self) -> CoreResult<()> {
        let _ = req_non_empty("PublicPost", "post_id", &self.post_id)?;
        let _ = req_non_empty("PublicPost", "platform", &self.platform)?;
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)?;
        if let Some(ref eng) = self.engagement {
            eng.validate()?;
        }
        for media in &self.media_references {
            if media.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicPost.media_references",
                    reason: "media reference case_id does not match PublicPost case_id",
                });
            }
            media.validate()?;
        }
        if let Some(ref hs) = self.historical_state {
            hs.validate()?;
            if hs.is_confirmed_deleted()
                && self.content_text.is_some()
                && !hs.allows_recovered_content_claim(&self.evidence)
            {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicPost.content_text",
                    reason:
                        "cannot claim recovered content for deleted post without captured evidence",
                });
            }
        }
        Ok(())
    }

    pub const fn data_origin(&self) -> DataOrigin {
        self.source.data_origin()
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Deep Search model for a comment linked to a specific post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicComment {
    pub case_id: CaseId,
    pub comment_id: String,
    pub post_id: String,
    pub post_url: Option<SourceLocator>,
    pub parent_comment_id: Option<String>,
    pub platform: String,
    pub author: PlatformAccountRef,
    pub comment_text: Option<String>,
    pub published_at: SourceTimestamp,
    pub collected_at: Timestamp,
    pub engagement: Option<PublicEngagement>,
    pub source: SourceReference,
    pub evidence: EvidenceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
}

impl PublicComment {
    pub fn validate(&self) -> CoreResult<()> {
        let _ = req_non_empty("PublicComment", "comment_id", &self.comment_id)?;
        let _ = req_non_empty("PublicComment", "post_id", &self.post_id)?;
        let _ = req_non_empty("PublicComment", "platform", &self.platform)?;
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)?;
        if let Some(ref eng) = self.engagement {
            eng.validate()?;
        }
        Ok(())
    }

    pub const fn data_origin(&self) -> DataOrigin {
        self.source.data_origin()
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Recorded revision/edit comparison for a post or comment backed by evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentRevision {
    pub case_id: CaseId,
    pub revision_id: String,
    pub target_item_id: String,
    pub platform: String,
    pub revision_timestamp: SourceTimestamp,
    pub collected_at: Timestamp,
    pub previous_text: Option<String>,
    pub current_text: Option<String>,
    pub content_sha256: Option<Sha256Digest>,
    pub revision_confirmed: bool,
    pub source: SourceReference,
    pub evidence: EvidenceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
}

impl ContentRevision {
    pub fn validate(&self) -> CoreResult<()> {
        let _ = req_non_empty("ContentRevision", "revision_id", &self.revision_id)?;
        let _ = req_non_empty("ContentRevision", "target_item_id", &self.target_item_id)?;
        let _ = req_non_empty("ContentRevision", "platform", &self.platform)?;
        if self.revision_confirmed && !self.evidence.has_captured_payload() {
            return Err(CoreError::InvalidDomainData {
                field: "ContentRevision.evidence",
                reason: "confirmed content revision must reference captured SHA-256 evidence",
            });
        }
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Result of comparing two collected [`PublicPost`] observations over time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevisionComparison {
    /// Both observations captured identical text content.
    Unchanged { compared_at: Timestamp },
    /// Content changed between observations with captured revision details.
    Modified(ContentRevision),
    /// Later check could not observe content; explicitly NOT treated as confirmed deletion.
    NoLongerVisibleObserved(HistoricalIntegrityState),
    /// Source authoritatively confirmed deletion in later check.
    ConfirmedDeletedObserved(HistoricalIntegrityState),
    /// Observations lack comparable captured text or belong to mismatched cases/posts.
    InsufficientEvidence { reason: String },
}

/// Deterministically compares an earlier [`PublicPost`] with a subsequent observation.
pub fn compare_post_revisions(
    prior: &PublicPost,
    current: &PublicPost,
    revision_id: impl AsRef<str>,
    compared_at: Timestamp,
    revision_confirmed: bool,
) -> CoreResult<RevisionComparison> {
    prior.validate()?;
    current.validate()?;
    if prior.case_id != current.case_id
        || prior.post_id != current.post_id
        || prior.platform != current.platform
    {
        return Ok(RevisionComparison::InsufficientEvidence {
            reason: "posts belong to different case, platform, or post_id boundaries".to_owned(),
        });
    }

    if let Some(ref hs) = current.historical_state {
        if hs.is_confirmed_deleted() {
            return Ok(RevisionComparison::ConfirmedDeletedObserved(hs.clone()));
        }
        if matches!(
            hs,
            HistoricalIntegrityState::NoLongerVisible { .. }
                | HistoricalIntegrityState::FirstDetectedMissing { .. }
        ) {
            return Ok(RevisionComparison::NoLongerVisibleObserved(hs.clone()));
        }
    }

    if !current.status.asserts_data_presence() {
        let state = HistoricalIntegrityState::NoLongerVisible {
            last_observed_at: prior.collected_at,
            first_detected_missing_at: Some(current.collected_at),
            explanation: format!(
                "Subsequent observation returned {}; absence does not prove deletion",
                current.status
            ),
        };
        return Ok(RevisionComparison::NoLongerVisibleObserved(state));
    }

    match (&prior.content_text, &current.content_text) {
        (Some(prev), Some(curr)) if prev == curr => {
            Ok(RevisionComparison::Unchanged { compared_at })
        }
        (Some(prev), Some(curr)) => {
            let rev = ContentRevision {
                case_id: current.case_id.clone(),
                revision_id: req_non_empty("ContentRevision", "revision_id", revision_id.as_ref())?,
                target_item_id: current.post_id.clone(),
                platform: current.platform.clone(),
                revision_timestamp: current.published_at.clone(),
                collected_at: compared_at,
                previous_text: Some(prev.clone()),
                current_text: Some(curr.clone()),
                content_sha256: current.evidence.sha256().cloned(),
                revision_confirmed,
                source: current.source.clone(),
                evidence: current.evidence.clone(),
                confidence: current.confidence.clone(),
                status: current.status,
            };
            rev.validate()?;
            Ok(RevisionComparison::Modified(rev))
        }
        _ => Ok(RevisionComparison::InsufficientEvidence {
            reason: "one or both post snapshots lacked captured text for comparison".to_owned(),
        }),
    }
}

/// Deep Search profile activity summary across posts and comments within a collection window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicProfileActivity {
    pub case_id: CaseId,
    pub account: PlatformAccountRef,
    pub window_start: SourceTimestamp,
    pub window_end: SourceTimestamp,
    pub collected_at: Timestamp,
    pub observed_posts: Vec<PublicPost>,
    pub observed_comments: Vec<PublicComment>,
    pub source: SourceReference,
    pub evidence: EvidenceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
}

impl PublicProfileActivity {
    pub fn validate(&self) -> CoreResult<()> {
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)?;
        for p in &self.observed_posts {
            if p.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicProfileActivity.observed_posts",
                    reason: "post case_id does not match PublicProfileActivity case_id",
                });
            }
            p.validate()?;
        }
        for c in &self.observed_comments {
            if c.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "PublicProfileActivity.observed_comments",
                    reason: "comment case_id does not match PublicProfileActivity case_id",
                });
            }
            c.validate()?;
        }
        Ok(())
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Historical tracking record preserving temporal evidence and confirmed vs. unconfirmed states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalActivity {
    pub case_id: CaseId,
    pub subject_id: String,
    pub platform: String,
    pub account: Option<PlatformAccountRef>,
    pub integrity_state: HistoricalIntegrityState,
    pub revisions: Vec<ContentRevision>,
    pub snapshot_ids: Vec<String>,
    pub first_observed_at: Option<Timestamp>,
    pub last_successfully_observed_at: Option<Timestamp>,
    pub first_detected_missing_at: Option<Timestamp>,
    pub confirmed_deleted_at: Option<SourceTimestamp>,
    pub imported_from_authorized_evidence: bool,
    pub collected_at: Timestamp,
    pub source: SourceReference,
    pub evidence: EvidenceReference,
    pub confidence: ConfidenceAssessment,
    pub status: FindingStatus,
}

impl HistoricalActivity {
    pub fn validate(&self) -> CoreResult<()> {
        let _ = req_non_empty("HistoricalActivity", "subject_id", &self.subject_id)?;
        let _ = req_non_empty("HistoricalActivity", "platform", &self.platform)?;
        self.integrity_state.validate()?;
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)?;

        if self.confirmed_deleted_at.is_some() && !self.integrity_state.is_confirmed_deleted() {
            return Err(CoreError::InvalidDomainData {
                field: "HistoricalActivity.confirmed_deleted_at",
                reason:
                    "confirmed_deleted_at is allowed only when integrity_state is ConfirmedDeleted",
            });
        }
        if self.integrity_state.is_confirmed_deleted() && self.confirmed_deleted_at.is_none() {
            return Err(CoreError::MissingRequiredField {
                entity: "HistoricalActivity",
                field: "confirmed_deleted_at",
            });
        }
        if let (Some(first), Some(last)) =
            (self.first_observed_at, self.last_successfully_observed_at)
        {
            if last < first {
                return Err(CoreError::InvalidDomainData {
                    field: "HistoricalActivity.last_successfully_observed_at",
                    reason: "last_successfully_observed_at cannot precede first_observed_at",
                });
            }
        }
        if let (Some(last), Some(missing)) = (
            self.last_successfully_observed_at,
            self.first_detected_missing_at,
        ) {
            if missing < last {
                return Err(CoreError::InvalidDomainData {
                    field: "HistoricalActivity.first_detected_missing_at",
                    reason:
                        "first_detected_missing_at cannot precede last_successfully_observed_at",
                });
            }
        }
        for rev in &self.revisions {
            if rev.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "HistoricalActivity.revisions",
                    reason: "revision case_id does not match HistoricalActivity case_id",
                });
            }
            rev.validate()?;
        }
        Ok(())
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.source.classification()
    }
}

/// Explicit pagination and capture completeness record for partial vs. complete Deep Search snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionCompleteness {
    pub pages_requested: u64,
    pub pages_collected: u64,
    pub records_received: u64,
    pub records_accepted: u64,
    pub duplicates_skipped: u64,
    pub completed: bool,
    pub incomplete_reason: Option<String>,
}

impl CollectionCompleteness {
    pub fn validate(&self) -> CoreResult<()> {
        if self.pages_collected > self.pages_requested {
            return Err(CoreError::InvalidDomainData {
                field: "CollectionCompleteness.pages_collected",
                reason: "pages_collected cannot exceed pages_requested",
            });
        }
        if self.records_accepted > self.records_received {
            return Err(CoreError::InvalidDomainData {
                field: "CollectionCompleteness.records_accepted",
                reason: "records_accepted cannot exceed records_received",
            });
        }
        if !self.completed
            && self
                .incomplete_reason
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Err(CoreError::MissingRequiredField {
                entity: "CollectionCompleteness",
                field: "incomplete_reason",
            });
        }
        if self.completed && self.incomplete_reason.is_some() {
            return Err(CoreError::InvalidDomainData {
                field: "CollectionCompleteness.incomplete_reason",
                reason: "completed collections must not carry an incomplete_reason",
            });
        }
        Ok(())
    }
}

/// Complete immutable snapshot emitted by a Deep Search collection or evidence import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionSnapshot {
    pub snapshot_id: String,
    pub case_id: CaseId,
    pub investigation_id: InvestigationId,
    pub collected_at: Timestamp,
    pub collector_source: SourceReference,
    pub target_locator: SourceLocator,
    pub status: FindingStatus,
    pub confidence: ConfidenceAssessment,
    pub evidence: EvidenceReference,
    pub posts: Vec<PublicPost>,
    pub comments: Vec<PublicComment>,
    pub revisions: Vec<ContentRevision>,
    pub media_references: Vec<PublicMediaReference>,
    pub historical_records: Vec<HistoricalActivity>,
    #[serde(default)]
    pub completeness: Option<CollectionCompleteness>,
}

impl CollectionSnapshot {
    pub fn validate(&self) -> CoreResult<()> {
        let _ = req_non_empty("CollectionSnapshot", "snapshot_id", &self.snapshot_id)?;
        validate_evidence_and_status(self.status, &self.confidence, &self.evidence)?;
        if let Some(ref c) = self.completeness {
            c.validate()?;
        }

        for p in &self.posts {
            if p.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "CollectionSnapshot.posts",
                    reason: "post case_id violates snapshot case isolation",
                });
            }
            p.validate()?;
        }
        for c in &self.comments {
            if c.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "CollectionSnapshot.comments",
                    reason: "comment case_id violates snapshot case isolation",
                });
            }
            c.validate()?;
        }
        for r in &self.revisions {
            if r.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "CollectionSnapshot.revisions",
                    reason: "revision case_id violates snapshot case isolation",
                });
            }
            r.validate()?;
        }
        for m in &self.media_references {
            if m.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "CollectionSnapshot.media_references",
                    reason: "media case_id violates snapshot case isolation",
                });
            }
            m.validate()?;
        }
        for h in &self.historical_records {
            if h.case_id != self.case_id {
                return Err(CoreError::InvalidDomainData {
                    field: "CollectionSnapshot.historical_records",
                    reason: "historical record case_id violates snapshot case isolation",
                });
            }
            h.validate()?;
        }
        Ok(())
    }

    pub const fn data_origin(&self) -> DataOrigin {
        self.collector_source.data_origin()
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.collector_source.classification()
    }
}

fn req_non_empty(entity: &'static str, field: &'static str, raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::MissingRequiredField { entity, field });
    }
    Ok(trimmed.to_owned())
}

fn opt_non_empty(field: &'static str, raw: Option<&str>) -> CoreResult<Option<String>> {
    match raw {
        Some(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidDomainData {
                    field,
                    reason: "optional field cannot be blank when provided",
                });
            }
            Ok(Some(trimmed.to_owned()))
        }
        None => Ok(None),
    }
}

fn validate_evidence_and_status(
    status: FindingStatus,
    confidence: &ConfidenceAssessment,
    evidence: &EvidenceReference,
) -> CoreResult<()> {
    if status == FindingStatus::Verified
        && !matches!(
            confidence.level(),
            ConfidenceLevel::High | ConfidenceLevel::Medium
        )
    {
        return Err(CoreError::InvalidDomainData {
            field: "confidence",
            reason: "VERIFIED records require High or Medium confidence",
        });
    }
    if status == FindingStatus::Unavailable && confidence.level() == ConfidenceLevel::High {
        return Err(CoreError::InvalidDomainData {
            field: "confidence",
            reason: "UNAVAILABLE records cannot claim High confidence",
        });
    }
    if status.asserts_data_presence() && !evidence.has_captured_payload() {
        return Err(CoreError::InvalidDomainData {
            field: "evidence",
            reason: "VERIFIED and OBSERVED Deep Search records require captured SHA-256 evidence",
        });
    }
    Ok(())
}
