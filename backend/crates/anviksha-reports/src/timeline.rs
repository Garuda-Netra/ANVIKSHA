//! Deterministic timeline builder preserving UTC, original timezone, unavailable states,
//! and strict separation between unconfirmed absence (`last_seen_at`) and confirmed deletion.

use std::cmp::Ordering;

use anviksha_core::{
    DataOrigin, EvidenceClassification, EvidenceId, Finding, SourceTimestamp, Timestamp,
    TimezoneInfo,
};
use serde::Serialize;

use crate::error::{ReportError, ReportResult};

/// Confirmed versus unconfirmed deletion/disappearance observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletionObservation {
    /// Deletion was directly confirmed via an authoritative record or explicit notice.
    ConfirmedDeleted {
        confirmed_at: SourceTimestamp,
        confirmation_source: String,
    },
    /// Target was observed previously and later absent; this does NOT prove deletion.
    NotObservedAfterLastSeen {
        last_seen_at: Timestamp,
        first_detected_missing_at: Option<Timestamp>,
        note: String,
    },
}

impl DeletionObservation {
    pub fn confirmed(
        confirmed_at: SourceTimestamp,
        confirmation_source: impl AsRef<str>,
    ) -> ReportResult<Self> {
        let src = confirmation_source.as_ref().trim();
        if src.is_empty() {
            return Err(ReportError::InvalidInput {
                entity: "DeletionObservation",
                field: "confirmation_source",
                reason: "confirmed deletion requires a confirmation source description",
            });
        }
        Ok(Self::ConfirmedDeleted {
            confirmed_at,
            confirmation_source: src.to_owned(),
        })
    }

    pub fn unconfirmed_absence(
        last_seen_at: Timestamp,
        first_detected_missing_at: Option<Timestamp>,
        note: impl AsRef<str>,
    ) -> ReportResult<Self> {
        if let Some(missing) = first_detected_missing_at {
            if missing < last_seen_at {
                return Err(ReportError::InvalidInput {
                    entity: "DeletionObservation",
                    field: "first_detected_missing_at",
                    reason: "first_detected_missing_at cannot precede last_seen_at",
                });
            }
        }
        let n = note.as_ref().trim();
        let clean_note = if n.is_empty() {
            "Item not observed on re-check; absence does not prove deletion (could be privacy change, suspension, rename, or collection restriction)".to_owned()
        } else {
            n.to_owned()
        };
        Ok(Self::NotObservedAfterLastSeen {
            last_seen_at,
            first_detected_missing_at,
            note: clean_note,
        })
    }

    pub const fn is_confirmed_deletion(&self) -> bool {
        matches!(self, Self::ConfirmedDeleted { .. })
    }
}

/// Optional supplementary timestamp metadata attached to a finding/subject for timeline construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineObservationInput {
    pub subject_id: String,
    pub source_name: String,
    pub evidence_id: EvidenceId,
    pub data_origin: DataOrigin,
    pub collected_at: Timestamp,
    pub published_at: Option<SourceTimestamp>,
    pub confirmed_edited_at: Option<SourceTimestamp>,
    pub first_observed_at: Option<Timestamp>,
    pub last_observed_at: Option<Timestamp>,
    pub deletion_observation: Option<DeletionObservation>,
}

/// Deterministic timeline row serialized in investigation reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimelineEntry {
    pub sequence: usize,
    pub event_kind: &'static str,
    pub utc_timestamp: Option<String>,
    pub timezone_info: String,
    pub raw_original_timestamp: Option<String>,
    pub unavailable_reason: Option<String>,
    pub confirmed_deletion: bool,
    pub subject_id: String,
    pub source_name: String,
    pub evidence_id: String,
    pub origin_classification: &'static str,
    pub note: String,
}

#[derive(Debug, Clone)]
struct SortableTimelineItem {
    sort_ts: Option<Timestamp>,
    entry: TimelineEntry,
}

/// Builds deterministically sorted timeline entries from findings and explicit temporal observations.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimelineBuilder;

impl TimelineBuilder {
    pub fn build(
        findings: &[Finding],
        observations: &[TimelineObservationInput],
        redact_fn: impl Fn(&str) -> String,
    ) -> ReportResult<Vec<TimelineEntry>> {
        let mut items: Vec<SortableTimelineItem> = Vec::new();

        for f in findings {
            let subject_id = f.id().as_str().to_owned();
            let source_name = redact_fn(f.source().source_name());
            let evidence_id = f.evidence().evidence_id().as_str().to_owned();
            let origin_class = classification_label(f.classification());
            let collected_at = f.collection().collected_at();

            items.push(SortableTimelineItem {
                sort_ts: Some(collected_at),
                entry: TimelineEntry {
                    sequence: 0,
                    event_kind: "COLLECTED",
                    utc_timestamp: Some(collected_at.to_rfc3339()),
                    timezone_info: "UTC".to_owned(),
                    raw_original_timestamp: None,
                    unavailable_reason: None,
                    confirmed_deletion: false,
                    subject_id: subject_id.clone(),
                    source_name: source_name.clone(),
                    evidence_id: evidence_id.clone(),
                    origin_classification: origin_class,
                    note: format!("Finding recorded with status {}", f.status()),
                },
            });

            push_source_timestamp_item(
                &mut items,
                "SOURCE_ORIGINAL",
                f.collection().source_timestamp(),
                &subject_id,
                &source_name,
                &evidence_id,
                origin_class,
                "Original timestamp reported by source",
            );
        }

        for obs in observations {
            if obs.subject_id.trim().is_empty() {
                return Err(ReportError::InvalidInput {
                    entity: "TimelineObservationInput",
                    field: "subject_id",
                    reason: "subject_id cannot be empty",
                });
            }
            if let (Some(first), Some(last)) = (obs.first_observed_at, obs.last_observed_at) {
                if last < first {
                    return Err(ReportError::InvalidInput {
                        entity: "TimelineObservationInput",
                        field: "last_observed_at",
                        reason: "last_observed_at cannot precede first_observed_at",
                    });
                }
            }

            let subject_id = redact_fn(obs.subject_id.trim());
            let source_name = redact_fn(obs.source_name.trim());
            let evidence_id = obs.evidence_id.as_str().to_owned();
            let origin_class = classification_label(obs.data_origin.classification());

            if let Some(ref published) = obs.published_at {
                push_source_timestamp_item(
                    &mut items,
                    "PUBLISHED",
                    published,
                    &subject_id,
                    &source_name,
                    &evidence_id,
                    origin_class,
                    "Confirmed source publication timestamp",
                );
            }

            if let Some(ref edited) = obs.confirmed_edited_at {
                push_source_timestamp_item(
                    &mut items,
                    "EDITED_CONFIRMED",
                    edited,
                    &subject_id,
                    &source_name,
                    &evidence_id,
                    origin_class,
                    "Confirmed content edit timestamp",
                );
            }

            if let Some(first_obs) = obs.first_observed_at {
                items.push(SortableTimelineItem {
                    sort_ts: Some(first_obs),
                    entry: TimelineEntry {
                        sequence: 0,
                        event_kind: "FIRST_OBSERVED",
                        utc_timestamp: Some(first_obs.to_rfc3339()),
                        timezone_info: "UTC".to_owned(),
                        raw_original_timestamp: None,
                        unavailable_reason: None,
                        confirmed_deletion: false,
                        subject_id: subject_id.clone(),
                        source_name: source_name.clone(),
                        evidence_id: evidence_id.clone(),
                        origin_classification: origin_class,
                        note: "First recorded observation by ANVIKSHA".to_owned(),
                    },
                });
            }

            if let Some(last_obs) = obs.last_observed_at {
                items.push(SortableTimelineItem {
                    sort_ts: Some(last_obs),
                    entry: TimelineEntry {
                        sequence: 0,
                        event_kind: "LAST_OBSERVED",
                        utc_timestamp: Some(last_obs.to_rfc3339()),
                        timezone_info: "UTC".to_owned(),
                        raw_original_timestamp: None,
                        unavailable_reason: None,
                        confirmed_deletion: false,
                        subject_id: subject_id.clone(),
                        source_name: source_name.clone(),
                        evidence_id: evidence_id.clone(),
                        origin_classification: origin_class,
                        note: "Most recent observation (last_observed_at alone does not imply permanence or deletion)".to_owned(),
                    },
                });
            }

            items.push(SortableTimelineItem {
                sort_ts: Some(obs.collected_at),
                entry: TimelineEntry {
                    sequence: 0,
                    event_kind: "COLLECTED",
                    utc_timestamp: Some(obs.collected_at.to_rfc3339()),
                    timezone_info: "UTC".to_owned(),
                    raw_original_timestamp: None,
                    unavailable_reason: None,
                    confirmed_deletion: false,
                    subject_id: subject_id.clone(),
                    source_name: source_name.clone(),
                    evidence_id: evidence_id.clone(),
                    origin_classification: origin_class,
                    note: "Artifact collection timestamp".to_owned(),
                },
            });

            if let Some(ref deletion) = obs.deletion_observation {
                match deletion {
                    DeletionObservation::ConfirmedDeleted {
                        confirmed_at,
                        confirmation_source,
                    } => {
                        let safe_src = redact_fn(confirmation_source);
                        push_source_timestamp_item_with_deletion_flag(
                            &mut items,
                            "CONFIRMED_DELETION",
                            confirmed_at,
                            &subject_id,
                            &source_name,
                            &evidence_id,
                            origin_class,
                            &format!("Deletion confirmed by {safe_src}"),
                            true,
                        );
                    }
                    DeletionObservation::NotObservedAfterLastSeen {
                        last_seen_at,
                        first_detected_missing_at,
                        note,
                    } => {
                        let sort_ts = first_detected_missing_at.unwrap_or(*last_seen_at);
                        let missing_str = first_detected_missing_at
                            .map(|t| t.to_rfc3339())
                            .unwrap_or_else(|| "UNAVAILABLE".to_owned());
                        let safe_note = redact_fn(note);
                        items.push(SortableTimelineItem {
                            sort_ts: Some(sort_ts),
                            entry: TimelineEntry {
                                sequence: 0,
                                event_kind: "UNCONFIRMED_ABSENCE_POST_OBSERVATION",
                                utc_timestamp: first_detected_missing_at.map(|t| t.to_rfc3339()),
                                timezone_info: if first_detected_missing_at.is_some() {
                                    "UTC".to_owned()
                                } else {
                                    "UNAVAILABLE".to_owned()
                                },
                                raw_original_timestamp: None,
                                unavailable_reason: if first_detected_missing_at.is_none() {
                                    Some("first_detected_missing timestamp unavailable".to_owned())
                                } else {
                                    None
                                },
                                confirmed_deletion: false,
                                subject_id: subject_id.clone(),
                                source_name: source_name.clone(),
                                evidence_id: evidence_id.clone(),
                                origin_classification: origin_class,
                                note: format!(
                                    "last_seen_at={}, first_detected_missing={missing_str}; {safe_note} (NOT confirmed deletion)",
                                    last_seen_at.to_rfc3339()
                                ),
                            },
                        });
                    }
                }
            }
        }

        // Deterministic sort: chronological timestamp first, then unavailable timestamps last,
        // breaking ties by subject_id, event_kind, evidence_id, and note.
        items.sort_by(|a, b| match (a.sort_ts, b.sort_ts) {
            (Some(ta), Some(tb)) => ta
                .cmp(&tb)
                .then_with(|| a.entry.subject_id.cmp(&b.entry.subject_id))
                .then_with(|| a.entry.event_kind.cmp(b.entry.event_kind))
                .then_with(|| a.entry.evidence_id.cmp(&b.entry.evidence_id))
                .then_with(|| a.entry.note.cmp(&b.entry.note)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => a
                .entry
                .subject_id
                .cmp(&b.entry.subject_id)
                .then_with(|| a.entry.event_kind.cmp(b.entry.event_kind))
                .then_with(|| a.entry.evidence_id.cmp(&b.entry.evidence_id))
                .then_with(|| a.entry.note.cmp(&b.entry.note)),
        });

        let entries = items
            .into_iter()
            .enumerate()
            .map(|(idx, mut item)| {
                item.entry.sequence = idx + 1;
                item.entry
            })
            .collect();

        Ok(entries)
    }
}

#[allow(clippy::too_many_arguments)]
fn push_source_timestamp_item(
    items: &mut Vec<SortableTimelineItem>,
    kind: &'static str,
    src_ts: &SourceTimestamp,
    subject_id: &str,
    source_name: &str,
    evidence_id: &str,
    origin_class: &'static str,
    note: &str,
) {
    push_source_timestamp_item_with_deletion_flag(
        items,
        kind,
        src_ts,
        subject_id,
        source_name,
        evidence_id,
        origin_class,
        note,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_source_timestamp_item_with_deletion_flag(
    items: &mut Vec<SortableTimelineItem>,
    kind: &'static str,
    src_ts: &SourceTimestamp,
    subject_id: &str,
    source_name: &str,
    evidence_id: &str,
    origin_class: &'static str,
    note: &str,
    confirmed_deletion: bool,
) {
    match src_ts {
        SourceTimestamp::Available {
            timestamp,
            timezone,
            raw_original,
        } => items.push(SortableTimelineItem {
            sort_ts: Some(*timestamp),
            entry: TimelineEntry {
                sequence: 0,
                event_kind: kind,
                utc_timestamp: Some(timestamp.to_rfc3339()),
                timezone_info: format_timezone(timezone),
                raw_original_timestamp: raw_original.clone(),
                unavailable_reason: None,
                confirmed_deletion,
                subject_id: subject_id.to_owned(),
                source_name: source_name.to_owned(),
                evidence_id: evidence_id.to_owned(),
                origin_classification: origin_class,
                note: note.to_owned(),
            },
        }),
        SourceTimestamp::Unavailable { reason } => items.push(SortableTimelineItem {
            sort_ts: None,
            entry: TimelineEntry {
                sequence: 0,
                event_kind: if confirmed_deletion {
                    "CONFIRMED_DELETION"
                } else {
                    "SOURCE_TIMESTAMP_UNAVAILABLE"
                },
                utc_timestamp: None,
                timezone_info: "UNAVAILABLE".to_owned(),
                raw_original_timestamp: None,
                unavailable_reason: Some(format!("{reason:?}")),
                confirmed_deletion,
                subject_id: subject_id.to_owned(),
                source_name: source_name.to_owned(),
                evidence_id: evidence_id.to_owned(),
                origin_classification: origin_class,
                note: format!("{note} (original timestamp unavailable)"),
            },
        }),
    }
}

pub(crate) fn format_timezone(tz: &TimezoneInfo) -> String {
    match tz {
        TimezoneInfo::Utc => "UTC".to_owned(),
        TimezoneInfo::FixedOffsetMinutes(mins) => {
            let sign = if *mins >= 0 { '+' } else { '-' };
            let abs = mins.abs();
            format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
        }
        TimezoneInfo::Named(name) => name.clone(),
        TimezoneInfo::Unknown => "UNKNOWN".to_owned(),
    }
}

pub(crate) const fn classification_label(class: EvidenceClassification) -> &'static str {
    match class {
        EvidenceClassification::PublicOsint => "PUBLIC_OSINT",
        EvidenceClassification::AuthorizedPrivate => "AUTHORIZED_PRIVATE",
    }
}
