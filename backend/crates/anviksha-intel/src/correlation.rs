//! Conservative, explainable, evidence-backed identity correlation engine.
//!
//! Design principles:
//! - Same username does NOT prove same person.
//! - Same profile picture hash does NOT prove same person.
//! - Similar display names do NOT prove same person.
//! - Shared public infrastructure (domains/IPs) does NOT prove common ownership.
//! - Heuristic correlation scores are NOT statistically calibrated probabilities or legal proof.
//! - Conflicting evidence is always preserved and forces `CONFLICTING_EVIDENCE`.
//! - Entities are never automatically merged.

use std::collections::BTreeSet;

use anviksha_core::{
    CaseId, ConfidenceAssessment, ConfidenceLevel, DataOrigin, EvidenceClassification,
    EvidenceReference, SourceTimestamp, Timestamp, TimestampUnavailableReason,
};
use anviksha_security::{AccessContext, AuthorizationRequest, Permission, PolicyEngine};
use serde::Serialize;

use crate::entity::{EntityId, EntityValue, IntelEntity};
use crate::error::{IntelError, IntelResult};
use crate::relationship::{
    CorrelationClassification, IntelRelationship, RelationshipId, RelationshipSpec,
    RelationshipType,
};

/// Bounded heuristic index (`0..=100`). Explicitly NOT a calibrated statistical probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CorrelationScore(u8);

impl CorrelationScore {
    pub fn new(raw: u8) -> Self {
        Self(raw.min(100))
    }

    pub const fn value(&self) -> u8 {
        self.0
    }

    /// Always returns `false`: correlation scores are deterministic heuristics, not calibrated odds.
    pub const fn is_calibrated_probability(&self) -> bool {
        false
    }
}

/// Specific analytical signal observed while comparing two entities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorrelationSignal {
    pub kind: CorrelationSignalKind,
    pub weight: u8,
    pub redacted_rationale: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CorrelationSignalKind {
    SharedNormalizedUsername,
    SimilarDisplayName,
    ExactDisplayNameMatch,
    SharedAvatarHash,
    SharedPublicDomainReference,
    CorroboratedVerifiedEmail,
}

/// Explicit conflict discovered during entity comparison (never discarded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConflictIndicator {
    pub kind: ConflictKind,
    pub redacted_detail: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ConflictKind {
    DisjointVerifiedEmails,
}

/// Analytical correlation result comparing two distinct entities within a single case.
///
/// Explanations avoid printing raw emails, phone numbers, or sensitive handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationAssessment {
    pub case_id: CaseId,
    pub entity_a: EntityId,
    pub entity_b: EntityId,
    pub score: CorrelationScore,
    pub classification: CorrelationClassification,
    pub confidence: ConfidenceAssessment,
    pub signals: Vec<CorrelationSignal>,
    pub conflicts: Vec<ConflictIndicator>,
    pub supporting_evidence: Vec<EvidenceReference>,
    pub data_origins: Vec<DataOrigin>,
    pub explanation: String,
    pub suggested_relationship: Option<IntelRelationship>,
}

impl CorrelationAssessment {
    /// Returns `AuthorizedPrivate` if any contributing evidence originates outside public OSINT.
    pub fn evidence_classification(&self) -> EvidenceClassification {
        if self.data_origins.iter().any(|o| o.is_authorized_private()) {
            EvidenceClassification::AuthorizedPrivate
        } else {
            EvidenceClassification::PublicOsint
        }
    }

    /// Always returns `false`: entity correlation alone never verifies a real-world identity.
    pub const fn merges_entities(&self) -> bool {
        false
    }

    /// Always returns `false`: correlation assessments are analytical indicators, not legal proof.
    pub const fn claims_verified_identity(&self) -> bool {
        false
    }
}

/// Conservative correlation engine operating exclusively on validated, case-scoped entities.
#[derive(Debug, Default, Clone, Copy)]
pub struct CorrelationEngine;

impl CorrelationEngine {
    pub fn new() -> Self {
        Self
    }

    /// Evaluates pairwise correlations across a slice of entities belonging to `case_id`,
    /// enforcing `PolicyEngine` (`Permission::FindingView`) and strict case isolation.
    pub fn correlate_case(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        case_id: &CaseId,
        entities: &[IntelEntity],
        assessed_at: Timestamp,
    ) -> IntelResult<Vec<CorrelationAssessment>> {
        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::FindingView, case_id.clone()),
            )
            .map_err(IntelError::AuthorizationDenied)?;

        let mut seen_ids = BTreeSet::new();
        for entity in entities {
            if entity.case_id() != case_id {
                return Err(IntelError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: entity.case_id().as_str().to_owned(),
                });
            }
            if !seen_ids.insert(entity.id().clone()) {
                return Err(IntelError::DuplicateEntity {
                    entity_id: entity.id().as_str().to_owned(),
                });
            }
            if entity.evidence_refs().is_empty() {
                return Err(IntelError::MissingEvidence {
                    entity: "IntelEntity",
                    reason: "cannot correlate entity without supporting evidence",
                });
            }
        }

        let mut assessments = Vec::new();
        for i in 0..entities.len() {
            for j in (i + 1)..entities.len() {
                let assessment =
                    self.evaluate_pair(&entities[i], &entities[j], assessed_at, i, j)?;
                if !assessment.signals.is_empty() || !assessment.conflicts.is_empty() {
                    assessments.push(assessment);
                }
            }
        }

        Ok(assessments)
    }

    /// Conservatively compares two entities from the same case without merging them.
    pub fn evaluate_pair(
        &self,
        a: &IntelEntity,
        b: &IntelEntity,
        _assessed_at: Timestamp,
        seq_a: usize,
        seq_b: usize,
    ) -> IntelResult<CorrelationAssessment> {
        if a.case_id() != b.case_id() {
            return Err(IntelError::CrossCaseBoundaryViolation {
                expected_case: a.case_id().as_str().to_owned(),
                actual_case: b.case_id().as_str().to_owned(),
            });
        }
        if a.id() == b.id() {
            return Err(IntelError::InvalidInput {
                entity: "CorrelationAssessment",
                field: "entity_b",
                reason: "cannot correlate an entity with itself",
            });
        }
        if a.evidence_refs().is_empty() || b.evidence_refs().is_empty() {
            return Err(IntelError::MissingEvidence {
                entity: "CorrelationAssessment",
                reason: "both correlated entities must carry supporting evidence",
            });
        }

        let mut signals = Vec::new();
        let mut conflicts = Vec::new();

        match (a.value(), b.value()) {
            (
                EntityValue::SocialProfile {
                    username: user_a,
                    display_name: name_a,
                    verified_emails: emails_a,
                    avatar_sha256: avatar_a,
                    linked_domains: domains_a,
                    ..
                },
                EntityValue::SocialProfile {
                    username: user_b,
                    display_name: name_b,
                    verified_emails: emails_b,
                    avatar_sha256: avatar_b,
                    linked_domains: domains_b,
                    ..
                },
            ) => {
                if normalize_handle(user_a) == normalize_handle(user_b) {
                    signals.push(CorrelationSignal {
                        kind: CorrelationSignalKind::SharedNormalizedUsername,
                        weight: 25,
                        redacted_rationale:
                            "Both profiles share a normalized username; shared handles do not prove same person",
                    });
                }

                if let (Some(na), Some(nb)) = (name_a.as_deref(), name_b.as_deref()) {
                    if let Some((kind, weight, rationale)) = compare_display_names(na, nb) {
                        signals.push(CorrelationSignal {
                            kind,
                            weight,
                            redacted_rationale: rationale,
                        });
                    }
                }

                if let (Some(av_a), Some(av_b)) = (avatar_a.as_deref(), avatar_b.as_deref()) {
                    if av_a.eq_ignore_ascii_case(av_b) {
                        signals.push(CorrelationSignal {
                            kind: CorrelationSignalKind::SharedAvatarHash,
                            weight: 20,
                            redacted_rationale:
                                "Profiles share an identical avatar image digest; images can be copied and do not prove identity",
                        });
                    }
                }

                if shares_any_case_insensitive(domains_a, domains_b) {
                    signals.push(CorrelationSignal {
                        kind: CorrelationSignalKind::SharedPublicDomainReference,
                        weight: 10,
                        redacted_rationale:
                            "Profiles reference an overlapping public domain; shared infrastructure does not prove common ownership",
                    });
                }

                evaluate_verified_email_lists(
                    emails_a,
                    emails_b,
                    a,
                    b,
                    &mut signals,
                    &mut conflicts,
                );
            }
            (EntityValue::SocialProfile { username, .. }, EntityValue::Username { handle })
            | (EntityValue::Username { handle }, EntityValue::SocialProfile { username, .. }) => {
                if normalize_handle(username) == normalize_handle(handle) {
                    signals.push(CorrelationSignal {
                        kind: CorrelationSignalKind::SharedNormalizedUsername,
                        weight: 25,
                        redacted_rationale:
                            "Profile handle matches observed username entity; handle reuse alone is a weak indicator",
                    });
                }
            }
            (
                EntityValue::SocialProfile {
                    verified_emails, ..
                },
                EntityValue::Email { address },
            )
            | (
                EntityValue::Email { address },
                EntityValue::SocialProfile {
                    verified_emails, ..
                },
            ) => {
                let target_slice = std::slice::from_ref(address);
                evaluate_verified_email_lists(
                    verified_emails,
                    target_slice,
                    a,
                    b,
                    &mut signals,
                    &mut conflicts,
                );
            }
            (EntityValue::SocialProfile { linked_domains, .. }, EntityValue::Domain { fqdn })
            | (EntityValue::Domain { fqdn }, EntityValue::SocialProfile { linked_domains, .. }) => {
                if linked_domains.iter().any(|d| d.eq_ignore_ascii_case(fqdn)) {
                    signals.push(CorrelationSignal {
                        kind: CorrelationSignalKind::SharedPublicDomainReference,
                        weight: 10,
                        redacted_rationale:
                            "Profile links to domain entity; domain links alone are insufficient to establish ownership",
                    });
                }
            }
            _ => {}
        }

        let supporting_evidence = merge_evidence_refs(a.evidence_refs(), b.evidence_refs());
        let distinct_evidence_count = distinct_evidence_id_count(&supporting_evidence);
        let data_origins = merge_origins(a.data_origin(), b.data_origin());

        let raw_score: u16 = signals.iter().map(|s| u16::from(s.weight)).sum();
        let score = CorrelationScore::new(raw_score.min(100) as u8);
        let has_direct_signal = signals
            .iter()
            .any(|s| matches!(s.kind, CorrelationSignalKind::CorroboratedVerifiedEmail));

        let classification = classify_assessment(
            score,
            has_direct_signal,
            distinct_evidence_count,
            !conflicts.is_empty(),
        );

        let confidence = build_confidence(classification, distinct_evidence_count, &conflicts)?;
        let explanation = build_redacted_explanation(
            a.id(),
            b.id(),
            classification,
            score,
            &signals,
            &conflicts,
            distinct_evidence_count,
        );

        let suggested_relationship = if !signals.is_empty() || !conflicts.is_empty() {
            let rel_type = match (a.value(), b.value()) {
                (EntityValue::Username { .. }, EntityValue::SocialProfile { .. })
                | (EntityValue::SocialProfile { .. }, EntityValue::Username { .. }) => {
                    RelationshipType::UsernameObservedOnProfile
                }
                (EntityValue::Email { .. }, EntityValue::SocialProfile { .. })
                | (EntityValue::SocialProfile { .. }, EntityValue::Email { .. }) => {
                    RelationshipType::EmailObservedInEvidence
                }
                (EntityValue::Domain { .. }, EntityValue::SocialProfile { .. })
                | (EntityValue::SocialProfile { .. }, EntityValue::Domain { .. }) => {
                    RelationshipType::ProfileLinkedToDomain
                }
                _ => RelationshipType::ProfilesShareObservedAttribute,
            };

            let rel_id = RelationshipId::new(format!(
                "corr-{}-{}-{}",
                seq_a,
                seq_b,
                classification.as_str().to_ascii_lowercase()
            ))?;

            let observed_at = match (a.last_observed(), b.last_observed()) {
                (Some(ta), Some(tb)) => SourceTimestamp::available(
                    if ta >= tb { ta } else { tb },
                    anviksha_core::TimezoneInfo::Utc,
                    None,
                )
                .map_err(IntelError::DomainViolation)?,
                (Some(t), None) | (None, Some(t)) => {
                    SourceTimestamp::available(t, anviksha_core::TimezoneInfo::Utc, None)
                        .map_err(IntelError::DomainViolation)?
                }
                (None, None) => {
                    SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                }
            };

            Some(IntelRelationship::try_new(RelationshipSpec {
                id: rel_id,
                case_id: a.case_id().clone(),
                relationship_type: rel_type,
                source_entity_id: a.id().clone(),
                target_entity_id: b.id().clone(),
                evidence_refs: supporting_evidence.clone(),
                confidence: confidence.clone(),
                classification,
                observed_at,
                data_origins: data_origins.clone(),
                explanation: explanation.clone(),
            })?)
        } else {
            None
        };

        Ok(CorrelationAssessment {
            case_id: a.case_id().clone(),
            entity_a: a.id().clone(),
            entity_b: b.id().clone(),
            score,
            classification,
            confidence,
            signals,
            conflicts,
            supporting_evidence,
            data_origins,
            explanation,
            suggested_relationship,
        })
    }
}

fn evaluate_verified_email_lists(
    emails_a: &[String],
    emails_b: &[String],
    ent_a: &IntelEntity,
    ent_b: &IntelEntity,
    signals: &mut Vec<CorrelationSignal>,
    conflicts: &mut Vec<ConflictIndicator>,
) {
    if emails_a.is_empty() || emails_b.is_empty() {
        return;
    }

    if shares_any_case_insensitive(emails_a, emails_b) {
        let high_or_med = ent_a.confidence().level() >= ConfidenceLevel::Medium
            && ent_b.confidence().level() >= ConfidenceLevel::Medium;
        let weight = if high_or_med { 50 } else { 30 };
        signals.push(CorrelationSignal {
            kind: CorrelationSignalKind::CorroboratedVerifiedEmail,
            weight,
            redacted_rationale:
                "Entities share a corroborated verified email attribute backed by evidentiary records",
        });
    } else {
        conflicts.push(ConflictIndicator {
            kind: ConflictKind::DisjointVerifiedEmails,
            redacted_detail:
                "Entities carry mutually disjoint verified email addresses; conflict preserved",
        });
    }
}

fn classify_assessment(
    score: CorrelationScore,
    has_direct_signal: bool,
    distinct_evidence_count: usize,
    has_conflicts: bool,
) -> CorrelationClassification {
    if has_conflicts {
        return CorrelationClassification::ConflictingEvidence;
    }

    let val = score.value();
    if val >= 70 && has_direct_signal && distinct_evidence_count >= 2 {
        return CorrelationClassification::StrongEvidence;
    }
    if val >= 45 && has_direct_signal {
        return CorrelationClassification::ModerateEvidence;
    }
    if val >= 20 {
        // Indirect signals alone (e.g. username + avatar + similar name) never exceed WeakIndicator.
        return CorrelationClassification::WeakIndicator;
    }
    CorrelationClassification::InsufficientEvidence
}

fn build_confidence(
    classification: CorrelationClassification,
    distinct_evidence_count: usize,
    conflicts: &[ConflictIndicator],
) -> IntelResult<ConfidenceAssessment> {
    let (level, rationale) = match classification {
        CorrelationClassification::StrongEvidence => (
            ConfidenceLevel::High,
            format!(
                "Multiple corroborating signals across {distinct_evidence_count} distinct evidence records (analytical correlation only, not identity proof)"
            ),
        ),
        CorrelationClassification::ModerateEvidence => (
            ConfidenceLevel::Medium,
            format!(
                "Direct attribute indicator corroborated across {distinct_evidence_count} evidence record(s); requires additional verification"
            ),
        ),
        CorrelationClassification::WeakIndicator => (
            ConfidenceLevel::Low,
            "Indirect indicator(s) only (e.g. handle/avatar/name overlap); insufficient to infer common ownership".to_owned(),
        ),
        CorrelationClassification::InsufficientEvidence => (
            ConfidenceLevel::Low,
            "Minimal or infrastructure-only overlap; insufficient evidence for attribution".to_owned(),
        ),
        CorrelationClassification::ConflictingEvidence => (
            ConfidenceLevel::Low,
            format!(
                "{} conflicting evidentiary indicator(s) preserved; automatic merging prohibited",
                conflicts.len()
            ),
        ),
    };

    ConfidenceAssessment::new(level, rationale).map_err(IntelError::DomainViolation)
}

fn build_redacted_explanation(
    a: &EntityId,
    b: &EntityId,
    classification: CorrelationClassification,
    score: CorrelationScore,
    signals: &[CorrelationSignal],
    conflicts: &[ConflictIndicator],
    distinct_evidence_count: usize,
) -> String {
    let signal_summary = if signals.is_empty() {
        "none".to_owned()
    } else {
        signals
            .iter()
            .map(|s| format!("{:?}(+{})", s.kind, s.weight))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let conflict_summary = if conflicts.is_empty() {
        "none".to_owned()
    } else {
        conflicts
            .iter()
            .map(|c| format!("{:?}", c.kind))
            .collect::<Vec<_>>()
            .join(", ")
    };

    format!(
        "Analytical comparison between `{}` and `{}` classified as {} (heuristic index {}/100, non-probabilistic): signals=[{}], conflicts=[{}], supporting_evidence_artifacts={}. Does not merge entities or assert verified legal identity.",
        a,
        b,
        classification.as_str(),
        score.value(),
        signal_summary,
        conflict_summary,
        distinct_evidence_count
    )
}

fn normalize_handle(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_ascii_lowercase()
}

fn compare_display_names(a: &str, b: &str) -> Option<(CorrelationSignalKind, u8, &'static str)> {
    let na = normalize_words(a);
    let nb = normalize_words(b);
    if na.is_empty() || nb.is_empty() {
        return None;
    }
    if na == nb {
        return Some((
            CorrelationSignalKind::ExactDisplayNameMatch,
            15,
            "Normalized display names match; shared names commonly occur across unrelated individuals",
        ));
    }
    let set_a: BTreeSet<&str> = na.iter().map(String::as_str).collect();
    let set_b: BTreeSet<&str> = nb.iter().map(String::as_str).collect();
    let overlap = set_a.intersection(&set_b).count();
    if overlap > 0 {
        return Some((
            CorrelationSignalKind::SimilarDisplayName,
            10,
            "Display names share overlapping tokens; similar names do not prove same person",
        ));
    }
    None
}

fn normalize_words(raw: &str) -> Vec<String> {
    raw.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn shares_any_case_insensitive(a: &[String], b: &[String]) -> bool {
    a.iter()
        .any(|va| b.iter().any(|vb| va.eq_ignore_ascii_case(vb)))
}

fn merge_evidence_refs(a: &[EvidenceReference], b: &[EvidenceReference]) -> Vec<EvidenceReference> {
    let mut merged = Vec::with_capacity(a.len() + b.len());
    for item in a.iter().chain(b.iter()) {
        if !merged
            .iter()
            .any(|existing: &EvidenceReference| existing.evidence_id() == item.evidence_id())
        {
            merged.push(item.clone());
        }
    }
    merged
}

fn distinct_evidence_id_count(refs: &[EvidenceReference]) -> usize {
    let mut ids = BTreeSet::new();
    for r in refs {
        ids.insert(r.evidence_id().as_str());
    }
    ids.len()
}

fn merge_origins(a: DataOrigin, b: DataOrigin) -> Vec<DataOrigin> {
    if a == b {
        vec![a]
    } else {
        vec![a, b]
    }
}
