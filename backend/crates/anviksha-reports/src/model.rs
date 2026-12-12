//! Report domain model, privacy/redaction controls, RBAC authorization, and builder.

use std::collections::BTreeMap;
use std::fmt;

use anviksha_core::{
    CaseIdentity, DataOrigin, EvidenceCaptureState, EvidenceClassification, Finding,
    FindingPayload, FindingStatus, InvestigationIdentity, InvestigatorId, SourceTimestamp,
    Timestamp,
};
use anviksha_engine::{ConnectorExecutionReport, ConnectorRunState};
use anviksha_intel::IntelRelationship;
use anviksha_security::{AccessContext, AuthorizationRequest, Permission, PolicyEngine};
use serde::Serialize;

use crate::error::{ReportError, ReportResult};
use crate::timeline::{
    classification_label, format_timezone, TimelineBuilder, TimelineEntry, TimelineObservationInput,
};

pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";
pub const INTEGRITY_DISCLAIMER: &str = "SHA-256 digest covers exported report bytes for integrity detection only; this report is not digitally signed and does not prove external authenticity.";

const MAX_ID_LEN: usize = 128;

/// Strongly typed identifier for a generated investigation report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ReportId(String);

impl ReportId {
    pub fn new(raw: impl AsRef<str>) -> ReportResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(ReportError::InvalidInput {
                entity: "ReportId",
                field: "id",
                reason: "report ID cannot be empty or whitespace",
            });
        }
        if trimmed.len() > MAX_ID_LEN {
            return Err(ReportError::InvalidInput {
                entity: "ReportId",
                field: "id",
                reason: "report ID exceeds 128 bytes",
            });
        }
        if trimmed.contains("..") {
            return Err(ReportError::InvalidInput {
                entity: "ReportId",
                field: "id",
                reason: "report ID cannot contain path traversal sequences",
            });
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(ReportError::InvalidInput {
                entity: "ReportId",
                field: "id",
                reason: "report ID may contain only ASCII letters, digits, '-', '_', '.', ':'",
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Completeness classification for the generated investigation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ReportStatus {
    Draft,
    Finalized,
    CompletedWithGaps,
}

impl ReportStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Finalized => "FINALIZED",
            Self::CompletedWithGaps => "COMPLETED_WITH_GAPS",
        }
    }
}

/// Privacy & redaction level applied when rendering findings and evidence summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum RedactionPolicy {
    /// Masks sensitive credential/API patterns and PII emails/phones across narrative text;
    /// AuthorizedPrivate finding summaries require `Permission::EvidenceView`.
    Standard,
    /// Masks secrets and PII plus redacts `AuthorizedPrivate` narrative payloads while
    /// preserving provenance, classifications, limitations, and evidence IDs.
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportMetadata {
    pub schema_version: String,
    pub report_id: String,
    pub case_id: String,
    pub investigation_id: String,
    pub generated_at: String,
    pub report_version: u32,
    pub investigator_id: String,
    pub investigator_username: String,
    pub status: String,
    pub redaction_policy: String,
    pub contains_public_osint: bool,
    pub contains_authorized_private: bool,
    pub integrity_notice: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseSummary {
    pub case_id: String,
    pub case_code: String,
    pub title: String,
    pub status: String,
    pub lead_investigator_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvestigationSummary {
    pub investigation_id: String,
    pub mode: String,
    pub status: String,
    pub initiated_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportedFinding {
    pub finding_id: String,
    pub finding_type: String,
    pub status: &'static str,
    pub severity: &'static str,
    pub source_id: String,
    pub source_name: String,
    pub source_locator: String,
    pub collected_at: String,
    pub source_timestamp_utc: Option<String>,
    pub source_timestamp_timezone: Option<String>,
    pub source_timestamp_raw: Option<String>,
    pub source_timestamp_unavailable_reason: Option<String>,
    pub data_origin: &'static str,
    pub origin_classification: &'static str,
    pub confidence_level: &'static str,
    pub confidence_rationale: String,
    pub evidence_id: String,
    pub evidence_sha256: Option<String>,
    pub summary_or_status_detail: String,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceManifestEntry {
    pub evidence_id: String,
    pub capture_status: &'static str,
    pub sha256: Option<String>,
    pub byte_len: Option<u64>,
    pub media_type: Option<String>,
    pub no_payload_reason: Option<String>,
    pub origin_classification: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportedRelationship {
    pub relationship_id: String,
    pub relationship_type: &'static str,
    pub source_entity_id: String,
    pub target_entity_id: String,
    pub classification: &'static str,
    pub confidence_level: &'static str,
    pub origin_classification: &'static str,
    pub evidence_ids: Vec<String>,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportedConnectorSummary {
    pub connector_id: String,
    pub status_at_dispatch: &'static str,
    pub run_state: &'static str,
    pub result_count: Option<usize>,
    pub note: Option<String>,
}

/// Complete structured investigation report containing metadata, summaries, findings,
/// evidence manifest, relationships, deterministic timeline, and explicit collection gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvestigationReport {
    pub metadata: ReportMetadata,
    pub case_summary: CaseSummary,
    pub investigation_summary: InvestigationSummary,
    pub findings: Vec<ReportedFinding>,
    pub evidence_manifest: Vec<EvidenceManifestEntry>,
    pub relationships: Vec<ReportedRelationship>,
    pub timeline: Vec<TimelineEntry>,
    pub connector_summaries: Vec<ReportedConnectorSummary>,
    pub limitations_and_gaps: Vec<String>,
}

/// Inputs passed to [`ReportBuilder::build`] to construct an authorized report.
#[derive(Debug, Clone)]
pub struct ReportBuildRequest<'a> {
    pub report_id: ReportId,
    pub report_version: u32,
    pub generated_at: Timestamp,
    pub requested_status: ReportStatus,
    pub redaction_policy: RedactionPolicy,
    pub case: &'a CaseIdentity,
    pub investigation: &'a InvestigationIdentity,
    pub findings: &'a [Finding],
    pub relationships: &'a [IntelRelationship],
    pub connector_reports: &'a [ConnectorExecutionReport],
    pub skipped_connectors: &'a [(
        anviksha_core::SourceId,
        anviksha_connectors::ConnectorStatus,
    )],
    pub timeline_observations: &'a [TimelineObservationInput],
    pub investigator_notes: &'a [String],
}

/// Constructs validated, authorized, privacy-redacted [`InvestigationReport`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReportBuilder;

impl ReportBuilder {
    pub fn build(
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        req: ReportBuildRequest<'_>,
    ) -> ReportResult<InvestigationReport> {
        if req.report_version == 0 {
            return Err(ReportError::InvalidInput {
                entity: "ReportBuildRequest",
                field: "report_version",
                reason: "report_version must be >= 1",
            });
        }

        let case_id = req.case.id().clone();

        // Enforce case isolation and minimum required view permissions.
        for perm in [
            Permission::CaseView,
            Permission::InvestigationView,
            Permission::FindingView,
            Permission::ReportView,
        ] {
            policy
                .enforce(
                    access_ctx,
                    &AuthorizationRequest::for_case(perm, case_id.clone()),
                )
                .map_err(ReportError::AuthorizationDenied)?;
        }

        let actor = access_ctx
            .ok_or(ReportError::AuthorizationDenied(
                anviksha_security::SecurityError::MissingAccessContext,
            ))?
            .actor();
        let investigator_id: InvestigatorId = actor.id().clone();
        let investigator_username = actor.username().to_owned();

        // Check whether actor may inspect unmasked AuthorizedPrivate summaries.
        let has_evidence_view = policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::EvidenceView, case_id.clone()),
            )
            .is_ok();

        if req.investigation.case_id() != &case_id {
            return Err(ReportError::CrossCaseBoundaryViolation {
                expected_case: case_id.as_str().to_owned(),
                actual_case: req.investigation.case_id().as_str().to_owned(),
            });
        }

        for f in req.findings {
            if f.case_id() != &case_id {
                return Err(ReportError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: f.case_id().as_str().to_owned(),
                });
            }
            if f.collection().investigation_id() != req.investigation.id() {
                return Err(ReportError::InvalidInput {
                    entity: "Finding",
                    field: "collection.investigation_id",
                    reason: "finding does not belong to target investigation",
                });
            }
        }

        for r in req.relationships {
            if r.case_id() != &case_id {
                return Err(ReportError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: r.case_id().as_str().to_owned(),
                });
            }
        }

        let mut contains_public_osint = false;
        let mut contains_authorized_private = false;
        let mut any_gaps_or_restrictions = matches!(
            req.investigation.status(),
            anviksha_core::InvestigationStatus::CompletedWithRestrictions
                | anviksha_core::InvestigationStatus::Failed
                | anviksha_core::InvestigationStatus::Cancelled
        ) || !req.skipped_connectors.is_empty();

        let mut limitations_and_gaps = Vec::new();
        let mut manifest_map: BTreeMap<String, EvidenceManifestEntry> = BTreeMap::new();
        let mut redacted_private_finding_count = 0usize;

        // Sort findings deterministically by FindingId.
        let mut sorted_findings: Vec<&Finding> = req.findings.iter().collect();
        sorted_findings.sort_by(|a, b| a.id().cmp(b.id()));

        let mut reported_findings = Vec::with_capacity(sorted_findings.len());
        for f in sorted_findings {
            let is_private = f.is_authorized_private();
            if is_private {
                contains_authorized_private = true;
            } else {
                contains_public_osint = true;
            }

            if matches!(
                f.status(),
                FindingStatus::NotFound | FindingStatus::Restricted | FindingStatus::Unavailable
            ) {
                any_gaps_or_restrictions = true;
            }

            let origin_class = classification_label(f.classification());
            let (utc_ts, tz_str, raw_ts, unavail_reason) =
                extract_source_timestamp(f.collection().source_timestamp());

            let redact_private_details = is_private
                && (req.redaction_policy == RedactionPolicy::Strict || !has_evidence_view);
            if redact_private_details {
                redacted_private_finding_count += 1;
            }

            let raw_detail = match f.payload() {
                FindingPayload::Present { summary, .. } => {
                    if redact_private_details {
                        "[REDACTED: Authorized private finding detail suppressed under privacy policy; provenance and evidence manifest preserved]"
                            .to_owned()
                    } else {
                        redact_sensitive_text(summary)
                    }
                }
                FindingPayload::Absent { .. } => {
                    "Queried source returned NOT_FOUND; absence does not prove non-existence"
                        .to_owned()
                }
                FindingPayload::Restricted {
                    reason,
                    required_authorization,
                } => {
                    let req_auth = required_authorization
                        .as_deref()
                        .map(redact_sensitive_text)
                        .unwrap_or_else(|| "none specified".to_owned());
                    format!(
                        "Access restricted ({}); required_authorization={req_auth}",
                        redact_sensitive_text(reason)
                    )
                }
                FindingPayload::Unavailable { reason } => {
                    format!("Source unavailable ({})", redact_sensitive_text(reason))
                }
            };

            let explanation = match f.status() {
                FindingStatus::Verified => format!(
                    "VERIFIED against {} ({origin_class}); {}",
                    redact_sensitive_text(f.source().source_name()),
                    redact_sensitive_text(f.confidence().rationale())
                ),
                FindingStatus::Observed => format!(
                    "OBSERVED from {} ({origin_class}); {}",
                    redact_sensitive_text(f.source().source_name()),
                    redact_sensitive_text(f.confidence().rationale())
                ),
                FindingStatus::NotFound => format!(
                    "NOT_FOUND in {} ({origin_class}); this reflects a clean query with no match and does NOT prove non-existence",
                    redact_sensitive_text(f.source().source_name())
                ),
                FindingStatus::Restricted => format!(
                    "RESTRICTED by {} ({origin_class}); collection blocked by access boundary or privacy gate",
                    redact_sensitive_text(f.source().source_name())
                ),
                FindingStatus::Unavailable => format!(
                    "UNAVAILABLE from {} ({origin_class}); collection could not complete",
                    redact_sensitive_text(f.source().source_name())
                ),
            };

            let locator_str = if redact_private_details {
                format!(
                    "[REDACTED: {} locator suppressed]",
                    data_origin_label(f.source().data_origin())
                )
            } else {
                redact_sensitive_text(f.source().locator().as_str())
            };

            let ev = f.evidence();
            let ev_id_str = ev.evidence_id().as_str().to_owned();
            let ev_sha = ev.sha256().map(|d| d.as_str().to_owned());
            register_evidence_in_manifest(&mut manifest_map, ev, origin_class);

            reported_findings.push(ReportedFinding {
                finding_id: f.id().as_str().to_owned(),
                finding_type: format!("{:?}", f.finding_type()),
                status: f.status().as_str(),
                severity: f.severity().as_str(),
                source_id: f.source().source_id().as_str().to_owned(),
                source_name: redact_sensitive_text(f.source().source_name()),
                source_locator: locator_str,
                collected_at: f.collection().collected_at().to_rfc3339(),
                source_timestamp_utc: utc_ts,
                source_timestamp_timezone: tz_str,
                source_timestamp_raw: raw_ts,
                source_timestamp_unavailable_reason: unavail_reason,
                data_origin: data_origin_label(f.source().data_origin()),
                origin_classification: origin_class,
                confidence_level: f.confidence().level().as_str(),
                confidence_rationale: redact_sensitive_text(f.confidence().rationale()),
                evidence_id: ev_id_str,
                evidence_sha256: ev_sha,
                summary_or_status_detail: raw_detail,
                explanation,
            });
        }

        // Sort relationships deterministically by RelationshipId.
        let mut sorted_rels: Vec<&IntelRelationship> = req.relationships.iter().collect();
        sorted_rels.sort_by(|a, b| a.id().cmp(b.id()));

        let mut reported_rels = Vec::with_capacity(sorted_rels.len());
        for rel in sorted_rels {
            let class = rel.evidence_classification();
            let origin_class = classification_label(class);
            if matches!(class, EvidenceClassification::AuthorizedPrivate) {
                contains_authorized_private = true;
            } else {
                contains_public_osint = true;
            }
            for ev in rel.evidence_refs() {
                register_evidence_in_manifest(&mut manifest_map, ev, origin_class);
            }
            reported_rels.push(ReportedRelationship {
                relationship_id: rel.id().as_str().to_owned(),
                relationship_type: rel.relationship_type().as_str(),
                source_entity_id: rel.source_entity_id().as_str().to_owned(),
                target_entity_id: rel.target_entity_id().as_str().to_owned(),
                classification: rel.classification().as_str(),
                confidence_level: rel.confidence().level().as_str(),
                origin_classification: origin_class,
                evidence_ids: rel
                    .evidence_refs()
                    .iter()
                    .map(|e| e.evidence_id().as_str().to_owned())
                    .collect(),
                explanation: redact_sensitive_text(rel.explanation()),
            });
        }

        // Connector summaries sorted deterministically by connector_id.
        let mut connector_summaries = Vec::new();
        for c in req.connector_reports {
            let (run_state, result_count, note) = match &c.state {
                ConnectorRunState::Succeeded { result_count } => {
                    ("SUCCEEDED", Some(*result_count), None)
                }
                ConnectorRunState::Failed { error } => {
                    any_gaps_or_restrictions = true;
                    ("FAILED", None, Some(redact_sensitive_text(error)))
                }
                ConnectorRunState::TimedOut => {
                    any_gaps_or_restrictions = true;
                    (
                        "TIMED_OUT",
                        None,
                        Some("Connector exceeded timeout limit".to_owned()),
                    )
                }
                ConnectorRunState::Cancelled => {
                    any_gaps_or_restrictions = true;
                    ("CANCELLED", None, Some("Execution cancelled".to_owned()))
                }
            };
            connector_summaries.push(ReportedConnectorSummary {
                connector_id: c.connector_id.as_str().to_owned(),
                status_at_dispatch: c.status_at_dispatch.as_str(),
                run_state,
                result_count,
                note,
            });
        }
        for (cid, status) in req.skipped_connectors {
            connector_summaries.push(ReportedConnectorSummary {
                connector_id: cid.as_str().to_owned(),
                status_at_dispatch: status.as_str(),
                run_state: "SKIPPED",
                result_count: None,
                note: Some(format!(
                    "Skipped before dispatch due to connector status {}",
                    status.as_str()
                )),
            });
            limitations_and_gaps.push(format!(
                "Connector `{}` was skipped ({}).",
                cid.as_str(),
                status.as_str()
            ));
        }
        connector_summaries.sort_by(|a, b| {
            a.connector_id
                .cmp(&b.connector_id)
                .then_with(|| a.run_state.cmp(b.run_state))
        });

        let timeline = TimelineBuilder::build(
            req.findings,
            req.timeline_observations,
            redact_sensitive_text,
        )?;

        if redacted_private_finding_count > 0 {
            limitations_and_gaps.push(format!(
                "{redacted_private_finding_count} authorized-private finding summary/locator field(s) were redacted under policy while preserving collection limitations, status, and evidence IDs."
            ));
        }
        for note in req.investigator_notes {
            let trimmed = note.trim();
            if !trimmed.is_empty() {
                limitations_and_gaps.push(redact_sensitive_text(trimmed));
            }
        }
        if any_gaps_or_restrictions && limitations_and_gaps.is_empty() {
            limitations_and_gaps.push(
                "One or more findings or connectors encountered NOT_FOUND, RESTRICTED, UNAVAILABLE, or failure states; absence of data does not prove non-existence."
                    .to_owned(),
            );
        }

        let effective_status = if any_gaps_or_restrictions
            && matches!(req.requested_status, ReportStatus::Finalized)
        {
            ReportStatus::CompletedWithGaps
        } else {
            req.requested_status
        };

        Ok(InvestigationReport {
            metadata: ReportMetadata {
                schema_version: REPORT_SCHEMA_VERSION.to_owned(),
                report_id: req.report_id.as_str().to_owned(),
                case_id: case_id.as_str().to_owned(),
                investigation_id: req.investigation.id().as_str().to_owned(),
                generated_at: req.generated_at.to_rfc3339(),
                report_version: req.report_version,
                investigator_id: investigator_id.as_str().to_owned(),
                investigator_username,
                status: effective_status.as_str().to_owned(),
                redaction_policy: match req.redaction_policy {
                    RedactionPolicy::Standard => "STANDARD".to_owned(),
                    RedactionPolicy::Strict => "STRICT".to_owned(),
                },
                contains_public_osint,
                contains_authorized_private,
                integrity_notice: INTEGRITY_DISCLAIMER,
            },
            case_summary: CaseSummary {
                case_id: req.case.id().as_str().to_owned(),
                case_code: req.case.case_code().to_owned(),
                title: redact_sensitive_text(req.case.title()),
                status: req.case.status().as_str().to_owned(),
                lead_investigator_id: req.case.lead_investigator().as_str().to_owned(),
                created_at: req.case.created_at().to_rfc3339(),
            },
            investigation_summary: InvestigationSummary {
                investigation_id: req.investigation.id().as_str().to_owned(),
                mode: req.investigation.mode().as_str().to_owned(),
                status: req.investigation.status().as_str().to_owned(),
                initiated_by: req.investigation.initiated_by().as_str().to_owned(),
                created_at: req.investigation.created_at().to_rfc3339(),
            },
            findings: reported_findings,
            evidence_manifest: manifest_map.into_values().collect(),
            relationships: reported_rels,
            timeline,
            connector_summaries,
            limitations_and_gaps,
        })
    }
}

fn register_evidence_in_manifest(
    manifest: &mut BTreeMap<String, EvidenceManifestEntry>,
    ev: &anviksha_core::EvidenceReference,
    origin_class: &'static str,
) {
    let key = ev.evidence_id().as_str().to_owned();
    let new_entry = match ev.capture_state() {
        EvidenceCaptureState::Captured {
            sha256,
            byte_len,
            media_type,
        } => EvidenceManifestEntry {
            evidence_id: key.clone(),
            capture_status: "CAPTURED",
            sha256: Some(sha256.as_str().to_owned()),
            byte_len: Some(*byte_len),
            media_type: media_type.clone(),
            no_payload_reason: None,
            origin_classification: origin_class,
        },
        EvidenceCaptureState::NoPayloadCaptured { reason } => EvidenceManifestEntry {
            evidence_id: key.clone(),
            capture_status: "NO_PAYLOAD_CAPTURED",
            sha256: None,
            byte_len: None,
            media_type: None,
            no_payload_reason: Some(redact_sensitive_text(reason)),
            origin_classification: origin_class,
        },
    };

    manifest
        .entry(key)
        .and_modify(|existing| {
            // Preserve AuthorizedPrivate if both public and private findings reference the same artifact.
            if origin_class == "AUTHORIZED_PRIVATE" {
                existing.origin_classification = "AUTHORIZED_PRIVATE";
            }
        })
        .or_insert(new_entry);
}

fn extract_source_timestamp(
    ts: &SourceTimestamp,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    match ts {
        SourceTimestamp::Available {
            timestamp,
            timezone,
            raw_original,
        } => (
            Some(timestamp.to_rfc3339()),
            Some(format_timezone(timezone)),
            raw_original.clone(),
            None,
        ),
        SourceTimestamp::Unavailable { reason } => (None, None, None, Some(format!("{reason:?}"))),
    }
}

const fn data_origin_label(origin: DataOrigin) -> &'static str {
    match origin {
        DataOrigin::PublicWeb => "PUBLIC_WEB",
        DataOrigin::PublicRegistry => "PUBLIC_REGISTRY",
        DataOrigin::AuthorizedApi => "AUTHORIZED_API",
        DataOrigin::AccountOwnerExport => "ACCOUNT_OWNER_EXPORT",
        DataOrigin::LegalSubmission => "LEGAL_SUBMISSION",
    }
}

/// Conservatively masks secret-like tokens, credentials, email addresses, and phone numbers
/// without deleting structural text or limitation statements.
pub fn redact_sensitive_text(raw: &str) -> String {
    let mut words = Vec::new();
    let mut redact_next_bearer = false;
    for token in raw.split(' ') {
        if redact_next_bearer && !token.trim().is_empty() {
            words.push("[REDACTED-TOKEN]".to_owned());
            redact_next_bearer = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "bearer:" {
            words.push(token.to_owned());
            redact_next_bearer = true;
            continue;
        }
        redact_next_bearer = false;
        words.push(redact_token(token));
    }
    words.join(" ")
}

fn redact_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();

    // Mask key=value credential pairs and Bearer tokens.
    for prefix in [
        "bearer",
        "token=",
        "api_key=",
        "apikey=",
        "password=",
        "secret=",
        "authorization=",
    ] {
        if lower == "bearer" {
            return "Bearer".to_owned();
        }
        if lower.starts_with(prefix) && prefix.ends_with('=') {
            return format!("{prefix}[REDACTED]");
        }
    }

    let trimmed =
        token.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '(' | '"' | '\''));
    if trimmed.starts_with("ghp_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("AIza")
    {
        return "[REDACTED-TOKEN]".to_owned();
    }

    // Mask email-like tokens (`local@domain.tld`) while preserving regular URLs/handles.
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !local.is_empty()
            && !local.contains('/')
            && !local.contains(':')
            && domain.contains('.')
            && !domain.contains('/')
        {
            return "[REDACTED-EMAIL]".to_owned();
        }
    }

    // Mask standalone phone-like strings (`+` prefix or >= 10 digits with separators).
    let digits = trimmed.bytes().filter(|b| b.is_ascii_digit()).count();
    let only_phone_chars = !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'(' | b')'));
    if only_phone_chars && ((trimmed.starts_with('+') && digits >= 7) || digits >= 10) {
        return "[REDACTED-PHONE]".to_owned();
    }

    token.to_owned()
}
