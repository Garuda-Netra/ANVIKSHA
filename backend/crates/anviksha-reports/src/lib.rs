//! # `anviksha-reports` — Evidence-Backed Investigation Reporting Foundation
//!
//! Builds deterministic, case-isolated, privacy-redacted investigation reports and exports
//! them to versioned **JSON**, RFC 4180 **CSV**, and CSP-hardened escaped **HTML** with
//! SHA-256 byte integrity digests.
//!
//! ## Key Guarantees
//!
//! - **Epistemic Preservation:** Preserves `VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`,
//!   and `UNAVAILABLE` statuses verbatim. `NOT_FOUND` and `last_seen_at` are never treated as
//!   proof of non-existence or confirmed deletion.
//! - **Deterministic Timeline:** Preserves UTC timestamps, source timezones, raw original
//!   strings, and explicit unavailable reasons without estimating missing values.
//! - **Privacy & RBAC:** Enforces `anviksha_security::PolicyEngine` (`CaseView`,
//!   `InvestigationView`, `FindingView`, `ReportView`, and `ReportExport` + case membership)
//!   and redacts credential/PII patterns without stripping collection limitations.
//! - **Integrity Scope:** SHA-256 detects post-export byte corruption or tampering only; it is
//!   **not** a digital signature and does not assert external legal authenticity.

pub mod error;
pub mod export;
pub mod model;
pub mod timeline;

pub use error::{ReportError, ReportResult};
pub use export::{
    compute_bytes_sha256, escape_csv_field, escape_html, verify_raw_bytes_digest,
    verify_report_digest, ReportArtifact, ReportExporter, ReportFormat,
};
pub use model::{
    redact_sensitive_text, CaseSummary, EvidenceManifestEntry, InvestigationReport,
    InvestigationSummary, RedactionPolicy, RelationshipReviewBreakdown, ReportBuildRequest,
    ReportBuilder, ReportId, ReportMetadata, ReportStatus, ReportedConflictSummary,
    ReportedConnectorSummary, ReportedEntitySummary, ReportedFinding, ReportedRelationship,
    ReportedUnifiedTimelineEntry, INTEGRITY_DISCLAIMER, REPORT_SCHEMA_VERSION,
};
pub use timeline::{DeletionObservation, TimelineBuilder, TimelineEntry, TimelineObservationInput};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-reports`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_connectors::crate_descriptor();
    let _ = anviksha_engine::crate_descriptor();
    let _ = anviksha_evidence::crate_descriptor();
    let _ = anviksha_intel::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_storage::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-reports",
        purpose: "JSON, CSV, and escaped HTML evidence-backed report exporters",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use anviksha_config::AppEnvironment;
    use anviksha_connectors::ConnectorStatus;
    use anviksha_core::{
        CaseId, CaseIdentity, CaseStatus, CollectionMetadata, ConfidenceAssessment,
        ConfidenceLevel, DataOrigin, EvidenceId, EvidenceReference, Finding, FindingId,
        FindingPayload, FindingSpec, FindingStatus, FindingType, InvestigationId,
        InvestigationIdentity, InvestigationMode, InvestigationStatus, InvestigatorId,
        InvestigatorIdentity, InvestigatorRole, SeverityLevel, Sha256Digest, SourceId,
        SourceLocator, SourceReference, SourceTimestamp, Timestamp, TimestampUnavailableReason,
        TimezoneInfo,
    };
    use anviksha_engine::{ConnectorExecutionReport, ConnectorRunState};
    use anviksha_intel::{
        CorrelationClassification, EntityId, IntelRelationship, RelationshipId, RelationshipSpec,
        RelationshipType,
    };
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };

    use super::*;

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc ts")
    }

    fn sha(ch: char) -> Sha256Digest {
        let hex: String = std::iter::repeat_n(ch, 64).collect();
        Sha256Digest::parse(&hex).expect("valid sha256")
    }

    fn policy() -> PolicyEngine {
        PolicyEngine::new(AppEnvironment::Production)
    }

    fn access_ctx(role: InvestigatorRole, cases: &[&str]) -> AccessContext {
        let inv = InvestigatorIdentity::new(
            InvestigatorId::new("inv-rep-1").expect("inv id"),
            "report_officer",
            None,
            role,
            true,
        )
        .expect("identity");
        let case_ids: Vec<CaseId> = cases
            .iter()
            .map(|c| CaseId::new(c).expect("case id"))
            .collect();
        AccessContext::new(
            AuthenticatedActor::from_identity(inv),
            AuthenticationOutcome::Authenticated,
            case_ids,
            RequestOrigin::Api,
            ts("2026-12-12T10:00:00Z"),
        )
    }

    fn case_identity(id: &str, title: &str) -> CaseIdentity {
        CaseIdentity::new(
            CaseId::new(id).expect("case id"),
            "CASE-2026-01",
            title,
            InvestigatorId::new("inv-rep-1").expect("inv"),
            CaseStatus::Active,
            ts("2026-12-01T00:00:00Z"),
        )
        .expect("case identity")
    }

    fn investigation_identity(
        case_id: &str,
        inv_id: &str,
        status: InvestigationStatus,
    ) -> InvestigationIdentity {
        let mut inv = InvestigationIdentity::new(
            InvestigationId::new(inv_id).expect("inv id"),
            CaseId::new(case_id).expect("case id"),
            InvestigationMode::DeepSearch,
            InvestigatorId::new("inv-rep-1").expect("inv"),
            ts("2026-12-12T08:00:00Z"),
        );
        if matches!(
            status,
            InvestigationStatus::Running
                | InvestigationStatus::Completed
                | InvestigationStatus::CompletedWithRestrictions
                | InvestigationStatus::Failed
                | InvestigationStatus::Cancelled
        ) {
            inv.transition_status(InvestigationStatus::Running)
                .expect("running");
        }
        if !matches!(
            status,
            InvestigationStatus::Pending | InvestigationStatus::Running
        ) {
            inv.transition_status(status).expect("terminal");
        }
        inv
    }

    fn sample_finding(
        id: &str,
        case_id: &str,
        job_id: &str,
        status: FindingStatus,
        origin: DataOrigin,
        summary_or_reason: &str,
        source_ts: SourceTimestamp,
        ev_id: &str,
        sha_ch: Option<char>,
    ) -> Finding {
        let evidence = match sha_ch {
            Some(ch) => EvidenceReference::captured(
                EvidenceId::new(ev_id).expect("ev id"),
                sha(ch),
                256,
                Some("application/json"),
                None,
            )
            .expect("captured ev"),
            None => EvidenceReference::no_payload(
                EvidenceId::new(ev_id).expect("ev id"),
                summary_or_reason,
            )
            .expect("no payload ev"),
        };

        let payload = match status {
            FindingStatus::Verified | FindingStatus::Observed => FindingPayload::Present {
                summary: summary_or_reason.to_owned(),
                attributes: vec![],
            },
            FindingStatus::NotFound => FindingPayload::Absent {
                query_target: "queried-handle".to_owned(),
            },
            FindingStatus::Restricted => FindingPayload::Restricted {
                reason: summary_or_reason.to_owned(),
                required_authorization: Some("OAuth owner token".to_owned()),
            },
            FindingStatus::Unavailable => FindingPayload::Unavailable {
                reason: summary_or_reason.to_owned(),
            },
        };

        let confidence = match status {
            FindingStatus::Verified => {
                ConfidenceAssessment::new(ConfidenceLevel::High, "Verified record").expect("conf")
            }
            FindingStatus::Observed => {
                ConfidenceAssessment::new(ConfidenceLevel::Medium, "Observed record").expect("conf")
            }
            _ => {
                ConfidenceAssessment::new(ConfidenceLevel::Unknown, "Not retrieved").expect("conf")
            }
        };

        Finding::try_new(FindingSpec {
            id: FindingId::new(id).expect("fid"),
            case_id: CaseId::new(case_id).expect("cid"),
            finding_type: FindingType::Profile,
            source: SourceReference::new(
                SourceId::new("github").expect("sid"),
                "GitHub Public API",
                SourceLocator::url("https://api.github.com/users/octocat").expect("url"),
                origin,
            )
            .expect("source"),
            collection: CollectionMetadata::new(
                ts("2026-12-12T08:05:00Z"),
                InvestigatorId::new("inv-rep-1").expect("inv"),
                InvestigationId::new(job_id).expect("job"),
                InvestigationMode::DeepSearch,
                source_ts,
                "0.1.0",
            )
            .expect("collection"),
            confidence,
            evidence,
            status,
            severity: SeverityLevel::Informational,
            payload,
        })
        .expect("finding")
    }

    #[test]
    fn report_creation_and_required_metadata_preserved() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let case = case_identity("case-1", "Public Profile Audit");
        let inv = investigation_identity("case-1", "job-1", InvestigationStatus::Completed);
        let f1 = sample_finding(
            "f-1",
            "case-1",
            "job-1",
            FindingStatus::Observed,
            DataOrigin::PublicWeb,
            "Public profile metadata retrieved",
            SourceTimestamp::available(ts("2026-12-10T05:00:00Z"), TimezoneInfo::Utc, None)
                .expect("ts"),
            "ev-1",
            Some('a'),
        );

        let report = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-001").expect("rid"),
                report_version: 2,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Finalized,
                redaction_policy: RedactionPolicy::Standard,
                case: &case,
                investigation: &inv,
                findings: &[f1],
                relationships: &[],
                connector_reports: &[ConnectorExecutionReport {
                    connector_id: SourceId::new("github").expect("sid"),
                    status_at_dispatch: ConnectorStatus::Active,
                    state: ConnectorRunState::Succeeded { result_count: 1 },
                }],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &[],
            },
        )
        .expect("report build succeeds");

        assert_eq!(report.metadata.report_id, "rep-001");
        assert_eq!(report.metadata.case_id, "case-1");
        assert_eq!(report.metadata.investigation_id, "job-1");
        assert_eq!(report.metadata.report_version, 2);
        assert_eq!(report.metadata.investigator_id, "inv-rep-1");
        assert_eq!(report.metadata.status, "FINALIZED");
        assert_eq!(report.metadata.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.evidence_manifest.len(), 1);
    }

    #[test]
    fn required_metadata_and_cross_case_validation() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let case = case_identity("case-1", "Case One");
        let inv_other_case =
            investigation_identity("case-2", "job-2", InvestigationStatus::Completed);
        let inv_same = investigation_identity("case-1", "job-1", InvestigationStatus::Completed);

        assert!(ReportId::new("../bad").is_err());

        // Version 0 rejected.
        let bad_ver = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-bad").expect("rid"),
                report_version: 0,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Draft,
                redaction_policy: RedactionPolicy::Standard,
                case: &case,
                investigation: &inv_same,
                findings: &[],
                relationships: &[],
                connector_reports: &[],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &[],
            },
        );
        assert!(matches!(bad_ver, Err(ReportError::InvalidInput { .. })));

        // Investigation from Case 2 rejected in Case 1 report.
        let cross_inv = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-cross").expect("rid"),
                report_version: 1,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Draft,
                redaction_policy: RedactionPolicy::Standard,
                case: &case,
                investigation: &inv_other_case,
                findings: &[],
                relationships: &[],
                connector_reports: &[],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &[],
            },
        );
        assert!(matches!(
            cross_inv,
            Err(ReportError::CrossCaseBoundaryViolation { .. })
        ));
    }

    #[test]
    fn finding_statuses_and_missing_timestamps_are_preserved() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let case = case_identity("case-1", "Status Audit");
        let inv = investigation_identity(
            "case-1",
            "job-1",
            InvestigationStatus::CompletedWithRestrictions,
        );

        let f_ver = sample_finding(
            "f-1",
            "case-1",
            "job-1",
            FindingStatus::Verified,
            DataOrigin::PublicRegistry,
            "Verified record",
            SourceTimestamp::available(
                ts("2026-12-09T12:00:00Z"),
                TimezoneInfo::fixed_offset_minutes(330).expect("tz"),
                Some("2026-12-09T17:30:00+05:30"),
            )
            .expect("ts"),
            "ev-1",
            Some('1'),
        );
        let f_obs = sample_finding(
            "f-2",
            "case-1",
            "job-1",
            FindingStatus::Observed,
            DataOrigin::PublicWeb,
            "Observed profile",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-2",
            Some('2'),
        );
        let f_nf = sample_finding(
            "f-3",
            "case-1",
            "job-1",
            FindingStatus::NotFound,
            DataOrigin::PublicWeb,
            "No match returned",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-3",
            None,
        );
        let f_rest = sample_finding(
            "f-4",
            "case-1",
            "job-1",
            FindingStatus::Restricted,
            DataOrigin::PublicWeb,
            "Private account",
            SourceTimestamp::unavailable(TimestampUnavailableReason::RestrictedBySource),
            "ev-4",
            None,
        );
        let f_unavail = sample_finding(
            "f-5",
            "case-1",
            "job-1",
            FindingStatus::Unavailable,
            DataOrigin::PublicWeb,
            "Upstream timeout",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-5",
            None,
        );

        let report = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-stat").expect("rid"),
                report_version: 1,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Finalized,
                redaction_policy: RedactionPolicy::Standard,
                case: &case,
                investigation: &inv,
                findings: &[f_ver, f_obs, f_nf, f_rest, f_unavail],
                relationships: &[],
                connector_reports: &[],
                skipped_connectors: &[(
                    SourceId::new("nvd").expect("sid"),
                    ConnectorStatus::ApiRequired,
                )],
                timeline_observations: &[],
                investigator_notes: &[],
            },
        )
        .expect("report build");

        assert_eq!(report.metadata.status, "COMPLETED_WITH_GAPS");
        let statuses: Vec<&str> = report.findings.iter().map(|f| f.status).collect();
        assert_eq!(
            statuses,
            vec![
                "VERIFIED",
                "OBSERVED",
                "NOT_FOUND",
                "RESTRICTED",
                "UNAVAILABLE"
            ]
        );

        // Verified preserves timezone and raw timestamp.
        assert_eq!(
            report.findings[0].source_timestamp_timezone.as_deref(),
            Some("UTC+05:30")
        );
        assert_eq!(
            report.findings[0].source_timestamp_raw.as_deref(),
            Some("2026-12-09T17:30:00+05:30")
        );

        // Missing source timestamps remain explicitly unavailable.
        assert!(report.findings[1].source_timestamp_utc.is_none());
        assert!(report.findings[1]
            .source_timestamp_unavailable_reason
            .is_some());

        // NOT_FOUND explicitly explains it does not prove non-existence.
        assert!(report.findings[2]
            .explanation
            .contains("does NOT prove non-existence"));
    }

    #[test]
    fn timeline_ordering_and_confirmed_vs_unconfirmed_deletion() {
        let obs1 = TimelineObservationInput {
            subject_id: "post-1".to_owned(),
            source_name: "PublicFeed".to_owned(),
            evidence_id: EvidenceId::new("ev-t1").expect("ev"),
            data_origin: DataOrigin::PublicWeb,
            collected_at: ts("2026-12-12T08:00:00Z"),
            published_at: Some(
                SourceTimestamp::available(
                    ts("2026-12-01T10:00:00Z"),
                    TimezoneInfo::named("Asia/Kolkata").expect("tz"),
                    Some("2026-12-01T15:30:00+05:30"),
                )
                .expect("ts"),
            ),
            confirmed_edited_at: Some(
                SourceTimestamp::available(ts("2026-12-02T10:00:00Z"), TimezoneInfo::Utc, None)
                    .expect("ts"),
            ),
            first_observed_at: Some(ts("2026-12-03T10:00:00Z")),
            last_observed_at: Some(ts("2026-12-05T10:00:00Z")),
            deletion_observation: Some(
                DeletionObservation::unconfirmed_absence(
                    ts("2026-12-05T10:00:00Z"),
                    Some(ts("2026-12-10T10:00:00Z")),
                    "URL returned HTTP 404 during re-check",
                )
                .expect("unconfirmed"),
            ),
        };

        let obs2 = TimelineObservationInput {
            subject_id: "post-2".to_owned(),
            source_name: "AuthorizedAuditLog".to_owned(),
            evidence_id: EvidenceId::new("ev-t2").expect("ev"),
            data_origin: DataOrigin::AuthorizedApi,
            collected_at: ts("2026-12-12T09:00:00Z"),
            published_at: Some(SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            )),
            confirmed_edited_at: None,
            first_observed_at: None,
            last_observed_at: None,
            deletion_observation: Some(
                DeletionObservation::confirmed(
                    SourceTimestamp::available(ts("2026-12-11T12:00:00Z"), TimezoneInfo::Utc, None)
                        .expect("ts"),
                    "Owner deletion audit record",
                )
                .expect("confirmed"),
            ),
        };

        let entries =
            TimelineBuilder::build(&[], &[obs1, obs2], redact_sensitive_text).expect("timeline");

        let unconfirmed_row = entries
            .iter()
            .find(|e| e.event_kind == "UNCONFIRMED_ABSENCE_POST_OBSERVATION")
            .expect("unconfirmed row");
        assert!(!unconfirmed_row.confirmed_deletion);
        assert!(unconfirmed_row.note.contains("NOT confirmed deletion"));

        let confirmed_row = entries
            .iter()
            .find(|e| e.event_kind == "CONFIRMED_DELETION")
            .expect("confirmed row");
        assert!(confirmed_row.confirmed_deletion);

        // Unavailable publication timestamp must be ordered after chronological timestamps.
        let last_entry = entries.last().expect("last");
        assert_eq!(last_entry.event_kind, "SOURCE_TIMESTAMP_UNAVAILABLE");
        assert!(last_entry.utc_timestamp.is_none());

        // Chronological items precede unavailable items and are non-decreasing.
        let dated: Vec<&str> = entries
            .iter()
            .filter_map(|e| e.utc_timestamp.as_deref())
            .collect();
        let mut sorted = dated.clone();
        sorted.sort();
        assert_eq!(dated, sorted);
    }

    #[test]
    fn html_blocks_javascript_urls_and_all_exports_are_byte_deterministic() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let case = case_identity("case-1", "Determinism & URL Guard");
        let inv = investigation_identity("case-1", "job-1", InvestigationStatus::Completed);

        // Include Finding with non-http URL identifier (ArchiveEntry) containing XSS vector text.
        let bad_url_finding = Finding::try_new(FindingSpec {
            id: FindingId::new("f-js").expect("fid"),
            case_id: CaseId::new("case-1").expect("cid"),
            finding_type: FindingType::Profile,
            source: SourceReference::new(
                SourceId::new("import").expect("sid"),
                "Archive Import",
                SourceLocator::identifier("javascript:alert(1)").expect("id loc"),
                DataOrigin::PublicWeb,
            )
            .expect("source"),
            collection: CollectionMetadata::new(
                ts("2026-12-12T08:05:00Z"),
                InvestigatorId::new("inv-rep-1").expect("inv"),
                InvestigationId::new("job-1").expect("job"),
                InvestigationMode::NormalSearch,
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
                "0.1.0",
            )
            .expect("col"),
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Medium, "Imported identifier")
                .expect("conf"),
            evidence: EvidenceReference::captured(
                EvidenceId::new("ev-js").expect("ev"),
                sha('f'),
                128,
                Some("text/plain"),
                None,
            )
            .expect("ev"),
            status: FindingStatus::Observed,
            severity: SeverityLevel::Informational,
            payload: FindingPayload::Present {
                summary: "Untrusted text".to_owned(),
                attributes: vec![],
            },
        })
        .expect("finding");

        let req = ReportBuildRequest {
            report_id: ReportId::new("rep-det").expect("rid"),
            report_version: 1,
            generated_at: ts("2026-12-12T10:00:00Z"),
            requested_status: ReportStatus::Finalized,
            redaction_policy: RedactionPolicy::Standard,
            case: &case,
            investigation: &inv,
            findings: &[bad_url_finding],
            relationships: &[],
            connector_reports: &[],
            skipped_connectors: &[],
            timeline_observations: &[],
            investigator_notes: &[],
        };

        let r1 = ReportBuilder::build(Some(&ctx), &pol, req.clone()).expect("r1");
        let r2 = ReportBuilder::build(Some(&ctx), &pol, req).expect("r2");

        for fmt in [ReportFormat::Json, ReportFormat::Csv, ReportFormat::Html] {
            let a1 = ReportExporter::export(Some(&ctx), &pol, &r1, fmt).expect("a1");
            let a2 = ReportExporter::export(Some(&ctx), &pol, &r2, fmt).expect("a2");
            assert_eq!(a1.bytes, a2.bytes);
            assert_eq!(a1.sha256, a2.sha256);
            assert!(verify_report_digest(&a1).is_ok());
            if fmt == ReportFormat::Html {
                let html = std::str::from_utf8(&a1.bytes).expect("utf8");
                assert!(!html.contains("href=\"javascript:"));
                assert!(html.contains("<code>javascript:alert(1)</code>"));
            }
        }
    }

    #[test]
    fn json_csv_and_html_exports_escape_untrusted_content_cleanly() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let evil_title = "Audit <script>alert('xss')</script> & \"Quotes\", Lines\nNext";
        let case = case_identity("case-1", evil_title);
        let inv = investigation_identity("case-1", "job-1", InvestigationStatus::Completed);
        let f1 = sample_finding(
            "f-esc",
            "case-1",
            "job-1",
            FindingStatus::Observed,
            DataOrigin::PublicWeb,
            "Handle bio: <img src=x onerror=alert(1)>, \"quoted\", line1\nline2",
            SourceTimestamp::available(ts("2026-12-10T05:00:00Z"), TimezoneInfo::Utc, None)
                .expect("ts"),
            "ev-esc",
            Some('e'),
        );

        let report = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-esc").expect("rid"),
                report_version: 1,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Finalized,
                redaction_policy: RedactionPolicy::Standard,
                case: &case,
                investigation: &inv,
                findings: &[f1],
                relationships: &[],
                connector_reports: &[],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &["Note with <b>tag</b> & \"comma, test\"".to_owned()],
            },
        )
        .expect("report");

        // JSON export roundtrips cleanly.
        let json_art = ReportExporter::export(Some(&ctx), &pol, &report, ReportFormat::Json)
            .expect("json export");
        let parsed: serde_json::Value =
            serde_json::from_slice(&json_art.bytes).expect("valid json");
        assert_eq!(parsed["metadata"]["report_id"], "rep-esc");

        // CSV escapes quotes, commas, and newlines per RFC 4180.
        let csv_art = ReportExporter::export(Some(&ctx), &pol, &report, ReportFormat::Csv)
            .expect("csv export");
        let csv_str = std::str::from_utf8(&csv_art.bytes).expect("utf8 csv");
        assert!(csv_str.contains("\"\"quoted\"\""));
        assert_eq!(escape_csv_field("a,\"b\"\nc"), "\"a,\"\"b\"\"\nc\"");

        // HTML escapes dangerous markup and carries strict CSP.
        let html_art = ReportExporter::export(Some(&ctx), &pol, &report, ReportFormat::Html)
            .expect("html export");
        let html_str = std::str::from_utf8(&html_art.bytes).expect("utf8 html");
        assert!(!html_str.contains("<script>alert"));
        assert!(!html_str.contains("<img src=x"));
        assert!(html_str.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assert!(
            html_str.contains("default-src &#x27;none&#x27;")
                || html_str.contains("default-src 'none'")
        );
    }

    #[test]
    fn sensitive_credentials_and_pii_are_redacted_preserving_limitations() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-1"]);
        let case = case_identity("case-1", "Redaction Test");
        let inv = investigation_identity(
            "case-1",
            "job-1",
            InvestigationStatus::CompletedWithRestrictions,
        );

        let f_secret = sample_finding(
            "f-sec",
            "case-1",
            "job-1",
            FindingStatus::Observed,
            DataOrigin::PublicWeb,
            "Observed text Bearer super_secret_tok ghp_RealLookingToken99 api_key=XYZ999 email alice.secret@corp.example phone +15550199999",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-sec",
            Some('9'),
        );
        let f_priv = sample_finding(
            "f-priv",
            "case-1",
            "job-1",
            FindingStatus::Observed,
            DataOrigin::AccountOwnerExport,
            "Owner private export payload detail",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-priv",
            Some('8'),
        );

        let report = ReportBuilder::build(
            Some(&ctx),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-red").expect("rid"),
                report_version: 1,
                generated_at: ts("2026-12-12T10:00:00Z"),
                requested_status: ReportStatus::Finalized,
                redaction_policy: RedactionPolicy::Strict,
                case: &case,
                investigation: &inv,
                findings: &[f_secret, f_priv],
                relationships: &[],
                connector_reports: &[],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &[
                    "Gap preserved: platform rate limit prevented pagination beyond page 1"
                        .to_owned(),
                ],
            },
        )
        .expect("report");

        let json = String::from_utf8(
            ReportExporter::export(Some(&ctx), &pol, &report, ReportFormat::Json)
                .expect("json")
                .bytes,
        )
        .expect("utf8");

        assert!(!json.contains("super_secret_tok"));
        assert!(!json.contains("ghp_RealLookingToken99"));
        assert!(!json.contains("XYZ999"));
        assert!(!json.contains("alice.secret@corp.example"));
        assert!(!json.contains("+15550199999"));
        assert!(!json.contains("Owner private export payload detail"));

        // Evidence limitations and origin flags MUST still be preserved.
        assert!(report.metadata.contains_public_osint);
        assert!(report.metadata.contains_authorized_private);
        assert!(report
            .limitations_and_gaps
            .iter()
            .any(|g| g.contains("platform rate limit")));
        assert!(report
            .limitations_and_gaps
            .iter()
            .any(|g| g.contains("authorized-private finding")));
    }

    #[test]
    fn case_authorization_and_report_integrity_digest_verification() {
        let pol = policy();
        let analyst_a = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let analyst_b = access_ctx(InvestigatorRole::Analyst, &["case-b"]);
        let auditor_a = access_ctx(InvestigatorRole::Auditor, &["case-a"]);
        let case_a = case_identity("case-a", "Case Alpha");
        let inv_a = investigation_identity("case-a", "job-a", InvestigationStatus::Completed);
        let f_a = sample_finding(
            "f-a1",
            "case-a",
            "job-a",
            FindingStatus::Observed,
            DataOrigin::PublicWeb,
            "Public finding",
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
            "ev-a1",
            Some('a'),
        );
        let rel_a = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-a1").expect("rid"),
            case_id: CaseId::new("case-a").expect("cid"),
            relationship_type: RelationshipType::UsernameObservedOnProfile,
            source_entity_id: EntityId::new("e1").expect("e1"),
            target_entity_id: EntityId::new("e2").expect("e2"),
            evidence_refs: vec![f_a.evidence().clone()],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Low, "Weak link").expect("conf"),
            classification: CorrelationClassification::WeakIndicator,
            observed_at: SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            ),
            data_origins: vec![DataOrigin::PublicWeb],
            explanation: "Observed username match".to_owned(),
        })
        .expect("rel");

        // Analyst B cannot build report for Case A.
        assert!(matches!(
            ReportBuilder::build(
                Some(&analyst_b),
                &pol,
                ReportBuildRequest {
                    report_id: ReportId::new("rep-denied").expect("rid"),
                    report_version: 1,
                    generated_at: ts("2026-12-12T10:00:00Z"),
                    requested_status: ReportStatus::Finalized,
                    redaction_policy: RedactionPolicy::Standard,
                    case: &case_a,
                    investigation: &inv_a,
                    findings: &[f_a.clone()],
                    relationships: &[rel_a.clone()],
                    connector_reports: &[],
                    skipped_connectors: &[],
                    timeline_observations: &[],
                    investigator_notes: &[],
                },
            ),
            Err(ReportError::AuthorizationDenied(_))
        ));

        // Auditor A can build (ReportView) but cannot export (ReportExport is denied for read-only Auditor).
        let req_ok = ReportBuildRequest {
            report_id: ReportId::new("rep-a1").expect("rid"),
            report_version: 1,
            generated_at: ts("2026-12-12T10:00:00Z"),
            requested_status: ReportStatus::Finalized,
            redaction_policy: RedactionPolicy::Standard,
            case: &case_a,
            investigation: &inv_a,
            findings: &[f_a],
            relationships: &[rel_a],
            connector_reports: &[],
            skipped_connectors: &[],
            timeline_observations: &[],
            investigator_notes: &[],
        };
        let auditor_report =
            ReportBuilder::build(Some(&auditor_a), &pol, req_ok.clone()).expect("auditor views");
        assert!(matches!(
            ReportExporter::export(Some(&auditor_a), &pol, &auditor_report, ReportFormat::Json),
            Err(ReportError::AuthorizationDenied(_))
        ));

        // Analyst A exports deterministically and verifies SHA-256 digest.
        let rep_a1 = ReportBuilder::build(Some(&analyst_a), &pol, req_ok.clone()).expect("build 1");
        let rep_a2 = ReportBuilder::build(Some(&analyst_a), &pol, req_ok).expect("build 2");

        let art1 = ReportExporter::export(Some(&analyst_a), &pol, &rep_a1, ReportFormat::Json)
            .expect("export 1");
        let art2 = ReportExporter::export(Some(&analyst_a), &pol, &rep_a2, ReportFormat::Json)
            .expect("export 2");

        assert_eq!(art1.bytes, art2.bytes);
        assert_eq!(art1.sha256, art2.sha256);
        assert!(verify_report_digest(&art1).is_ok());
        assert!(art1.integrity_disclaimer.contains("not digitally signed"));

        // Modifying a single byte invalidates digest verification.
        let mut tampered = art1.clone();
        tampered.bytes[0] ^= 0xFF;
        assert!(matches!(
            verify_report_digest(&tampered),
            Err(ReportError::IntegrityVerificationFailed { .. })
        ));
    }

    #[test]
    fn report_includes_review_breakdown_conflicts_entities_and_unified_timeline() {
        use anviksha_intel::{
            ConflictIndicator, ConflictKind, CorrelationScore, EntitySpec, EntityValue,
            IntelEntity, RelationshipReviewState, TimelineEventKind, TimelineEventOriginCategory,
            UnifiedTimelineBuilder, UnifiedTimelineEvent,
        };

        let pol = policy();
        let analyst = access_ctx(InvestigatorRole::Analyst, &["case-rep-p21"]);
        let case_a = case_identity("case-rep-p21", "Intel Report Case");
        let inv_a = investigation_identity(
            "case-rep-p21",
            "invg-rep-p21",
            InvestigationStatus::Completed,
        );
        let now = ts("2026-12-12T12:00:00Z");

        let ev = EvidenceReference::captured(
            EvidenceId::new("ev-rep-p21").expect("ev"),
            sha('5'),
            256,
            Some("application/json"),
            None,
        )
        .expect("ev ref");

        let e1 = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-r1").expect("id"),
            case_id: case_a.id().clone(),
            value: EntityValue::social_profile(
                "Bluesky",
                "alice_bsky",
                None,
                "https://bsky.app/profile/alice_bsky",
                vec![],
                None,
                vec![],
            )
            .expect("profile"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev.clone()],
            data_origin: DataOrigin::PublicWeb,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Observed").expect("c"),
        })
        .expect("ent 1");

        let e2 = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-r2").expect("id"),
            case_id: case_a.id().clone(),
            value: EntityValue::email("private_secret@example.org").expect("email"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev.clone()],
            data_origin: DataOrigin::AccountOwnerExport,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Export").expect("c"),
        })
        .expect("ent 2");

        let rel_accepted = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-acc-1").expect("rid"),
            case_id: case_a.id().clone(),
            relationship_type: RelationshipType::ProfilesShareObservedAttribute,
            source_entity_id: e1.id().clone(),
            target_entity_id: e2.id().clone(),
            evidence_refs: vec![ev.clone()],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Medium, "Confirmed").expect("c"),
            classification: CorrelationClassification::ConflictingEvidence,
            observed_at: SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            ),
            data_origins: vec![DataOrigin::PublicWeb],
            explanation: "Potential link with unresolved conflict <script>alert(1)</script>"
                .to_owned(),
        })
        .expect("rel")
        .with_correlation_details(
            CorrelationScore::new(40),
            vec![],
            vec![ConflictIndicator {
                kind: ConflictKind::DisjointVerifiedEmails,
                redacted_detail: std::borrow::Cow::Borrowed("Verified emails differ"),
            }],
        )
        .with_persisted_review(RelationshipReviewState::NeedsReview, 2, vec![]);

        let ut = UnifiedTimelineBuilder::build(
            case_a.id(),
            vec![UnifiedTimelineEvent {
                event_id: "tl-ev-1".to_owned(),
                case_id: case_a.id().clone(),
                kind: TimelineEventKind::ContentNoLongerVisible,
                origin_category: TimelineEventOriginCategory::SourceActivity,
                platform: "bluesky".to_owned(),
                actor_ref: None,
                source_url: None,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::NotExposedBySource,
                ),
                collected_at: now,
                confirmed_deletion: false,
                historical_state: Some("NO_LONGER_VISIBLE".to_owned()),
                data_origin: DataOrigin::PublicWeb,
                evidence_refs: vec![ev],
                related_entity_ids: vec![e1.id().clone()],
                related_relationship_id: None,
                summary: "Item no longer visible".to_owned(),
            }],
        )
        .expect("ut");

        let report = ReportBuilder::build_with_intelligence(
            Some(&analyst),
            &pol,
            ReportBuildRequest {
                report_id: ReportId::new("rep-intel-1").expect("rid"),
                report_version: 1,
                generated_at: now,
                requested_status: ReportStatus::Finalized,
                redaction_policy: RedactionPolicy::Strict,
                case: &case_a,
                investigation: &inv_a,
                findings: &[],
                relationships: &[rel_accepted],
                connector_reports: &[],
                skipped_connectors: &[],
                timeline_observations: &[],
                investigator_notes: &[],
            },
            &[e1, e2],
            Some(&ut),
        )
        .expect("build report with intelligence");

        assert_eq!(report.entity_summaries.len(), 2);
        assert_eq!(report.relationship_review_breakdown.needs_review_count, 1);
        assert_eq!(report.unresolved_conflicts.len(), 1);
        assert_eq!(report.unified_timeline.len(), 1);
        // Never leak raw email in entity redacted_label!
        assert!(!report.entity_summaries[1]
            .redacted_label
            .contains("private_secret"));

        let html_art = ReportExporter::export(Some(&analyst), &pol, &report, ReportFormat::Html)
            .expect("html");
        let html_str = String::from_utf8(html_art.bytes).expect("utf8");
        assert!(!html_str.contains("<script>"));
        assert!(html_str.contains("Unresolved Conflicting Evidence"));
        assert!(html_str.contains("Unified Cross-Platform Timeline"));
    }
}
