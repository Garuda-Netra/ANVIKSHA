//! Deterministic JSON, CSV, and HTML report exporters with SHA-256 byte integrity.

use anviksha_core::{CaseId, Sha256Digest};
use anviksha_security::{AccessContext, AuthorizationRequest, Permission, PolicyEngine};
use sha2::{Digest, Sha256};

use crate::error::{ReportError, ReportResult};
use crate::model::{EvidenceManifestEntry, InvestigationReport, INTEGRITY_DISCLAIMER};

/// Supported serialized export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportFormat {
    Json,
    Csv,
    Html,
}

impl ReportFormat {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Html => "HTML",
        }
    }
}

/// Exported report artifact paired with its SHA-256 byte digest and evidence manifest.
///
/// Integrity disclaimer: the SHA-256 digest detects post-export byte corruption or
/// modification only; it does not constitute a cryptographic digital signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportArtifact {
    pub format: ReportFormat,
    pub schema_version: String,
    pub bytes: Vec<u8>,
    pub sha256: Sha256Digest,
    pub evidence_manifest: Vec<EvidenceManifestEntry>,
    pub integrity_disclaimer: &'static str,
}

/// Stateless deterministic exporter enforcing `Permission::ReportExport` and case isolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReportExporter;

impl ReportExporter {
    pub fn export(
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        report: &InvestigationReport,
        format: ReportFormat,
    ) -> ReportResult<ReportArtifact> {
        let case_id =
            CaseId::new(&report.metadata.case_id).map_err(ReportError::DomainViolation)?;

        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::ReportView, case_id.clone()),
            )
            .map_err(ReportError::AuthorizationDenied)?;
        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::ReportExport, case_id),
            )
            .map_err(ReportError::AuthorizationDenied)?;

        let bytes = match format {
            ReportFormat::Json => render_json(report)?,
            ReportFormat::Csv => render_csv(report).into_bytes(),
            ReportFormat::Html => render_html(report).into_bytes(),
        };

        let sha256 = compute_bytes_sha256(&bytes)?;

        Ok(ReportArtifact {
            format,
            schema_version: report.metadata.schema_version.clone(),
            bytes,
            sha256,
            evidence_manifest: report.evidence_manifest.clone(),
            integrity_disclaimer: INTEGRITY_DISCLAIMER,
        })
    }
}

/// Computes lowercase hex SHA-256 digest over raw bytes.
pub fn compute_bytes_sha256(bytes: &[u8]) -> ReportResult<Sha256Digest> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Sha256Digest::parse(&hex).map_err(ReportError::DomainViolation)
}

/// Verifies byte-level integrity of a generated [`ReportArtifact`].
pub fn verify_report_digest(artifact: &ReportArtifact) -> ReportResult<()> {
    verify_raw_bytes_digest(&artifact.bytes, &artifact.sha256)
}

/// Verifies raw report bytes against an expected SHA-256 digest.
pub fn verify_raw_bytes_digest(bytes: &[u8], expected: &Sha256Digest) -> ReportResult<()> {
    let actual = compute_bytes_sha256(bytes)?;
    if &actual != expected {
        return Err(ReportError::IntegrityVerificationFailed {
            expected_sha256: expected.as_str().to_owned(),
            actual_sha256: actual.as_str().to_owned(),
        });
    }
    Ok(())
}

fn render_json(report: &InvestigationReport) -> ReportResult<Vec<u8>> {
    serde_json::to_vec_pretty(report).map_err(|_| ReportError::SerializationFailed {
        format: "JSON",
        reason: "failed to serialize InvestigationReport to JSON",
    })
}

fn render_csv(report: &InvestigationReport) -> String {
    let mut out = String::from(
        "section,record_id,type_or_kind,status_or_classification,source_or_subject,timestamp_utc,timezone,origin_classification,evidence_id,sha256,detail\r\n",
    );

    for f in &report.findings {
        push_csv_row(
            &mut out,
            &[
                "FINDING",
                &f.finding_id,
                &f.finding_type,
                f.status,
                &f.source_name,
                f.source_timestamp_utc.as_deref().unwrap_or(&f.collected_at),
                f.source_timestamp_timezone
                    .as_deref()
                    .unwrap_or("UTC_COLLECTION_ONLY"),
                f.origin_classification,
                &f.evidence_id,
                f.evidence_sha256.as_deref().unwrap_or("UNAVAILABLE"),
                &format!("{} | {}", f.summary_or_status_detail, f.explanation),
            ],
        );
    }

    for e in &report.entity_summaries {
        push_csv_row(
            &mut out,
            &[
                "ENTITY",
                &e.entity_id,
                e.entity_type,
                e.confidence_level,
                &e.redacted_label,
                e.last_observed.as_deref().unwrap_or("UNAVAILABLE"),
                "UTC",
                e.classification,
                &e.evidence_ids.join(";"),
                "",
                &e.source_platforms.join(","),
            ],
        );
    }

    for r in &report.relationships {
        push_csv_row(
            &mut out,
            &[
                "RELATIONSHIP",
                &r.relationship_id,
                r.relationship_type,
                &format!(
                    "{} [{} score={}]",
                    r.classification, r.review_state, r.score
                ),
                &format!("{} -> {}", r.source_entity_id, r.target_entity_id),
                "",
                "",
                r.origin_classification,
                &r.evidence_ids.join(";"),
                "",
                &r.explanation,
            ],
        );
    }

    for c in &report.unresolved_conflicts {
        push_csv_row(
            &mut out,
            &[
                "UNRESOLVED_CONFLICT",
                &c.relationship_id,
                &c.conflict_kind,
                c.review_state,
                "",
                "",
                "",
                "",
                "",
                "",
                &c.redacted_detail,
            ],
        );
    }

    for u in &report.unified_timeline {
        push_csv_row(
            &mut out,
            &[
                "UNIFIED_TIMELINE",
                &u.event_id,
                u.kind,
                u.origin_category,
                &u.platform,
                u.source_timestamp_utc.as_deref().unwrap_or("UNAVAILABLE"),
                "UTC",
                u.origin_classification,
                &u.evidence_ids.join(";"),
                "",
                &u.summary,
            ],
        );
    }

    for t in &report.timeline {
        push_csv_row(
            &mut out,
            &[
                "TIMELINE",
                &t.sequence.to_string(),
                t.event_kind,
                if t.confirmed_deletion {
                    "CONFIRMED_DELETION"
                } else {
                    "OBSERVATION"
                },
                &t.subject_id,
                t.utc_timestamp.as_deref().unwrap_or("UNAVAILABLE"),
                &t.timezone_info,
                t.origin_classification,
                &t.evidence_id,
                "",
                &t.note,
            ],
        );
    }

    for ev in &report.evidence_manifest {
        push_csv_row(
            &mut out,
            &[
                "EVIDENCE_MANIFEST",
                &ev.evidence_id,
                ev.capture_status,
                ev.media_type.as_deref().unwrap_or("UNKNOWN"),
                "",
                "",
                "",
                ev.origin_classification,
                &ev.evidence_id,
                ev.sha256.as_deref().unwrap_or("NONE"),
                ev.no_payload_reason
                    .as_deref()
                    .unwrap_or("Captured artifact"),
            ],
        );
    }

    for c in &report.connector_summaries {
        push_csv_row(
            &mut out,
            &[
                "CONNECTOR",
                &c.connector_id,
                c.status_at_dispatch,
                c.run_state,
                &c.connector_id,
                "",
                "",
                "",
                "",
                "",
                c.note.as_deref().unwrap_or(""),
            ],
        );
    }

    for (idx, gap) in report.limitations_and_gaps.iter().enumerate() {
        push_csv_row(
            &mut out,
            &[
                "LIMITATION",
                &format!("gap-{}", idx + 1),
                "LIMITATION_AND_GAP",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                gap,
            ],
        );
    }

    out
}

fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_csv_field(field));
    }
    out.push_str("\r\n");
}

/// Escapes a CSV cell strictly per RFC 4180.
pub fn escape_csv_field(value: &str) -> String {
    let needs_quotes = value
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        return value.to_owned();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for ch in value.chars() {
        if ch == '"' {
            quoted.push_str("\"\"");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('"');
    quoted
}

/// Escapes untrusted text for safe HTML interpolation (text nodes and attributes).
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_safe_locator_html(locator: &str) -> String {
    let trimmed = locator.trim();
    if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        let safe = escape_html(trimmed);
        format!("<a href=\"{safe}\" rel=\"noopener noreferrer\">{safe}</a>")
    } else {
        format!("<code>{}</code>", escape_html(trimmed))
    }
}

fn render_html(report: &InvestigationReport) -> String {
    let mut html = String::with_capacity(8192);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n");
    html.push_str(&format!(
        "<title>ANVIKSHA Investigation Report — {}</title>\n",
        escape_html(&report.metadata.report_id)
    ));
    html.push_str(
        "<style>\n\
         body { font-family: Georgia, 'Times New Roman', serif; background: #f5efe2; color: #2f2117; margin: 2rem; line-height: 1.5; }\n\
         header { border-bottom: 2px solid #8b6b2e; padding-bottom: 1rem; margin-bottom: 1.5rem; }\n\
         h1, h2 { color: #2f2117; }\n\
         .motto { color: #7a5c24; font-size: 0.95rem; letter-spacing: 0.04em; }\n\
         .panel { background: #fbf8f1; border: 1px solid #c9b58a; padding: 1rem; margin-bottom: 1.25rem; }\n\
         table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; font-family: system-ui, sans-serif; font-size: 0.9rem; }\n\
         th, td { border: 1px solid #cbb994; padding: 0.45rem 0.6rem; text-align: left; vertical-align: top; }\n\
         th { background: #ebe0c9; }\n\
         .badge { display: inline-block; padding: 0.1rem 0.4rem; border: 1px solid #8b6b2e; font-size: 0.8rem; background: #efe4cd; }\n\
         </style>\n</head>\n<body>\n",
    );

    html.push_str("<header>\n");
    html.push_str("<h1>ANVIKSHA (अन्वीक्षा) — The Eye of Intelligence</h1>\n");
    html.push_str("<div class=\"motto\">॥ सत्यस्य अन्वेषणम् ॥ — The Pursuit of Truth</div>\n");
    html.push_str("</header>\n");

    // Metadata & Summaries
    html.push_str("<section class=\"panel\">\n<h2>Report &amp; Case Metadata</h2>\n<ul>\n");
    html.push_str(&format!(
        "<li><strong>Report ID:</strong> {} (v{}, schema {})</li>\n",
        escape_html(&report.metadata.report_id),
        report.metadata.report_version,
        escape_html(&report.metadata.schema_version)
    ));
    html.push_str(&format!(
        "<li><strong>Case:</strong> {} — {} [{}]</li>\n",
        escape_html(&report.case_summary.case_code),
        escape_html(&report.case_summary.title),
        escape_html(&report.case_summary.status)
    ));
    html.push_str(&format!(
        "<li><strong>Investigation:</strong> {} ({}, {})</li>\n",
        escape_html(&report.investigation_summary.investigation_id),
        escape_html(&report.investigation_summary.mode),
        escape_html(&report.investigation_summary.status)
    ));
    html.push_str(&format!(
        "<li><strong>Generated At (UTC):</strong> {} by {} ({})</li>\n",
        escape_html(&report.metadata.generated_at),
        escape_html(&report.metadata.investigator_username),
        escape_html(&report.metadata.investigator_id)
    ));
    html.push_str(&format!(
        "<li><strong>Report Status:</strong> <span class=\"badge\">{}</span> | <strong>Redaction:</strong> {}</li>\n",
        escape_html(&report.metadata.status),
        escape_html(&report.metadata.redaction_policy)
    ));
    html.push_str(&format!(
        "<li><strong>Origins Present:</strong> PUBLIC_OSINT={}, AUTHORIZED_PRIVATE={}</li>\n",
        report.metadata.contains_public_osint, report.metadata.contains_authorized_private
    ));
    html.push_str(&format!(
        "<li><strong>Integrity Notice:</strong> {}</li>\n",
        escape_html(report.metadata.integrity_notice)
    ));
    html.push_str("</ul>\n</section>\n");

    // Findings
    html.push_str(
        "<section class=\"panel\">\n<h2>Findings</h2>\n<table>\n<thead><tr>\
                   <th>ID</th><th>Status</th><th>Origin</th><th>Source &amp; Locator</th>\
                   <th>Timestamps</th><th>Evidence</th><th>Detail</th>\
                   </tr></thead>\n<tbody>\n",
    );
    for f in &report.findings {
        let src_ts = match &f.source_timestamp_utc {
            Some(ts) => format!(
                "Source: {} ({})",
                escape_html(ts),
                escape_html(f.source_timestamp_timezone.as_deref().unwrap_or("UNKNOWN"))
            ),
            None => format!(
                "Source: UNAVAILABLE ({})",
                escape_html(
                    f.source_timestamp_unavailable_reason
                        .as_deref()
                        .unwrap_or("NotProvided")
                )
            ),
        };
        html.push_str(&format!(
            "<tr><td>{}</td><td><span class=\"badge\">{}</span></td><td>{} ({})</td>\
             <td>{}<br>{}</td><td>Collected: {}<br>{}</td><td>{}</td><td>{}<br><em>{}</em></td></tr>\n",
            escape_html(&f.finding_id),
            escape_html(f.status),
            escape_html(f.origin_classification),
            escape_html(f.data_origin),
            escape_html(&f.source_name),
            render_safe_locator_html(&f.source_locator),
            escape_html(&f.collected_at),
            src_ts,
            escape_html(&f.evidence_id),
            escape_html(&f.summary_or_status_detail),
            escape_html(&f.explanation)
        ));
    }
    html.push_str("</tbody>\n</table>\n</section>\n");

    // Entities
    if !report.entity_summaries.is_empty() {
        html.push_str(
            "<section class=\"panel\">\n<h2>Intelligence Entities</h2>\n<table>\n<thead><tr>\
             <th>ID</th><th>Type</th><th>Redacted Label</th><th>Platforms</th><th>Origin</th><th>Evidence</th>\
             </tr></thead>\n<tbody>\n",
        );
        for e in &report.entity_summaries {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&e.entity_id),
                escape_html(e.entity_type),
                escape_html(&e.redacted_label),
                escape_html(&e.source_platforms.join(", ")),
                escape_html(e.classification),
                escape_html(&e.evidence_ids.join(", "))
            ));
        }
        html.push_str("</tbody>\n</table>\n</section>\n");
    }

    // Relationships & Review Summary
    html.push_str(&format!(
        "<section class=\"panel\">\n<h2>Intelligence Relationships</h2>\n\
         <p><strong>Review Breakdown:</strong> Accepted={}, Suggested={}, Rejected={}, Needs Review={}, Unresolved Conflicts={}</p>\n\
         <table>\n<thead><tr>\
         <th>ID</th><th>Type</th><th>Link</th><th>Classification &amp; Review</th><th>Origin</th><th>Evidence</th><th>Explanation</th>\
         </tr></thead>\n<tbody>\n",
        report.relationship_review_breakdown.accepted_count,
        report.relationship_review_breakdown.suggested_count,
        report.relationship_review_breakdown.rejected_count,
        report.relationship_review_breakdown.needs_review_count,
        report.relationship_review_breakdown.unresolved_conflict_count
    ));
    for r in &report.relationships {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{} &rarr; {}</td><td>{} <span class=\"badge\">{}</span> (score={}/100)</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&r.relationship_id),
            escape_html(r.relationship_type),
            escape_html(&r.source_entity_id),
            escape_html(&r.target_entity_id),
            escape_html(r.classification),
            escape_html(r.review_state),
            r.score,
            escape_html(r.origin_classification),
            escape_html(&r.evidence_ids.join(", ")),
            escape_html(&r.explanation)
        ));
    }
    html.push_str("</tbody>\n</table>\n");
    if !report.unresolved_conflicts.is_empty() {
        html.push_str("<h3>Unresolved Conflicting Evidence</h3>\n<ul>\n");
        for c in &report.unresolved_conflicts {
            html.push_str(&format!(
                "<li><strong>{}</strong> [{} / {}]: {}</li>\n",
                escape_html(&c.relationship_id),
                escape_html(&c.conflict_kind),
                escape_html(c.review_state),
                escape_html(&c.redacted_detail)
            ));
        }
        html.push_str("</ul>\n");
    }
    html.push_str("</section>\n");

    if !report.unified_timeline.is_empty() {
        html.push_str(
            "<section class=\"panel\">\n<h2>Unified Cross-Platform Timeline</h2>\n<table>\n<thead><tr>\
             <th>ID</th><th>Kind</th><th>Category</th><th>Platform</th><th>Source UTC</th><th>Collected UTC</th><th>Confirmed Deletion?</th><th>Summary</th>\
             </tr></thead>\n<tbody>\n",
        );
        for u in &report.unified_timeline {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&u.event_id),
                escape_html(u.kind),
                escape_html(u.origin_category),
                escape_html(&u.platform),
                escape_html(u.source_timestamp_utc.as_deref().unwrap_or("UNAVAILABLE")),
                escape_html(&u.collected_at),
                u.confirmed_deletion,
                escape_html(&u.summary)
            ));
        }
        html.push_str("</tbody>\n</table>\n</section>\n");
    }

    // Timeline
    html.push_str("<section class=\"panel\">\n<h2>Timeline</h2>\n<table>\n<thead><tr>\
                   <th>#</th><th>Event Kind</th><th>UTC Timestamp</th><th>Timezone</th><th>Subject</th><th>Confirmed Deletion?</th><th>Note</th>\
                   </tr></thead>\n<tbody>\n");
    for t in &report.timeline {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            t.sequence,
            escape_html(t.event_kind),
            escape_html(t.utc_timestamp.as_deref().unwrap_or("UNAVAILABLE")),
            escape_html(&t.timezone_info),
            escape_html(&t.subject_id),
            t.confirmed_deletion,
            escape_html(&t.note)
        ));
    }
    html.push_str("</tbody>\n</table>\n</section>\n");

    // Evidence Manifest
    html.push_str("<section class=\"panel\">\n<h2>Evidence Manifest</h2>\n<table>\n<thead><tr>\
                   <th>Evidence ID</th><th>Status</th><th>Origin</th><th>SHA-256</th><th>Detail</th>\
                   </tr></thead>\n<tbody>\n");
    for ev in &report.evidence_manifest {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
            escape_html(&ev.evidence_id),
            escape_html(ev.capture_status),
            escape_html(ev.origin_classification),
            escape_html(ev.sha256.as_deref().unwrap_or("NONE")),
            escape_html(ev.no_payload_reason.as_deref().unwrap_or("Captured"))
        ));
    }
    html.push_str("</tbody>\n</table>\n</section>\n");

    // Limitations
    html.push_str("<section class=\"panel\">\n<h2>Limitations &amp; Collection Gaps</h2>\n<ul>\n");
    for gap in &report.limitations_and_gaps {
        html.push_str(&format!("<li>{}</li>\n", escape_html(gap)));
    }
    html.push_str("</ul>\n</section>\n</body>\n</html>\n");
    html
}
