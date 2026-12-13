# `anviksha-reports`

Evidence-backed investigation reporting engine for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Reporting Architecture & Lifecycle

1. **Authorization & Validation (`ReportBuilder::build`):**
   - Enforces `anviksha_security::PolicyEngine` (`CaseView`, `InvestigationView`, `FindingView`, `ReportView`, and optional `EvidenceView`) on `ResourceScope::Case(case_id)`.
   - Validates matching `case_id` across `CaseIdentity`, `InvestigationIdentity`, `Finding`, and `IntelRelationship` records (`CrossCaseBoundaryViolation` otherwise).
   - Enforces `report_version >= 1` and canonical ID format checks (`ReportId`).
2. **Epistemic & Origin Normalization (`model.rs`):**
   - Preserves `VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, and `UNAVAILABLE` verbatim.
   - Distinguishes `PUBLIC_OSINT` (`PublicWeb`, `PublicRegistry`) from `AUTHORIZED_PRIVATE` (`AuthorizedApi`, `AccountOwnerExport`, `LegalSubmission`).
   - Automatically promotes requested `Finalized` status to `CompletedWithGaps` whenever findings or connectors reflect missing, restricted, unavailable, skipped, or failed states.
3. **Deterministic Timeline Construction (`timeline.rs`):**
   - Supports `PUBLISHED`, `EDITED_CONFIRMED`, `FIRST_OBSERVED`, `LAST_OBSERVED`, `COLLECTED`, `CONFIRMED_DELETION`, `UNCONFIRMED_ABSENCE_POST_OBSERVATION`, and `SOURCE_TIMESTAMP_UNAVAILABLE`.
   - Never converts `last_seen_at` or `first_detected_missing_at` into `CONFIRMED_DELETION`.
   - Preserves UTC RFC 3339 timestamps, original timezone metadata (`UTC+HH:MM`, named timezone), raw strings, and explicit unavailability reasons.
- **Deterministic Export & Integrity (`export.rs`):**
   - Requires `Permission::ReportExport` and `Permission::ReportView`.
   - Renders deterministic **JSON** (`schema_version = "1.0.0"`), RFC 4180 **CSV**, and CSP-hardened escaped **HTML**, including `entity_summaries` (strictly redacted), `relationship_review_breakdown` (`accepted_count`, `suggested_count`, `rejected_count`, `needs_review_count`, `unresolved_conflict_count`), `unresolved_conflicts`, and `unified_timeline` (`build_with_intelligence`).
   - Computes and verifies a **SHA-256** digest over exported bytes alongside an `evidence_manifest`.

---

## 2. Privacy & HTML/CSV Safety Controls

- **Credential & PII Redaction (`redact_sensitive_text`):** Masks `Bearer <token>`, `token=`, `api_key=`, `password=`, `secret=`, common token prefixes (`ghp_`, `github_pat_`, `sk_live_`, `AIza`), emails, and phone-like values while keeping collection limitations and epistemic caveats intact.
- **Private Summary Suppression:** When `RedactionPolicy::Strict` is active or the actor lacks `Permission::EvidenceView`, `AuthorizedPrivate` narrative details and locators are masked cleanly with a logged limitation note while preserving provenance and `evidence_manifest` IDs.
- **XSS / Injection Prevention:** `escape_html` escapes `&`, `<`, `>`, `"`, `'`; locators allow only whitespace-free `http://` / `https://` URLs as links (otherwise `<code>`); HTML output embeds `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';`.
- **CSV Safety:** `escape_csv_field` applies strict RFC 4180 quoting for commas, double quotes, and newlines.

---

## 3. Integrity vs. Authenticity

Every `ReportArtifact` carries a `Sha256Digest` computed over the exact serialized output bytes and verified via `verify_report_digest`.

> **Important Distinction:** SHA-256 checksums verify **byte-level integrity** (detecting accidental corruption or post-export modification). They do **not** act as a cryptographic digital signature and do **not** independently prove third-party source authenticity or legal admissibility.

---

## 4. Example JSON Report Structure

```json
{
  "metadata": {
    "schema_version": "1.0.0",
    "report_id": "rep-001",
    "case_id": "case-1",
    "investigation_id": "job-1",
    "generated_at": "2026-12-12T10:00:00Z",
    "report_version": 1,
    "status": "FINALIZED",
    "contains_public_osint": true,
    "contains_authorized_private": false,
    "integrity_notice": "SHA-256 digest covers exported report bytes for integrity detection only; this report is not digitally signed and does not prove external authenticity."
  },
  "findings": [ ... ],
  "evidence_manifest": [ ... ],
  "relationships": [ ... ],
  "timeline": [ ... ],
  "connector_summaries": [ ... ],
  "limitations_and_gaps": [ ... ]
}
```

---

## 5. Testing & Known Limitations

Run tests in WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):

```bash
cargo test -p anviksha-reports
```

**Known Limitations:**
- PDF export is intentionally deferred to a future stage to avoid introducing a heavy PDF rendering dependency prematurely.
- Reports are validated in-memory and exported as byte artifacts (`ReportArtifact`); storage persistence of generated report binaries and CLI/Web UI download endpoints belong to upcoming prompts.
- Tests use deterministic synthetic domain records and mock data without live external APIs.
