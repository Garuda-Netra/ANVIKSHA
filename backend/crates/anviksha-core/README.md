# `anviksha-core`

Canonical domain and evidentiary foundation crate for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

## Purpose

`anviksha-core` provides strongly typed domain primitives, provenance contracts, verification statuses, lifecycle state machines, and safe domain error types shared across all backend crates. It contains **no** database drivers, network I/O, authentication secrets, scraping logic, or frontend dependencies.

## Main Domain Types

- **Identifiers (`ids`):** `InvestigatorId`, `CaseId`, `InvestigationId`, `FindingId`, `EvidenceId`, `SourceId`, and normalized `Sha256Digest` (`[0-9a-f]{64}`).
- **Timestamps (`time`):** `Timestamp` (UTC RFC 3339 parser/formatter), `TimezoneInfo`, and explicit `SourceTimestamp` (`Available` vs. `Unavailable` with reason).
- **Identities & Lifecycles (`identity`):** `InvestigatorIdentity`, `InvestigatorRole`, `CaseIdentity`, `CaseStatus`, `InvestigationIdentity`, `InvestigationMode`, and `InvestigationStatus`.
- **Epistemic Semantics (`epistemic`):** `FindingStatus` (`VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, `UNAVAILABLE`), `ConfidenceAssessment`, `ConfidenceLevel`, `SeverityLevel`, `DataOrigin`, and `EvidenceClassification` (`PublicOsint` vs. `AuthorizedPrivate`).
- **Evidence & Source Metadata (`evidence`):** `SourceReference`, `SourceLocator`, `EvidenceReference`, `EvidenceCaptureState`, and `CollectionMetadata`.
- **Finding Aggregate (`finding`):** `Finding`, `FindingSpec`, `FindingType`, `FindingPayload`, `FindingAttribute`, and `AttributeValue`.
- **Deep Search & Historical Models (`deep_search`):** `PublicPost`, `PublicComment`, `PublicEngagement`, `PublicMediaReference`, `PublicProfileActivity`, `HistoricalActivity`, `ContentRevision`, `CollectionSnapshot`, `HistoricalIntegrityState`, and `compare_post_revisions`. All models support Serde serialization/deserialization while enforcing provenance, separate source vs. collection timestamps, and strict separation between confirmed deletion and unconfirmed absence (`NoLongerVisible` / `FirstDetectedMissing`).
- **Errors (`error`):** `CoreError` and `CoreResult<T>`.

## How Other Crates Should Use These Types

- **`anviksha-connectors`:** Emit `SourceReference`, `CollectionMetadata`, and `Finding` records via `Finding::try_new` only after raw bytes are hashed and stored by `anviksha-evidence`.
- **`anviksha-storage`:** Persist validated domain values into PostgreSQL or SQLite while preserving `EvidenceClassification` (`PublicOsint` vs. `AuthorizedPrivate`) and explicit `SourceTimestamp::Unavailable` states.
- **`anviksha-engine`, `anviksha-intel`, `anviksha-reports`, `anviksha-api`, `anviksha-cli`:** Pass typed domain structures across boundaries instead of raw unvalidated strings or sentinel defaults.

## Valid vs. Invalid Domain States

### Valid States
- An `OBSERVED` or `VERIFIED` finding backed by `EvidenceReference::captured(...)` with a valid 64-hex `Sha256Digest`, non-empty `summary`, and `High` or `Medium` confidence (required for `VERIFIED`).
- A `NOT_FOUND` finding paired with `FindingPayload::Absent` (`FindingStatus::NotFound.proves_non_existence()` is always `false`).
- A `RESTRICTED` finding paired with `FindingPayload::Restricted` and `SourceTimestamp::Unavailable` when a platform withholds private timestamps or liker details.

### Invalid States (Rejected by `anviksha-core`)
- Constructing a `VERIFIED` or `OBSERVED` finding without captured SHA-256 evidence.
- Constructing a `VERIFIED` finding with `Low` or `Unknown` confidence, or an `UNAVAILABLE` finding with `High` confidence.
- Pairing `FindingStatus::NotFound` with `FindingPayload::Present`.
- Transitioning `CaseStatus::Archived` back to `Active`, or transitioning `InvestigationStatus::Pending` directly to `Completed` without running.
- Passing identifiers containing whitespace, empty strings, path traversal (`..`), or non-hex `Sha256Digest` values.
