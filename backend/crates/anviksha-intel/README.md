# `anviksha-intel`

Foundational intelligence graph and conservative, evidence-backed identity correlation module for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Entity Model (`entity.rs`)

`IntelEntity` represents validated, case-scoped intelligence nodes backed by one or more `anviksha_core::EvidenceReference` records (`EntitySpec`):

- `PersonReference` (case-scoped pseudonymous subject node; never an unverified real-world identity)
- `Username`
- `Email` (syntax-checked and lowercased)
- `PhoneNumber` (digit-count validated)
- `SocialProfile` (platform, handle, optional display name, validated HTTP/HTTPS profile URL, verified emails, optional avatar SHA-256, linked domains)
- `Domain`
- `IpAddress`
- `Organization`
- `ContentReference` (post or publication URL reference)
- `EvidenceReference` (direct reference to an ingested evidence item)

Every entity records: `EntityId`, `EntityType`, `CaseId`, explicit `Option<Timestamp>` for `first_observed` and `last_observed` (never fabricated), non-empty `Vec<EvidenceReference>`, `DataOrigin` (`PublicOsint` vs. `AuthorizedPrivate`), and `ConfidenceAssessment`.

**Privacy Redaction:** `EntityValue::fmt` (`Debug`) and `redacted_descriptor()` redact usernames, emails, phone numbers, URLs, aliases, domains, IPs, and organizations so logs never emit raw PII.

---

## 2. Relationship Model (`relationship.rs`)

`IntelRelationship` connects two distinct `EntityId`s within the same `CaseId` using typed categories (`RelationshipType`):

- `UsernameObservedOnProfile`
- `ProfileLinkedToDomain`
- `ProfilePublishedContent`
- `EmailObservedInEvidence`
- `PhoneObservedInEvidence`
- `DomainResolvesToIp`
- `ProfilesShareObservedAttribute`
- `EntitySupportedByEvidence`
- `OrganizationAssociatedWithDomain`
- `ProfileAssociatedWithOrganization`

Every relationship requires: `RelationshipId`, `CaseId`, distinct `source_entity_id` and `target_entity_id` (self-loops rejected), non-empty `evidence_refs`, `ConfidenceAssessment`, `CorrelationClassification`, `SourceTimestamp`, non-empty `data_origins`, and a non-empty analytical `explanation`, alongside `CorrelationScore`, `signals`, `conflicts`, `source_platforms`, `source_references`, `collection_timestamp`, optimistic `version`, and `RelationshipReviewState` (`SUGGESTED`, `ACCEPTED`, `REJECTED`, `NEEDS_REVIEW`) + `InvestigatorDecision` audit history. When public and private sources combine, `evidence_classification()` strictly preserves `AuthorizedPrivate`.

---

## 3. Conservative Correlation Logic (`correlation.rs`)

`CorrelationEngine` compares case-scoped entities without automatically merging nodes or claiming a legally verified identity:

1. **Same Username Alone Must Not Equal Identity:**
   - Example: Two profiles (`prof-1` on GitHub as `river_fox` and `prof-2` on Mastodon as `@River_Fox`) match on normalized username (`+25`).
   - Result: Classified as **`WEAK_INDICATOR`**. Many unrelated users choose identical handles on different platforms, and impersonation is common.
2. **Similar Names Alone:**
   - Exact normalized display names (`+15`) or overlapping tokens (`+10`) without corroboration remain **`INSUFFICIENT_EVIDENCE`** (never `MODERATE_EVIDENCE` or `STRONG_EVIDENCE`).
3. **Avatar Reuse & Shared Public Infrastructure:**
   - Identical avatar digests (`+20`) remain `WEAK_INDICATOR`; shared domain references (`+10`) remain `INSUFFICIENT_EVIDENCE` because CDNs, hosting providers, and copied images do not establish common ownership.
4. **Evidence-Backed Strong Correlation & Source Deduplication (`independent_evidence_count`):**
   - `STRONG_EVIDENCE` (`score >= 70`) requires a corroborated direct indicator (`CorroboratedVerifiedEmail`, `ExactPublicProfileUrlMatch`, or `SharedPublicIdentifier`) backed by **at least 2 independent captured evidence sources** (deduplicating identical `evidence_id` values, identical payload `sha256` digests, and derived `parent_evidence_id` lineages so duplicate captures never inflate confidence) and **zero unresolved conflicts**. Single-artifact or uncaptured references are capped at `MODERATE_EVIDENCE`.
5. **Conflicting Evidence Preservation:**
   - Any contradiction (such as profiles carrying `DisjointVerifiedEmails` or same-platform `ConflictingAccountIdentifiers`) overrides positive weights and produces **`CONFLICTING_EVIDENCE`**, preserving conflicts in `conflicts`.

---

## 4. Cross-Platform Extraction, Review States & Unified Timeline (`extractor.rs`, `timeline.rs`)

- **`CrossPlatformExtractor`:** Extracts deduplicated `IntelEntity` nodes (via `deterministic_entity_id`), structural relationships (`canonical_relationship_id`), and timeline events across **Bluesky**, **Mastodon**, **Reddit**, **GitHub**, **NVD**, and **Evidence Imports** (`Finding` + `CollectionSnapshot` + `HistoricalActivity`).
- **`RelationshipReviewState`:** Relationships originate as `SUGGESTED` and never auto-promote to `ACCEPTED`. Authorized investigators record `InvestigatorDecision` entries (`ACCEPTED`, `REJECTED`, `NEEDS_REVIEW`) with attribution, UTC timestamp, and mandatory reason; `REJECTED` edges never silently resurrect on re-correlation.
- **`UnifiedTimelineBuilder`:** Merges `PublicPost`, `PublicComment`, `ProfileObservation`, `ContentEditConfirmed`, `HistoricalSnapshot`, `CollectionEvent`, `CorrelationEvent`, `ReviewDecisionEvent`, `ContentNoLongerVisible`, and `ConfirmedDeletion` events into a deterministic chronological timeline preserving unavailable source timestamps and distinguishing unconfirmed missing content (`confirmed_deletion == false`) from verified deletions.

---

## 4. Confidence Classifications

`CorrelationClassification` uses five explicit tiers:

- `STRONG_EVIDENCE`
- `MODERATE_EVIDENCE`
- `WEAK_INDICATOR`
- `INSUFFICIENT_EVIDENCE`
- `CONFLICTING_EVIDENCE`

**Important Disclaimer:** These are deterministic analytical assessments (`CorrelationScore::is_calibrated_probability() == false`, `proves_verified_identity() == false`), **never** calibrated statistical probabilities or legal conclusions.

---

## 5. Intelligence Graph (`graph.rs`)

`IntelligenceGraph` maintains an in-memory, `BTreeMap`-ordered graph isolated to a single `CaseId`:

- Enforces `anviksha_security::PolicyEngine`: `Permission::FindingManage` for `add_entity` / `add_relationship`; `Permission::FindingView` for `get_entity`, `connected_entities`, `relationship_evidence`, and `export_structured`.
- Rejects cross-case entities/edges (`CrossCaseBoundaryViolation`), duplicate IDs (`DuplicateEntity` / `DuplicateRelationship`), missing evidence (`MissingEvidence`), and dangling endpoints (`EntityNotFound`).
- `export_structured()` emits an `ExportedGraph` containing redacted entity descriptors, origin flags (`contains_public_osint_data`, `contains_authorized_private_data`), and evidence IDs without raw PII.

---

## 6. Testing & Known Limitations

Run unit tests in WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):

```bash
cargo test -p anviksha-intel
```

**Known Limitations:**
- Correlation rules inspect structured normalized attributes (`EntityValue`, `CollectionSnapshot`, `HistoricalActivity`, and `Finding` attributes); full-text NLP, biometric/perceptual image similarity, and live DNS/RDAP probing belong to future stages.
- `IntelligenceGraph` remains the in-memory graph abstraction inside `anviksha-intel`; persistent storage and transactional SQLite/PostgreSQL synchronization live in `anviksha-storage` (`IntelGraphRepository`) and `anviksha-engine`.
- Heuristic correlation weights (`0..=100`) are analytical triage indicators, not statistically calibrated likelihood ratios.
