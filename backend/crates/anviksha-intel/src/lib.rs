//! # `anviksha-intel` — Evidence-Backed Intelligence & Conservative Identity Correlation
//!
//! Analyzes collected findings into case-scoped entities, explicit relationships,
//! conservative correlation assessments, and an in-memory intelligence graph.
//!
//! ## Core Principles
//!
//! - **No Unverified Identity Claims:** Shared usernames, identical avatars, similar display
//!   names, and shared public infrastructure do **not** prove two accounts belong to the same
//!   person. Correlation alone never marks an identity as legally verified or merges entities.
//! - **Evidence Traceability:** Every [`IntelEntity`], [`IntelRelationship`], and
//!   [`CorrelationAssessment`] must reference one or more [`anviksha_core::EvidenceReference`]
//!   records.
//! - **Non-Probabilistic Classifications:** [`CorrelationScore`] is a bounded analytical
//!   heuristic (`0..=100`), never a calibrated probability; [`CorrelationClassification`]
//!   (`STRONG_EVIDENCE`, `MODERATE_EVIDENCE`, `WEAK_INDICATOR`, `INSUFFICIENT_EVIDENCE`,
//!   `CONFLICTING_EVIDENCE`) is an analytical assessment, never a legal conclusion.
//! - **Strict Case Isolation & Privacy:** Enforces `anviksha_security::PolicyEngine` checks,
//!   prevents cross-case data mixing, preserves `PUBLIC_OSINT` vs. `AUTHORIZED_PRIVATE` origins,
//!   and redacts sensitive identifiers in `Debug` output and graph exports.

pub mod correlation;
pub mod entity;
pub mod error;
pub mod graph;
pub mod relationship;

pub use correlation::{
    ConflictIndicator, ConflictKind, CorrelationAssessment, CorrelationEngine, CorrelationScore,
    CorrelationSignal, CorrelationSignalKind,
};
pub use entity::{EntityId, EntitySpec, EntityType, EntityValue, IntelEntity};
pub use error::{IntelError, IntelResult};
pub use graph::{ConnectedEntity, ExportedEdge, ExportedGraph, ExportedNode, IntelligenceGraph};
pub use relationship::{
    CorrelationClassification, IntelRelationship, RelationshipId, RelationshipSpec,
    RelationshipType,
};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-intel`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_evidence::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-intel",
        purpose: "Evidence-backed entity graph and conservative identity correlation",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use anviksha_config::AppEnvironment;
    use anviksha_core::{
        CaseId, ConfidenceAssessment, ConfidenceLevel, DataOrigin, EvidenceClassification,
        EvidenceId, EvidenceReference, InvestigatorId, InvestigatorIdentity, InvestigatorRole,
        Sha256Digest, SourceTimestamp, Timestamp, TimezoneInfo,
    };
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };

    use super::*;

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid utc timestamp")
    }

    fn digest(byte: char) -> Sha256Digest {
        let hex: String = std::iter::repeat_n(byte, 64).collect();
        Sha256Digest::parse(&hex).expect("valid sha256")
    }

    fn ev_ref(id: &str, ch: char) -> EvidenceReference {
        EvidenceReference::captured(
            EvidenceId::new(id).expect("ev id"),
            digest(ch),
            512,
            Some("application/json"),
            None,
        )
        .expect("evidence reference")
    }

    fn policy() -> PolicyEngine {
        PolicyEngine::new(AppEnvironment::Production)
    }

    fn access_ctx(role: InvestigatorRole, case_ids: &[&str]) -> AccessContext {
        let inv = InvestigatorIdentity::new(
            InvestigatorId::new("inv-intel-1").expect("inv id"),
            "intel_operator",
            None,
            role,
            true,
        )
        .expect("identity");
        let cases: Vec<CaseId> = case_ids
            .iter()
            .map(|c| CaseId::new(c).expect("case id"))
            .collect();
        AccessContext::new(
            AuthenticatedActor::from_identity(inv),
            AuthenticationOutcome::Authenticated,
            cases,
            RequestOrigin::Cli,
            ts("2026-12-12T03:00:00Z"),
        )
    }

    fn profile_entity(
        id: &str,
        case_id: &str,
        platform: &str,
        username: &str,
        display_name: Option<&str>,
        verified_emails: &[&str],
        avatar_sha: Option<&str>,
        linked_domains: &[&str],
        origin: DataOrigin,
        ev_id: &str,
        ev_char: char,
    ) -> IntelEntity {
        let url = format!(
            "https://{}.example.org/u/{}",
            platform.to_lowercase(),
            username
        );
        IntelEntity::try_new(EntitySpec {
            id: EntityId::new(id).expect("entity id"),
            case_id: CaseId::new(case_id).expect("case id"),
            value: EntityValue::social_profile(
                platform,
                username,
                display_name.map(ToOwned::to_owned),
                url,
                verified_emails.iter().map(|s| (*s).to_owned()).collect(),
                avatar_sha.map(ToOwned::to_owned),
                linked_domains.iter().map(|s| (*s).to_owned()).collect(),
            )
            .expect("valid profile"),
            first_observed: Some(ts("2026-01-01T00:00:00Z")),
            last_observed: Some(ts("2026-12-01T00:00:00Z")),
            evidence_refs: vec![ev_ref(ev_id, ev_char)],
            data_origin: origin,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Observed profile record")
                .expect("confidence"),
        })
        .expect("valid profile entity")
    }

    #[test]
    fn entity_creation_and_validation() {
        let case_a = CaseId::new("case-a").expect("case");
        let t1 = ts("2026-06-01T00:00:00Z");
        let t2 = ts("2026-05-01T00:00:00Z");

        assert!(EntityValue::email("not-an-email").is_err());
        assert!(EntityValue::phone_number("123").is_err());
        assert!(EntityValue::domain("https://bad/path").is_err());
        assert!(EntityId::new("../bad").is_err());

        // last_observed preceding first_observed must be rejected.
        let bad_times = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-bad-time").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::ip_address("198.51.100.10".parse::<IpAddr>().expect("ip")),
            first_observed: Some(t1),
            last_observed: Some(t2),
            evidence_refs: vec![ev_ref("ev-ip-1", '1')],
            data_origin: DataOrigin::PublicRegistry,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "DNS record")
                .expect("conf"),
        });
        assert!(matches!(bad_times, Err(IntelError::InvalidInput { .. })));

        // Valid pseudonymous PersonReference entity succeeds without PII claims.
        let subject = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-subject-1").expect("id"),
            case_id: case_a,
            value: EntityValue::person_reference("Subject-Alpha").expect("alias"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-sub-1", '2')],
            data_origin: DataOrigin::LegalSubmission,
            confidence: ConfidenceAssessment::new(
                ConfidenceLevel::Medium,
                "Case-scoped pseudonymous subject node",
            )
            .expect("conf"),
        })
        .expect("valid subject");
        assert_eq!(subject.entity_type(), EntityType::PersonReference);
        assert_eq!(
            subject.classification(),
            EvidenceClassification::AuthorizedPrivate
        );
    }

    #[test]
    fn relationship_validation() {
        let case_a = CaseId::new("case-a").expect("case");
        let e1 = EntityId::new("ent-1").expect("e1");
        let e2 = EntityId::new("ent-2").expect("e2");
        let obs = SourceTimestamp::available(ts("2026-12-10T10:00:00Z"), TimezoneInfo::Utc, None)
            .expect("ts");

        // Self-loop rejected.
        let self_loop = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-self").expect("rid"),
            case_id: case_a.clone(),
            relationship_type: RelationshipType::UsernameObservedOnProfile,
            source_entity_id: e1.clone(),
            target_entity_id: e1.clone(),
            evidence_refs: vec![ev_ref("ev-r1", 'a')],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Medium, "self check")
                .expect("conf"),
            classification: CorrelationClassification::WeakIndicator,
            observed_at: obs.clone(),
            data_origins: vec![DataOrigin::PublicWeb],
            explanation: "self link attempt".to_owned(),
        });
        assert!(matches!(self_loop, Err(IntelError::InvalidInput { .. })));

        // Empty explanation rejected.
        let blank_expl = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-blank").expect("rid"),
            case_id: case_a.clone(),
            relationship_type: RelationshipType::DomainResolvesToIp,
            source_entity_id: e1.clone(),
            target_entity_id: e2.clone(),
            evidence_refs: vec![ev_ref("ev-r2", 'b')],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "dns record")
                .expect("conf"),
            classification: CorrelationClassification::StrongEvidence,
            observed_at: obs.clone(),
            data_origins: vec![DataOrigin::PublicRegistry],
            explanation: "   ".to_owned(),
        });
        assert!(matches!(blank_expl, Err(IntelError::InvalidInput { .. })));

        // Valid relationship preserves all fields.
        let valid = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-ok").expect("rid"),
            case_id: case_a,
            relationship_type: RelationshipType::DomainResolvesToIp,
            source_entity_id: e1,
            target_entity_id: e2,
            evidence_refs: vec![ev_ref("ev-r3", 'c')],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "DNS A record observed")
                .expect("conf"),
            classification: CorrelationClassification::ModerateEvidence,
            observed_at: obs,
            data_origins: vec![DataOrigin::PublicRegistry],
            explanation: "Observed DNS A record resolution at collection time".to_owned(),
        })
        .expect("valid rel");
        assert!(!valid.classification().is_legal_conclusion());
        assert!(!valid.classification().proves_verified_identity());
    }

    #[test]
    fn same_username_across_different_profiles_is_weak_and_never_proves_identity() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");

        let p1 = profile_entity(
            "prof-1",
            "case-a",
            "GitHub",
            "river_fox",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-p1",
            'a',
        );
        let p2 = profile_entity(
            "prof-2",
            "case-a",
            "Mastodon",
            "@River_Fox",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-p2",
            'b',
        );

        let engine = CorrelationEngine::new();
        let results = engine
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1, p2],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("correlation succeeds");

        assert_eq!(results.len(), 1);
        let res = &results[0];
        assert_eq!(res.classification, CorrelationClassification::WeakIndicator);
        assert!(!res.claims_verified_identity());
        assert!(!res.merges_entities());
        assert!(!res.score.is_calibrated_probability());
    }

    #[test]
    fn similar_names_without_confirmation_remain_insufficient_or_weak() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");

        let p1 = profile_entity(
            "prof-name-1",
            "case-a",
            "ForumA",
            "alpha_one",
            Some("Aarav Sharma"),
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-n1",
            '1',
        );
        let p2 = profile_entity(
            "prof-name-2",
            "case-a",
            "ForumB",
            "beta_two",
            Some("Aarav Sharma"),
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-n2",
            '2',
        );

        let results = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1, p2],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("correlation succeeds");

        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].classification,
            CorrelationClassification::InsufficientEvidence
        );
        assert!(!results[0].claims_verified_identity());
    }

    #[test]
    fn evidence_backed_strong_correlation_vs_single_evidence_moderate_cap() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");

        // Multi-source corroborated verified email + username across 2 distinct evidence artifacts -> STRONG_EVIDENCE.
        let p1 = profile_entity(
            "prof-s1",
            "case-a",
            "GitHub",
            "dev_builder",
            Some("R. Nair"),
            &["builder@example.org"],
            None,
            &[],
            DataOrigin::AuthorizedApi,
            "ev-s1",
            'a',
        );
        let p2 = profile_entity(
            "prof-s2",
            "case-a",
            "GitLab",
            "dev_builder",
            Some("R. Nair"),
            &["builder@example.org"],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-s2",
            'b',
        );

        let strong = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1.clone(), p2],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("strong correlation");
        assert_eq!(strong.len(), 1);
        assert_eq!(
            strong[0].classification,
            CorrelationClassification::StrongEvidence
        );
        assert!(strong[0].score.value() >= 70);
        assert_eq!(strong[0].supporting_evidence.len(), 2);
        assert!(!strong[0].claims_verified_identity());
        assert!(!strong[0].merges_entities());

        // Same direct match backed by only 1 shared evidence ID is capped at MODERATE_EVIDENCE.
        let p2_same_ev = profile_entity(
            "prof-s2-single",
            "case-a",
            "GitLab",
            "dev_builder",
            None,
            &["builder@example.org"],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-s1",
            'a',
        );
        let capped = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1, p2_same_ev],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("single-evidence correlation");
        assert_eq!(
            capped[0].classification,
            CorrelationClassification::ModerateEvidence
        );
    }

    #[test]
    fn weak_indicator_and_shared_infrastructure_remain_conservative() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");

        // Avatar match alone -> WEAK_INDICATOR.
        let p1 = profile_entity(
            "prof-av-1",
            "case-a",
            "SiteX",
            "user_one",
            None,
            &[],
            Some("deadbeef"),
            &["shared-cdn.example.net"],
            DataOrigin::PublicWeb,
            "ev-av1",
            'c',
        );
        let p2 = profile_entity(
            "prof-av-2",
            "case-a",
            "SiteY",
            "user_two",
            None,
            &[],
            Some("deadbeef"),
            &["shared-cdn.example.net"],
            DataOrigin::PublicWeb,
            "ev-av2",
            'd',
        );

        let res = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1, p2],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("weak correlation");
        assert_eq!(
            res[0].classification,
            CorrelationClassification::WeakIndicator
        );
    }

    #[test]
    fn conflicting_evidence_is_preserved_and_overrides_shared_handle() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");

        let p1 = profile_entity(
            "prof-c1",
            "case-a",
            "ServiceA",
            "common_handle",
            Some("Sam Patel"),
            &["sam1@alpha.example.org"],
            None,
            &[],
            DataOrigin::AuthorizedApi,
            "ev-c1",
            '1',
        );
        let p2 = profile_entity(
            "prof-c2",
            "case-a",
            "ServiceB",
            "common_handle",
            Some("Sam Patel"),
            &["different@beta.example.org"],
            None,
            &[],
            DataOrigin::AuthorizedApi,
            "ev-c2",
            '2',
        );

        let res = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_id,
                &[p1, p2],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("conflict detection");
        assert_eq!(res.len(), 1);
        assert_eq!(
            res[0].classification,
            CorrelationClassification::ConflictingEvidence
        );
        assert_eq!(res[0].conflicts.len(), 1);
        assert_eq!(
            res[0].conflicts[0].kind,
            ConflictKind::DisjointVerifiedEmails
        );
    }

    #[test]
    fn missing_evidence_is_rejected_for_entities_and_relationships() {
        let case_a = CaseId::new("case-a").expect("case");
        let bad_ent = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-no-ev").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::username("no_ev_user").expect("u"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![],
            data_origin: DataOrigin::PublicWeb,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Low, "unverified")
                .expect("conf"),
        });
        assert!(matches!(bad_ent, Err(IntelError::MissingEvidence { .. })));

        let bad_rel = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("rel-no-ev").expect("rid"),
            case_id: case_a,
            relationship_type: RelationshipType::UsernameObservedOnProfile,
            source_entity_id: EntityId::new("e1").expect("e1"),
            target_entity_id: EntityId::new("e2").expect("e2"),
            evidence_refs: vec![],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Low, "missing").expect("conf"),
            classification: CorrelationClassification::InsufficientEvidence,
            observed_at: SourceTimestamp::unavailable(
                anviksha_core::TimestampUnavailableReason::NotExposedBySource,
            ),
            data_origins: vec![DataOrigin::PublicWeb],
            explanation: "no evidence test".to_owned(),
        });
        assert!(matches!(bad_rel, Err(IntelError::MissingEvidence { .. })));
    }

    #[test]
    fn duplicate_entity_and_relationship_ids_are_rejected() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_id = CaseId::new("case-a").expect("case");
        let mut graph = IntelligenceGraph::new(case_id.clone());

        let e1 = profile_entity(
            "dup-ent",
            "case-a",
            "GitHub",
            "u1",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-d1",
            'a',
        );
        let e2 = profile_entity(
            "other-ent",
            "case-a",
            "GitLab",
            "u2",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-d2",
            'b',
        );

        graph
            .add_entity(Some(&ctx), &pol, e1.clone())
            .expect("first insert");
        let dup_res = graph.add_entity(Some(&ctx), &pol, e1);
        assert!(matches!(dup_res, Err(IntelError::DuplicateEntity { .. })));

        graph
            .add_entity(Some(&ctx), &pol, e2)
            .expect("second entity");

        let rel = IntelRelationship::try_new(RelationshipSpec {
            id: RelationshipId::new("dup-rel").expect("rid"),
            case_id,
            relationship_type: RelationshipType::ProfilesShareObservedAttribute,
            source_entity_id: EntityId::new("dup-ent").expect("e1"),
            target_entity_id: EntityId::new("other-ent").expect("e2"),
            evidence_refs: vec![ev_ref("ev-dr1", 'c')],
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Low, "rel").expect("conf"),
            classification: CorrelationClassification::WeakIndicator,
            observed_at: SourceTimestamp::unavailable(
                anviksha_core::TimestampUnavailableReason::NotExposedBySource,
            ),
            data_origins: vec![DataOrigin::PublicWeb],
            explanation: "duplicate test".to_owned(),
        })
        .expect("rel");

        graph
            .add_relationship(Some(&ctx), &pol, rel.clone())
            .expect("first rel");
        let dup_rel_err = graph.add_relationship(Some(&ctx), &pol, rel);
        assert!(matches!(
            dup_rel_err,
            Err(IntelError::DuplicateRelationship { .. })
        ));
    }

    #[test]
    fn case_isolation_and_rbac_prevent_cross_case_access() {
        let pol = policy();
        let analyst_a = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let analyst_b = access_ctx(InvestigatorRole::Analyst, &["case-b"]);
        let auditor_a = access_ctx(InvestigatorRole::Auditor, &["case-a"]);

        let mut graph_a = IntelligenceGraph::new(CaseId::new("case-a").expect("case a"));
        let ent_a = profile_entity(
            "ent-a",
            "case-a",
            "GitHub",
            "alice",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-ca",
            '1',
        );
        let ent_b = profile_entity(
            "ent-b",
            "case-b",
            "GitHub",
            "bob",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-cb",
            '2',
        );

        graph_a
            .add_entity(Some(&analyst_a), &pol, ent_a.clone())
            .expect("analyst A can populate case A");

        // Cross-case entity rejected even by authorized Case A analyst.
        let cross_insert = graph_a.add_entity(Some(&analyst_a), &pol, ent_b.clone());
        assert!(matches!(
            cross_insert,
            Err(IntelError::CrossCaseBoundaryViolation { .. })
        ));

        // Analyst assigned only to Case B cannot read or mutate Case A graph or correlate Case A.
        let cross_read = graph_a.get_entity(Some(&analyst_b), &pol, ent_a.id());
        assert!(matches!(
            cross_read,
            Err(IntelError::AuthorizationDenied(_))
        ));

        let cross_corr = CorrelationEngine::new().correlate_case(
            Some(&analyst_b),
            &pol,
            &CaseId::new("case-a").expect("ca"),
            &[ent_a],
            ts("2026-12-12T03:05:00Z"),
        );
        assert!(matches!(
            cross_corr,
            Err(IntelError::AuthorizationDenied(_))
        ));

        // Missing AccessContext rejected.
        assert!(matches!(
            graph_a.export_structured(None, &pol),
            Err(IntelError::AuthorizationDenied(_))
        ));

        // Auditor can read Case A graph export, but cannot mutate Case A graph.
        assert!(graph_a.export_structured(Some(&auditor_a), &pol).is_ok());
        let auditor_write = graph_a.add_entity(Some(&auditor_a), &pol, ent_b);
        assert!(matches!(
            auditor_write,
            Err(IntelError::AuthorizationDenied(_))
        ));
    }

    #[test]
    fn sensitive_identifiers_are_redacted_in_debug_errors_and_exports() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_a = CaseId::new("case-a").expect("case");
        let mut graph = IntelligenceGraph::new(case_a.clone());

        let secret_email = "topsecret.person@hidden-org.example";
        let secret_phone = "+15550192837";
        let secret_handle = "covert_handle_77";
        let secret_alias = "Confidential Witness Name";

        let e_email = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-email").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::email(secret_email).expect("email"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-red-1", 'a')],
            data_origin: DataOrigin::AuthorizedApi,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "authorized mailbox")
                .expect("conf"),
        })
        .expect("email entity");

        let e_phone = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-phone").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::phone_number(secret_phone).expect("phone"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-red-2", 'b')],
            data_origin: DataOrigin::LegalSubmission,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "subscriber record")
                .expect("conf"),
        })
        .expect("phone entity");

        let e_person = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("ent-person").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::person_reference(secret_alias).expect("alias"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-red-3", 'c')],
            data_origin: DataOrigin::AccountOwnerExport,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::Medium, "alias").expect("conf"),
        })
        .expect("person");

        let e_prof = profile_entity(
            "ent-prof",
            "case-a",
            "GitHub",
            secret_handle,
            Some(secret_alias),
            &[secret_email],
            None,
            &[],
            DataOrigin::AuthorizedApi,
            "ev-red-4",
            'd',
        );

        for entity in [&e_email, &e_phone, &e_person, &e_prof] {
            let dbg = format!("{entity:?}");
            assert!(!dbg.contains(secret_email));
            assert!(!dbg.contains(secret_phone));
            assert!(!dbg.contains(secret_handle));
            assert!(!dbg.contains(secret_alias));
        }

        let corr = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_a,
                &[e_email.clone(), e_prof.clone()],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("corr");
        assert_eq!(corr.len(), 1);
        assert!(!corr[0].explanation.contains(secret_email));
        assert!(!corr[0].explanation.contains(secret_handle));

        graph.add_entity(Some(&ctx), &pol, e_email).expect("add");
        graph.add_entity(Some(&ctx), &pol, e_phone).expect("add");
        graph.add_entity(Some(&ctx), &pol, e_person).expect("add");
        graph.add_entity(Some(&ctx), &pol, e_prof).expect("add");

        let exported = graph.export_structured(Some(&ctx), &pol).expect("export");
        let json = serde_json::to_string(&exported).expect("json");
        assert!(!json.contains(secret_email));
        assert!(!json.contains(secret_phone));
        assert!(!json.contains(secret_handle));
        assert!(!json.contains(secret_alias));
    }

    #[test]
    fn graph_traversal_and_evidence_traceability() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_a = CaseId::new("case-a").expect("case");
        let mut graph = IntelligenceGraph::new(case_a.clone());

        let prof = profile_entity(
            "node-prof",
            "case-a",
            "GitHub",
            "octo_dev",
            None,
            &[],
            None,
            &["octo.example.org"],
            DataOrigin::PublicWeb,
            "ev-t1",
            'a',
        );
        let dom = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("node-dom").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::domain("octo.example.org").expect("dom"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-t2", 'b')],
            data_origin: DataOrigin::PublicRegistry,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "RDAP").expect("conf"),
        })
        .expect("dom");

        graph
            .add_entity(Some(&ctx), &pol, prof.clone())
            .expect("add prof");
        graph
            .add_entity(Some(&ctx), &pol, dom.clone())
            .expect("add dom");

        let rel_id = RelationshipId::new("rel-prof-dom").expect("rid");
        let rel = IntelRelationship::try_new(RelationshipSpec {
            id: rel_id.clone(),
            case_id: case_a,
            relationship_type: RelationshipType::ProfileLinkedToDomain,
            source_entity_id: prof.id().clone(),
            target_entity_id: dom.id().clone(),
            evidence_refs: vec![ev_ref("ev-t1", 'a'), ev_ref("ev-t2", 'b')],
            confidence: ConfidenceAssessment::new(
                ConfidenceLevel::Medium,
                "Profile bio domain URL",
            )
            .expect("conf"),
            classification: CorrelationClassification::WeakIndicator,
            observed_at: SourceTimestamp::available(
                ts("2026-12-12T03:00:00Z"),
                TimezoneInfo::Utc,
                None,
            )
            .expect("ts"),
            data_origins: vec![DataOrigin::PublicWeb, DataOrigin::PublicRegistry],
            explanation: "Profile bio references external domain".to_owned(),
        })
        .expect("rel");

        graph
            .add_relationship(Some(&ctx), &pol, rel)
            .expect("add rel");

        // Traverse outgoing from prof -> dom, and incoming from dom -> prof.
        let out = graph
            .connected_entities(Some(&ctx), &pol, prof.id())
            .expect("connected from prof");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].entity.id(), dom.id());

        let inc = graph
            .connected_entities(Some(&ctx), &pol, dom.id())
            .expect("connected from dom");
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].entity.id(), prof.id());

        let trace = graph
            .relationship_evidence(Some(&ctx), &pol, &rel_id)
            .expect("trace evidence");
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].evidence_id().as_str(), "ev-t1");
        assert_eq!(trace[1].evidence_id().as_str(), "ev-t2");
    }

    #[test]
    fn public_osint_and_authorized_private_origins_stay_distinct() {
        let pol = policy();
        let ctx = access_ctx(InvestigatorRole::Analyst, &["case-a"]);
        let case_a = CaseId::new("case-a").expect("case");

        let pub_a = profile_entity(
            "pub-1",
            "case-a",
            "GitHub",
            "open_handle",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicWeb,
            "ev-o1",
            '1',
        );
        let pub_b = profile_entity(
            "pub-2",
            "case-a",
            "GitLab",
            "open_handle",
            None,
            &[],
            None,
            &[],
            DataOrigin::PublicRegistry,
            "ev-o2",
            '2',
        );
        let priv_email = IntelEntity::try_new(EntitySpec {
            id: EntityId::new("priv-1").expect("id"),
            case_id: case_a.clone(),
            value: EntityValue::social_profile(
                "AuthPortal",
                "open_handle",
                None,
                "https://auth.example.org/u/open_handle",
                vec![],
                None,
                vec![],
            )
            .expect("profile"),
            first_observed: None,
            last_observed: None,
            evidence_refs: vec![ev_ref("ev-o3", '3')],
            data_origin: DataOrigin::AccountOwnerExport,
            confidence: ConfidenceAssessment::new(ConfidenceLevel::High, "Owner export")
                .expect("conf"),
        })
        .expect("priv");

        let assessments = CorrelationEngine::new()
            .correlate_case(
                Some(&ctx),
                &pol,
                &case_a,
                &[pub_a.clone(), pub_b.clone(), priv_email.clone()],
                ts("2026-12-12T03:05:00Z"),
            )
            .expect("origins preserved");
        assert_eq!(assessments.len(), 3);

        // pub_a <-> pub_b stays PUBLIC_OSINT.
        assert_eq!(
            assessments[0].evidence_classification(),
            EvidenceClassification::PublicOsint
        );
        // Any correlation involving AccountOwnerExport is classified AUTHORIZED_PRIVATE and flags mixed origins.
        assert_eq!(
            assessments[1].evidence_classification(),
            EvidenceClassification::AuthorizedPrivate
        );
        assert!(assessments[1]
            .suggested_relationship
            .as_ref()
            .expect("rel")
            .has_mixed_origins());

        let mut graph = IntelligenceGraph::new(case_a);
        graph.add_entity(Some(&ctx), &pol, pub_a).expect("add");
        graph.add_entity(Some(&ctx), &pol, priv_email).expect("add");
        let rel = assessments[1].suggested_relationship.clone().expect("rel");
        graph
            .add_relationship(Some(&ctx), &pol, rel)
            .expect("add rel");

        let exported = graph.export_structured(Some(&ctx), &pol).expect("export");
        assert!(exported.contains_public_osint_data);
        assert!(exported.contains_authorized_private_data);
        assert_eq!(
            exported.edges[0].data_origin_classification,
            "AUTHORIZED_PRIVATE"
        );
    }
}
