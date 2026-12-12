//! # `anviksha-security` — Authorization, RBAC, Case Isolation & Audit Models
//!
//! Provides ANVIKSHA's least-privilege, default-deny security policy foundation:
//!
//! - **RBAC ([`rbac`]):** Explicit role-to-permission matrix for [`InvestigatorRole::Admin`],
//!   [`InvestigatorRole::LeadInvestigator`], [`InvestigatorRole::Analyst`], and
//!   [`InvestigatorRole::Auditor`].
//! - **Authentication Boundary ([`auth_boundary`]):** Minimal typed [`AccessContext`],
//!   [`AuthenticatedActor`], [`AuthenticationOutcome`], and [`RequestOrigin`].
//! - **Policy Engine ([`policy`]):** [`PolicyEngine`] enforcing default-deny, explicit
//!   permission checks (no Admin bypass), and strict case isolation.
//! - **Audit Event Models ([`audit`]):** Immutable, secret-safe [`AuditEvent`] models
//!   (in-memory domain records only; database persistence and hash-chaining are deferred).
//! - **Security Errors ([`error`]):** Safe, non-leaking [`SecurityError`].

pub mod audit;
pub mod auth_boundary;
pub mod error;
pub mod policy;
pub mod rbac;

pub use audit::{
    AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec, AuditMetadata,
    AuditResourceType,
};
pub use auth_boundary::{
    AccessContext, AuthenticatedActor, AuthenticationOutcome, ExternalIdentityClaim, RequestOrigin,
};
pub use error::{SecurityError, SecurityResult};
pub use policy::{
    AuthorizationDecision, AuthorizationRequest, DenialReason, PolicyEngine, ResourceScope,
};
pub use rbac::{role_has_permission, role_permissions, Permission};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-security`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-security",
        purpose: "RBAC, case-isolated policy engine, and secret-safe audit models",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use anviksha_config::AppEnvironment;
    use anviksha_core::{
        CaseId, InvestigatorId, InvestigatorIdentity, InvestigatorRole, Timestamp,
    };

    use super::*;

    fn ts() -> Timestamp {
        Timestamp::parse_utc_rfc3339("2026-12-11T15:00:00Z").expect("valid timestamp")
    }

    fn actor(id: &str, role: InvestigatorRole, active: bool) -> AuthenticatedActor {
        let identity = InvestigatorIdentity::new(
            InvestigatorId::new(id).expect("valid investigator id"),
            format!("user_{id}"),
            None,
            role,
            active,
        )
        .expect("valid identity");
        AuthenticatedActor::from_identity(identity)
    }

    fn ctx(
        id: &str,
        role: InvestigatorRole,
        cases: &[&str],
        active: bool,
        outcome: AuthenticationOutcome,
    ) -> AccessContext {
        let case_ids = cases
            .iter()
            .map(|c| CaseId::new(c).expect("valid case id"))
            .collect::<Vec<_>>();
        AccessContext::new(
            actor(id, role, active),
            outcome,
            case_ids,
            RequestOrigin::Api,
            ts(),
        )
    }

    fn engine() -> PolicyEngine {
        PolicyEngine::new(AppEnvironment::Production)
    }

    #[test]
    fn role_permission_matrix_matches_least_privilege_boundaries() {
        // Auditor: strictly read-only inspection
        assert!(role_has_permission(
            InvestigatorRole::Auditor,
            Permission::CaseView
        ));
        assert!(role_has_permission(
            InvestigatorRole::Auditor,
            Permission::EvidenceView
        ));
        assert!(role_has_permission(
            InvestigatorRole::Auditor,
            Permission::AuditLogView
        ));
        assert!(role_has_permission(
            InvestigatorRole::Auditor,
            Permission::SystemSettingsView
        ));
        for forbidden in [
            Permission::CaseCreate,
            Permission::CaseUpdate,
            Permission::CaseAssign,
            Permission::CaseClose,
            Permission::InvestigationManage,
            Permission::FindingManage,
            Permission::EvidenceUpload,
            Permission::EvidenceExport,
            Permission::ReportExport,
            Permission::ConnectorConfigure,
            Permission::InvestigatorManage,
            Permission::SystemSettingsManage,
            Permission::SecuritySettingsManage,
        ] {
            assert!(
                !role_has_permission(InvestigatorRole::Auditor, forbidden),
                "auditor must not hold {forbidden}"
            );
        }

        // Analyst: case work without admin/user/audit/raw evidence export
        assert!(role_has_permission(
            InvestigatorRole::Analyst,
            Permission::InvestigationManage
        ));
        assert!(role_has_permission(
            InvestigatorRole::Analyst,
            Permission::FindingManage
        ));
        assert!(role_has_permission(
            InvestigatorRole::Analyst,
            Permission::EvidenceUpload
        ));
        assert!(!role_has_permission(
            InvestigatorRole::Analyst,
            Permission::EvidenceExport
        ));
        assert!(!role_has_permission(
            InvestigatorRole::Analyst,
            Permission::CaseCreate
        ));
        assert!(!role_has_permission(
            InvestigatorRole::Analyst,
            Permission::AuditLogView
        ));

        // LeadInvestigator: case lifecycle + evidence export, no system/security/user admin
        assert!(role_has_permission(
            InvestigatorRole::LeadInvestigator,
            Permission::CaseCreate
        ));
        assert!(role_has_permission(
            InvestigatorRole::LeadInvestigator,
            Permission::EvidenceExport
        ));
        assert!(!role_has_permission(
            InvestigatorRole::LeadInvestigator,
            Permission::ConnectorConfigure
        ));
        assert!(!role_has_permission(
            InvestigatorRole::LeadInvestigator,
            Permission::SecuritySettingsManage
        ));

        // Admin: explicit full permission list
        for perm in Permission::ALL {
            assert!(
                role_has_permission(InvestigatorRole::Admin, *perm),
                "admin should explicitly hold {perm}"
            );
        }
    }

    #[test]
    fn default_deny_blocks_ungranted_and_global_case_permissions() {
        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let analyst = ctx(
            "inv-analyst",
            InvestigatorRole::Analyst,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );

        let deny = eng
            .evaluate(
                Some(&analyst),
                &AuthorizationRequest::for_case(Permission::CaseClose, case_a),
            )
            .expect("evaluation succeeds with deny");
        assert!(matches!(
            deny,
            AuthorizationDecision::Deny {
                reason: DenialReason::RoleLacksPermission,
                ..
            }
        ));

        // Even Admin cannot evaluate a case-scoped permission under ResourceScope::Global
        let admin = ctx(
            "inv-admin",
            InvestigatorRole::Admin,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );
        let global_bypass_attempt = eng
            .evaluate(
                Some(&admin),
                &AuthorizationRequest::global(Permission::EvidenceView),
            )
            .expect("evaluation returns explicit deny");
        assert!(matches!(
            global_bypass_attempt,
            AuthorizationDecision::Deny {
                reason: DenialReason::CaseScopeRequired,
                ..
            }
        ));
    }

    #[test]
    fn analyst_cannot_access_administrative_or_security_settings() {
        let eng = engine();
        let analyst = ctx(
            "inv-analyst",
            InvestigatorRole::Analyst,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );

        for perm in [
            Permission::SystemSettingsView,
            Permission::SystemSettingsManage,
            Permission::SecuritySettingsManage,
            Permission::ConnectorConfigure,
            Permission::InvestigatorView,
            Permission::InvestigatorManage,
            Permission::AuditLogView,
        ] {
            let err = eng
                .enforce(Some(&analyst), &AuthorizationRequest::global(perm))
                .expect_err("analyst must be denied administrative settings");
            assert!(matches!(err, SecurityError::AuthorizationDenied { .. }));
        }
    }

    #[test]
    fn auditor_cannot_modify_or_export_restricted_resources() {
        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let auditor = ctx(
            "inv-auditor",
            InvestigatorRole::Auditor,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );

        // Read-only access on authorized case is allowed
        let read_ok = eng
            .evaluate(
                Some(&auditor),
                &AuthorizationRequest::for_case(Permission::EvidenceView, case_a.clone()),
            )
            .expect("eval ok");
        assert!(read_ok.is_allowed());

        // Modification and restricted exports are denied
        for perm in [
            Permission::CaseUpdate,
            Permission::InvestigationManage,
            Permission::FindingManage,
            Permission::EvidenceUpload,
            Permission::EvidenceExport,
            Permission::ReportExport,
        ] {
            let decision = eng
                .evaluate(
                    Some(&auditor),
                    &AuthorizationRequest::for_case(perm, case_a.clone()),
                )
                .expect("eval ok");
            assert!(decision.is_denied(), "auditor must be denied {perm}");
        }
    }

    #[test]
    fn case_a_access_never_grants_case_b_access_for_any_role() {
        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let case_b = CaseId::new("case-b").expect("case-b");

        for role in [
            InvestigatorRole::Analyst,
            InvestigatorRole::LeadInvestigator,
            InvestigatorRole::Auditor,
            InvestigatorRole::Admin,
        ] {
            let member = ctx(
                "inv-1",
                role,
                &["case-a"],
                true,
                AuthenticationOutcome::Authenticated,
            );

            assert!(
                eng.evaluate(
                    Some(&member),
                    &AuthorizationRequest::for_case(Permission::CaseView, case_a.clone()),
                )
                .expect("eval ok")
                .is_allowed(),
                "role {role:?} should access assigned Case A"
            );

            let cross_case = eng
                .evaluate(
                    Some(&member),
                    &AuthorizationRequest::for_case(Permission::CaseView, case_b.clone()),
                )
                .expect("eval ok");
            assert!(
                matches!(
                    cross_case,
                    AuthorizationDecision::Deny {
                        reason: DenialReason::CaseAccessNotGranted,
                        ..
                    }
                ),
                "role {role:?} must NOT access unassigned Case B"
            );
        }
    }

    #[test]
    fn unauthorized_evidence_export_is_denied() {
        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let case_b = CaseId::new("case-b").expect("case-b");

        // Analyst assigned to Case A still lacks EvidenceExport permission
        let analyst = ctx(
            "inv-analyst",
            InvestigatorRole::Analyst,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );
        assert!(matches!(
            eng.enforce(
                Some(&analyst),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_a.clone()),
            ),
            Err(SecurityError::AuthorizationDenied {
                permission: Permission::EvidenceExport,
                ..
            })
        ));

        // LeadInvestigator assigned to Case A can export Case A, denied on Case B
        let lead = ctx(
            "inv-lead",
            InvestigatorRole::LeadInvestigator,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );
        assert!(eng
            .enforce(
                Some(&lead),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_a),
            )
            .is_ok());
        assert!(matches!(
            eng.enforce(
                Some(&lead),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_b),
            ),
            Err(SecurityError::AuthorizationDenied {
                permission: Permission::EvidenceExport,
                ..
            })
        ));
    }

    #[test]
    fn admin_permissions_are_explicitly_evaluated_without_bypass() {
        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let case_b = CaseId::new("case-b").expect("case-b");
        let admin = ctx(
            "inv-admin",
            InvestigatorRole::Admin,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );

        assert!(eng
            .enforce(
                Some(&admin),
                &AuthorizationRequest::global(Permission::SecuritySettingsManage),
            )
            .is_ok());
        assert!(eng
            .enforce(
                Some(&admin),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_a),
            )
            .is_ok());
        assert!(matches!(
            eng.enforce(
                Some(&admin),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_b),
            ),
            Err(SecurityError::AuthorizationDenied { .. })
        ));
    }

    #[test]
    fn missing_or_invalid_access_context_is_denied() {
        let eng = engine();
        let req = AuthorizationRequest::global(Permission::CaseCreate);

        assert!(matches!(
            eng.evaluate(None, &req),
            Err(SecurityError::MissingAccessContext)
        ));

        let inactive_admin = ctx(
            "inv-disabled",
            InvestigatorRole::Admin,
            &[],
            false,
            AuthenticationOutcome::Authenticated,
        );
        assert!(matches!(
            eng.evaluate(Some(&inactive_admin), &req),
            Err(SecurityError::InvalidAccessContext { .. })
        ));

        for outcome in [
            AuthenticationOutcome::Unauthenticated,
            AuthenticationOutcome::Expired,
            AuthenticationOutcome::Suspended,
        ] {
            let bad_ctx = ctx("inv-bad", InvestigatorRole::Admin, &[], true, outcome);
            assert!(matches!(
                eng.evaluate(Some(&bad_ctx), &req),
                Err(SecurityError::InvalidAccessContext { .. })
            ));
        }
    }

    #[test]
    fn audit_events_reject_secrets_and_raw_evidence_payloads() {
        let mut meta = AuditMetadata::new();
        for forbidden_key in [
            "api_key",
            "github_token",
            "db_password",
            "raw_evidence",
            "raw_payload",
            "client_secret",
        ] {
            assert!(
                matches!(
                    meta.insert(forbidden_key, "anything"),
                    Err(SecurityError::InvalidAuditData {
                        field: "metadata.key",
                        ..
                    })
                ),
                "audit metadata must reject key {forbidden_key}"
            );
        }

        let oversized = "x".repeat(257);
        assert!(matches!(
            meta.insert("note", &oversized),
            Err(SecurityError::InvalidAuditData {
                field: "metadata.value",
                ..
            })
        ));
        assert!(meta.insert("connector", "rdap").is_ok());

        let eng = engine();
        let case_a = CaseId::new("case-a").expect("case-a");
        let lead = ctx(
            "inv-lead",
            InvestigatorRole::LeadInvestigator,
            &["case-a"],
            true,
            AuthenticationOutcome::Authenticated,
        );
        let decision = eng
            .evaluate(
                Some(&lead),
                &AuthorizationRequest::for_case(Permission::EvidenceExport, case_a.clone()),
            )
            .expect("eval ok");

        let event = AuditEvent::from_decision(
            AuditEventId::new("evt-001").expect("valid id"),
            Some(&lead),
            &decision,
            Some("ev-900"),
            ts(),
            RequestOrigin::Cli,
            meta,
        )
        .expect("audit event should build");

        assert_eq!(event.decision(), AuditDecision::Allowed);
        assert_eq!(event.case_id(), Some(&case_a));
        assert_eq!(event.action(), AuditAction::EvidenceExported);
        assert_eq!(event.resource_type(), AuditResourceType::Evidence);
        assert_eq!(event.origin(), RequestOrigin::Api);
    }

    #[test]
    fn security_error_formatting_is_safe_and_descriptive() {
        let missing = SecurityError::MissingAccessContext.to_string();
        assert!(missing.contains("missing authenticated access context"));

        let denied = SecurityError::AuthorizationDenied {
            permission: Permission::SecuritySettingsManage,
            reason: DenialReason::RoleLacksPermission.as_str(),
        };
        let rendered = format!("{denied} | {denied:?}");
        assert!(rendered.contains("SECURITY_SETTINGS_MANAGE"));
        assert!(!rendered.contains("password"));
        assert!(!rendered.contains("token"));
    }

    #[test]
    fn external_identity_claim_prevents_empty_claims_and_keeps_issuer() {
        assert!(ExternalIdentityClaim::try_new("", "sub-1").is_err());
        assert!(ExternalIdentityClaim::try_new("https://idp.example", "   ").is_err());

        let c1 = ExternalIdentityClaim::try_new("https://idp-1.example/", "shared-sub")
            .expect("valid claim 1");
        let c2 = ExternalIdentityClaim::try_new("https://idp-2.example/", "shared-sub")
            .expect("valid claim 2");
        assert_eq!(c1.issuer(), "https://idp-1.example");
        assert_ne!(c1, c2);
    }
}
