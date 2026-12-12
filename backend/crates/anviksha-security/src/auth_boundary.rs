//! Minimal authentication boundary and request access context models.
//!
//! No password hashing, JWT parsing, session stores, or login endpoints are
//! implemented in this module; those belong to later authentication stages.

use std::collections::BTreeSet;

use anviksha_core::{CaseId, InvestigatorId, InvestigatorIdentity, InvestigatorRole, Timestamp};

/// Entrypoint from which an authorization request originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestOrigin {
    Cli,
    Api,
    InternalSystem,
}

impl RequestOrigin {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Cli => "CLI",
            Self::Api => "API",
            Self::InternalSystem => "INTERNAL_SYSTEM",
        }
    }
}

/// Minimal outcome of an upstream authentication boundary check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationOutcome {
    Authenticated,
    Unauthenticated,
    Expired,
    Suspended,
}

/// Authenticated actor identity wrapping `anviksha-core`'s `InvestigatorIdentity`.
///
/// Contains zero secret material (no passwords, hashes, or session tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    identity: InvestigatorIdentity,
}

impl AuthenticatedActor {
    /// Wraps a validated `InvestigatorIdentity` without duplicating identity models.
    pub fn from_identity(identity: InvestigatorIdentity) -> Self {
        Self { identity }
    }

    pub fn id(&self) -> &InvestigatorId {
        self.identity.id()
    }

    pub fn username(&self) -> &str {
        self.identity.username()
    }

    pub fn role(&self) -> InvestigatorRole {
        self.identity.role()
    }

    pub fn is_active(&self) -> bool {
        self.identity.is_active()
    }

    pub fn identity(&self) -> &InvestigatorIdentity {
        &self.identity
    }
}

/// Immutable security context representing who is acting, how they entered,
/// and which cases they are explicitly authorized to access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessContext {
    actor: AuthenticatedActor,
    auth_outcome: AuthenticationOutcome,
    authorized_cases: BTreeSet<CaseId>,
    origin: RequestOrigin,
    evaluated_at: Timestamp,
}

impl AccessContext {
    /// Constructs a security access context with explicit case-level grants.
    pub fn new(
        actor: AuthenticatedActor,
        auth_outcome: AuthenticationOutcome,
        authorized_cases: impl IntoIterator<Item = CaseId>,
        origin: RequestOrigin,
        evaluated_at: Timestamp,
    ) -> Self {
        Self {
            actor,
            auth_outcome,
            authorized_cases: authorized_cases.into_iter().collect(),
            origin,
            evaluated_at,
        }
    }

    pub fn actor(&self) -> &AuthenticatedActor {
        &self.actor
    }

    pub const fn auth_outcome(&self) -> AuthenticationOutcome {
        self.auth_outcome
    }

    pub fn authorized_cases(&self) -> &BTreeSet<CaseId> {
        &self.authorized_cases
    }

    pub const fn origin(&self) -> RequestOrigin {
        self.origin
    }

    pub const fn evaluated_at(&self) -> Timestamp {
        self.evaluated_at
    }

    /// Returns true only if `case_id` is explicitly listed in the actor's authorized cases.
    pub fn is_authorized_for_case(&self, case_id: &CaseId) -> bool {
        self.authorized_cases.contains(case_id)
    }
}

/// Validated external OIDC identity key (`issuer` + `subject`) bound to a provisioned investigator.
///
/// Always tracks `issuer` alongside `subject` to prevent cross-issuer identity collisions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalIdentityClaim {
    issuer: String,
    subject: String,
}

impl ExternalIdentityClaim {
    pub fn try_new(
        issuer: impl AsRef<str>,
        subject: impl AsRef<str>,
    ) -> crate::SecurityResult<Self> {
        let iss = issuer.as_ref().trim().trim_end_matches('/');
        let sub = subject.as_ref().trim();
        if iss.is_empty() || iss.len() > 256 || iss.chars().any(char::is_control) {
            return Err(crate::SecurityError::InvalidAccessContext {
                reason: "OIDC issuer claim must be 1..=256 non-control characters",
            });
        }
        if sub.is_empty() || sub.len() > 256 || sub.chars().any(char::is_control) {
            return Err(crate::SecurityError::InvalidAccessContext {
                reason: "OIDC subject claim must be 1..=256 non-control characters",
            });
        }
        Ok(Self {
            issuer: iss.to_owned(),
            subject: sub.to_owned(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }
}
