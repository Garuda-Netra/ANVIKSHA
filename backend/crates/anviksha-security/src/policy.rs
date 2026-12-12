//! Default-deny, case-isolated authorization policy engine.

use anviksha_config::AppEnvironment;
use anviksha_core::CaseId;

use crate::auth_boundary::{AccessContext, AuthenticationOutcome};
use crate::error::{SecurityError, SecurityResult};
use crate::rbac::{role_has_permission, Permission};

/// Target scope of an authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourceScope {
    /// Non-case-specific global action (such as system settings or creating a new case).
    Global,
    /// Action targeting a resource strictly owned by a specific case boundary.
    Case(CaseId),
}

/// Request submitted to the authorization policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub permission: Permission,
    pub scope: ResourceScope,
}

impl AuthorizationRequest {
    pub fn global(permission: Permission) -> Self {
        Self {
            permission,
            scope: ResourceScope::Global,
        }
    }

    pub fn for_case(permission: Permission, case_id: CaseId) -> Self {
        Self {
            permission,
            scope: ResourceScope::Case(case_id),
        }
    }
}

/// Safe, structured reason explaining why an authorization request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialReason {
    RoleLacksPermission,
    CaseAccessNotGranted,
    CaseScopeRequired,
}

impl DenialReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RoleLacksPermission => "actor role is not granted the requested permission",
            Self::CaseAccessNotGranted => "actor is not authorized for the target case",
            Self::CaseScopeRequired => "requested permission requires an explicit case scope",
        }
    }
}

/// Structured result of policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allow {
        permission: Permission,
        scope: ResourceScope,
    },
    Deny {
        permission: Permission,
        scope: ResourceScope,
        reason: DenialReason,
    },
}

impl AuthorizationDecision {
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }

    pub const fn permission(&self) -> Permission {
        match self {
            Self::Allow { permission, .. } | Self::Deny { permission, .. } => *permission,
        }
    }

    pub fn scope(&self) -> &ResourceScope {
        match self {
            Self::Allow { scope, .. } | Self::Deny { scope, .. } => scope,
        }
    }
}

/// Default-deny authorization evaluator enforcing explicit RBAC and strict case isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyEngine {
    environment: AppEnvironment,
}

impl PolicyEngine {
    /// Creates a policy engine bound to the active runtime environment.
    pub const fn new(environment: AppEnvironment) -> Self {
        Self { environment }
    }

    pub const fn environment(&self) -> AppEnvironment {
        self.environment
    }

    /// Evaluates an authorization request with default-deny and strict case isolation.
    ///
    /// Rules enforced in order:
    /// 1. Missing or invalid/inactive access context fails with `SecurityError`.
    /// 2. Actor's role must explicitly hold the requested `Permission` (no Admin bypass).
    /// 3. Case-scoped permissions cannot be checked under `ResourceScope::Global`.
    /// 4. `ResourceScope::Case(id)` requires `id` to be present in `context.authorized_cases()`.
    pub fn evaluate(
        &self,
        context: Option<&AccessContext>,
        request: &AuthorizationRequest,
    ) -> SecurityResult<AuthorizationDecision> {
        let ctx = context.ok_or(SecurityError::MissingAccessContext)?;
        validate_access_context(ctx)?;

        // Explicit RBAC lookup for every role including Admin (no bypass).
        if !role_has_permission(ctx.actor().role(), request.permission) {
            return Ok(AuthorizationDecision::Deny {
                permission: request.permission,
                scope: request.scope.clone(),
                reason: DenialReason::RoleLacksPermission,
            });
        }

        // Prevent bypassing case isolation by passing ResourceScope::Global on a case permission.
        if request.permission.requires_case_scope()
            && matches!(request.scope, ResourceScope::Global)
        {
            return Ok(AuthorizationDecision::Deny {
                permission: request.permission,
                scope: request.scope.clone(),
                reason: DenialReason::CaseScopeRequired,
            });
        }

        // Enforce strict case isolation for all roles, including Admin.
        if let ResourceScope::Case(ref target_case) = request.scope {
            if !ctx.is_authorized_for_case(target_case) {
                return Ok(AuthorizationDecision::Deny {
                    permission: request.permission,
                    scope: request.scope.clone(),
                    reason: DenialReason::CaseAccessNotGranted,
                });
            }
        }

        Ok(AuthorizationDecision::Allow {
            permission: request.permission,
            scope: request.scope.clone(),
        })
    }

    /// Evaluates a request and maps any denial directly to `SecurityError::AuthorizationDenied`.
    pub fn enforce(
        &self,
        context: Option<&AccessContext>,
        request: &AuthorizationRequest,
    ) -> SecurityResult<AuthorizationDecision> {
        let decision = self.evaluate(context, request)?;
        match decision {
            AuthorizationDecision::Allow { .. } => Ok(decision),
            AuthorizationDecision::Deny {
                permission, reason, ..
            } => Err(SecurityError::AuthorizationDenied {
                permission,
                reason: reason.as_str(),
            }),
        }
    }
}

fn validate_access_context(ctx: &AccessContext) -> SecurityResult<()> {
    match ctx.auth_outcome() {
        AuthenticationOutcome::Authenticated => {}
        AuthenticationOutcome::Unauthenticated => {
            return Err(SecurityError::InvalidAccessContext {
                reason: "actor is not authenticated",
            });
        }
        AuthenticationOutcome::Expired => {
            return Err(SecurityError::InvalidAccessContext {
                reason: "authentication context has expired",
            });
        }
        AuthenticationOutcome::Suspended => {
            return Err(SecurityError::InvalidAccessContext {
                reason: "actor authentication is suspended",
            });
        }
    }

    if !ctx.actor().is_active() {
        return Err(SecurityError::InvalidAccessContext {
            reason: "investigator account is inactive",
        });
    }

    Ok(())
}
