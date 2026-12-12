//! Authentication boundary abstraction for `anviksha-api`.
//!
//! No hardcoded credentials, default admin passwords, or production authentication bypasses
//! exist here. Production deployments use `OidcJwtAuthenticator` when valid OIDC configuration
//! is supplied, or fail closed via `ProductionUnconfiguredAuthProvider` when unconfigured.

use async_trait::async_trait;
use axum::http::HeaderMap;

use anviksha_security::AccessContext;

use crate::error::ApiError;

/// Resolves an authenticated principal from incoming HTTP request headers.
///
/// Implementations must derive investigator identity and role from verified authentication
/// material and database-managed bindings rather than trusting client-supplied request fields.
#[async_trait]
pub trait AuthProvider: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<AccessContext, ApiError>;
}

/// Default fail-closed authentication provider when OIDC is not configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProductionUnconfiguredAuthProvider;

#[async_trait]
impl AuthProvider for ProductionUnconfiguredAuthProvider {
    async fn authenticate(&self, _headers: &HeaderMap) -> Result<AccessContext, ApiError> {
        Err(ApiError::Unauthenticated {
            message: "authentication provider is not configured; protected access denied",
        })
    }
}

/// Test-only bearer token registry mapping opaque test tokens to pre-built [`AccessContext`]s.
///
/// Compiled exclusively under `#[cfg(test)]` so test tokens cannot exist in production builds.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct TestPrincipalAuthProvider {
    principals: std::collections::BTreeMap<String, AccessContext>,
}

#[cfg(test)]
impl TestPrincipalAuthProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_token(&mut self, token: impl Into<String>, ctx: AccessContext) {
        self.principals.insert(token.into(), ctx);
    }
}

#[cfg(test)]
#[async_trait]
impl AuthProvider for TestPrincipalAuthProvider {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<AccessContext, ApiError> {
        let auth_header = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(ApiError::Unauthenticated {
                message: "missing Authorization header",
            })?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(ApiError::Unauthenticated {
                message: "Authorization header must use Bearer scheme",
            })?;

        self.principals
            .get(token)
            .cloned()
            .ok_or(ApiError::Unauthenticated {
                message: "invalid or unknown bearer token",
            })
    }
}
