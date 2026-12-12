//! Standards-based OIDC/JWT bearer authentication, trusted JWKS caching/rotation,
//! database investigator mapping, and security audit logging.
//!
//! ## Session, Expiration, Logout & Revocation Boundaries
//!
//! Because `OidcJwtAuthenticator` validates stateless OIDC JWT bearer tokens against cached
//! JWKS public keys, ANVIKSHA currently relies on **token expiration (`exp`) + short TTLs**.
//! Server-side JWT revocation (token introspection / blocklist) and OP back-channel logout are
//! **not** implemented yet and are intentionally not claimed.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::redirect::Policy;
use serde::Deserialize;
use tokio::sync::RwLock;

use anviksha_config::{OidcConfig, OidcSigningAlgorithm};
use anviksha_core::{CaseId, InvestigatorId, InvestigatorRole, Timestamp};
use anviksha_security::{
    AccessContext, AuditAction, AuditDecision, AuditEvent, AuditEventId, AuditEventSpec,
    AuditMetadata, AuditResourceType, AuthenticatedActor, AuthenticationOutcome,
    AuthorizationRequest, ExternalIdentityClaim, Permission, PolicyEngine, RequestOrigin,
};
use anviksha_storage::{
    AuditRepository, CaseMembershipRepository, DatabasePool, IdentityMappingRepository,
    StorageError,
};

use crate::auth::AuthProvider;
use crate::error::ApiError;

const MAX_BEARER_TOKEN_BYTES: usize = 8192;
const MAX_JWKS_RESPONSE_BYTES: usize = 262_144; // 256 KiB

/// OIDC ID/Access token claims validated on every protected API request.
///
/// Roles are intentionally NOT accepted from token claims; ANVIKSHA loads investigator
/// role, active flag, and case memberships strictly from its local database.
#[derive(Debug, Deserialize)]
struct VerifiedJwtClaims {
    iss: String,
    sub: String,
    #[allow(dead_code)]
    exp: u64,
    #[allow(dead_code)]
    nbf: Option<u64>,
    #[allow(dead_code)]
    aud: serde_json::Value,
}

/// Abstract JWKS provider enabling deterministic testing without live IdP network calls.
#[async_trait]
pub trait JwksSource: Send + Sync {
    async fn fetch_jwks(&self) -> Result<JwkSet, ApiError>;
}

/// HTTPS JWKS fetcher pinned strictly to the statically configured `OidcConfig.jwks_url()`.
///
/// Disables HTTP redirects and caps payload size so untrusted tokens can never steer
/// key resolution toward arbitrary URLs.
pub struct HttpJwksSource {
    client: reqwest::Client,
    jwks_url: String,
}

impl HttpJwksSource {
    pub fn try_new(config: &OidcConfig) -> Result<Self, ApiError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(Policy::none())
            .build()
            .map_err(|_| ApiError::InternalError)?;

        Ok(Self {
            client,
            jwks_url: config.jwks_url().to_owned(),
        })
    }
}

#[async_trait]
impl JwksSource for HttpJwksSource {
    async fn fetch_jwks(&self) -> Result<JwkSet, ApiError> {
        let resp = self.client.get(&self.jwks_url).send().await.map_err(|_| {
            ApiError::Unauthenticated {
                message: "identity provider JWKS endpoint is unavailable",
            }
        })?;

        if !resp.status().is_success() {
            return Err(ApiError::Unauthenticated {
                message: "identity provider JWKS endpoint returned non-success status",
            });
        }

        if let Some(len) = resp.content_length() {
            if len > MAX_JWKS_RESPONSE_BYTES as u64 {
                return Err(ApiError::Unauthenticated {
                    message: "identity provider JWKS response exceeded maximum permitted size",
                });
            }
        }

        let bytes = resp.bytes().await.map_err(|_| ApiError::Unauthenticated {
            message: "failed to read identity provider JWKS payload",
        })?;
        if bytes.len() > MAX_JWKS_RESPONSE_BYTES {
            return Err(ApiError::Unauthenticated {
                message: "identity provider JWKS payload exceeded maximum permitted size",
            });
        }

        serde_json::from_slice::<JwkSet>(&bytes).map_err(|_| ApiError::Unauthenticated {
            message: "invalid JWKS format returned by identity provider",
        })
    }
}

#[derive(Default)]
struct JwksCacheState {
    keys: BTreeMap<String, Jwk>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
}

/// Bounded JWKS cache supporting safe key rotation and minimum refresh throttling.
pub struct BoundedJwksCache {
    source: Arc<dyn JwksSource>,
    ttl: Duration,
    min_refresh_interval: Duration,
    max_keys: usize,
    state: RwLock<JwksCacheState>,
}

impl BoundedJwksCache {
    pub fn new(config: &OidcConfig, source: Arc<dyn JwksSource>) -> Self {
        Self {
            source,
            ttl: Duration::from_secs(config.jwks_cache_ttl_secs()),
            min_refresh_interval: Duration::from_secs(config.jwks_min_refresh_duration_secs()),
            max_keys: config.jwks_max_keys(),
            state: RwLock::new(JwksCacheState::default()),
        }
    }

    pub async fn resolve_key(&self, kid: &str) -> Result<Jwk, ApiError> {
        let now = Instant::now();
        {
            let guard = self.state.read().await;
            let cache_fresh = guard
                .fetched_at
                .is_some_and(|t| now.saturating_duration_since(t) < self.ttl);
            if cache_fresh {
                if let Some(jwk) = guard.keys.get(kid) {
                    return Ok(jwk.clone());
                }
            }
        }

        // Write lock for refresh; re-check throttle to protect IdP against `kid` flood attacks.
        let mut guard = self.state.write().await;
        let now2 = Instant::now();
        let cache_fresh = guard
            .fetched_at
            .is_some_and(|t| now2.saturating_duration_since(t) < self.ttl);
        if cache_fresh {
            if let Some(jwk) = guard.keys.get(kid) {
                return Ok(jwk.clone());
            }
        }

        let throttled = guard
            .last_refresh_attempt
            .is_some_and(|last| now2.saturating_duration_since(last) < self.min_refresh_interval);

        if throttled {
            return guard
                .keys
                .get(kid)
                .cloned()
                .ok_or(ApiError::Unauthenticated {
                    message: "unknown signing key and JWKS refresh throttled",
                });
        }

        guard.last_refresh_attempt = Some(now2);
        let jwk_set = self.source.fetch_jwks().await?;

        let mut next_map = BTreeMap::new();
        for jwk in jwk_set.keys.into_iter().take(self.max_keys) {
            if let Some(ref key_id) = jwk.common.key_id {
                let cleaned = key_id.trim();
                if !cleaned.is_empty() {
                    next_map.insert(cleaned.to_owned(), jwk);
                }
            }
        }

        guard.keys = next_map;
        guard.fetched_at = Some(Instant::now());

        guard
            .keys
            .get(kid)
            .cloned()
            .ok_or(ApiError::Unauthenticated {
                message: "token key identifier not present in trusted JWKS",
            })
    }

    #[cfg(test)]
    pub(crate) async fn clear_throttle_for_test(&self) {
        let mut guard = self.state.write().await;
        guard.last_refresh_attempt = None;
    }
}

/// Standards-based OIDC JWT authenticator enforcing signature, claims, database investigator
/// mapping, case membership loading, and secret-free security audit persistence.
pub struct OidcJwtAuthenticator {
    pool: DatabasePool,
    config: OidcConfig,
    jwks_cache: BoundedJwksCache,
    audit_seq: AtomicU64,
}

impl OidcJwtAuthenticator {
    pub fn new(pool: DatabasePool, config: OidcConfig, jwks_source: Arc<dyn JwksSource>) -> Self {
        let jwks_cache = BoundedJwksCache::new(&config, jwks_source);
        Self {
            pool,
            config,
            jwks_cache,
            audit_seq: AtomicU64::new(1),
        }
    }

    pub fn from_config_http(pool: DatabasePool, config: OidcConfig) -> Result<Self, ApiError> {
        let src = Arc::new(HttpJwksSource::try_new(&config)?);
        Ok(Self::new(pool, config, src))
    }

    #[cfg(test)]
    pub(crate) async fn reset_jwks_throttle_for_test(&self) {
        self.jwks_cache.clear_throttle_for_test().await;
    }

    fn next_audit_id(&self, tag: &str) -> Result<AuditEventId, ApiError> {
        let seq = self.audit_seq.fetch_add(1, Ordering::Relaxed);
        AuditEventId::new(format!("auth-{tag}-{seq}")).map_err(|_| ApiError::InternalError)
    }

    async fn emit_auth_audit(
        &self,
        actor_id: Option<InvestigatorId>,
        action: AuditAction,
        resource_id: Option<String>,
        decision: AuditDecision,
        reason: &str,
        extra_meta: &[(&str, &str)],
    ) -> Result<(), ApiError> {
        let ts = Timestamp::now_utc()?;
        let event_id = self.next_audit_id("ev")?;
        let mut metadata = AuditMetadata::new();
        for (k, v) in extra_meta {
            metadata.insert(k, v).map_err(|_| ApiError::InternalError)?;
        }

        let event = AuditEvent::try_new(AuditEventSpec {
            event_id,
            actor_id,
            action,
            resource_type: AuditResourceType::Authentication,
            resource_id,
            case_id: None,
            decision,
            timestamp: ts,
            reason: reason.to_owned(),
            origin: RequestOrigin::Api,
            metadata,
        })
        .map_err(|_| ApiError::InternalError)?;

        AuditRepository::append(&self.pool, &event)
            .await
            .map_err(ApiError::from)
    }
}

#[async_trait]
impl AuthProvider for OidcJwtAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<AccessContext, ApiError> {
        let token = match extract_bearer_token(headers) {
            Ok(t) => t,
            Err(err) => {
                let _ = self
                    .emit_auth_audit(
                        None,
                        AuditAction::AuthenticationFailed,
                        None,
                        AuditDecision::Denied,
                        "missing or malformed bearer Authorization header",
                        &[],
                    )
                    .await;
                return Err(err);
            }
        };

        let header = match decode_header(token) {
            Ok(h) => h,
            Err(_) => {
                let _ = self
                    .emit_auth_audit(
                        None,
                        AuditAction::AuthenticationFailed,
                        None,
                        AuditDecision::Denied,
                        "malformed JWT header",
                        &[],
                    )
                    .await;
                return Err(ApiError::Unauthenticated {
                    message: "malformed bearer JWT",
                });
            }
        };

        // Never trust embedded keys or token-supplied JWKS/x509 URLs.
        if header.jku.is_some() || header.x5u.is_some() || header.jwk.is_some() {
            self.emit_auth_audit(
                None,
                AuditAction::AuthenticationFailed,
                None,
                AuditDecision::Denied,
                "rejected token carrying untrusted header key URL or embedded JWK",
                &[],
            )
            .await?;
            return Err(ApiError::Unauthenticated {
                message: "untrusted JWT header parameters are prohibited",
            });
        }

        let allowed_jwt_algs: Vec<Algorithm> = self
            .config
            .allowed_algorithms()
            .iter()
            .map(to_jwt_alg)
            .collect();

        if !allowed_jwt_algs.contains(&header.alg) {
            self.emit_auth_audit(
                None,
                AuditAction::AuthenticationFailed,
                None,
                AuditDecision::Denied,
                "rejected unsupported or disallowed JWT signing algorithm",
                &[("alg", alg_label(header.alg))],
            )
            .await?;
            return Err(ApiError::Unauthenticated {
                message: "unsupported JWT signing algorithm",
            });
        }

        let kid = match header
            .kid
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            Some(k) => k,
            None => {
                self.emit_auth_audit(
                    None,
                    AuditAction::AuthenticationFailed,
                    None,
                    AuditDecision::Denied,
                    "JWT missing required key identifier (kid)",
                    &[],
                )
                .await?;
                return Err(ApiError::Unauthenticated {
                    message: "JWT missing required kid header",
                });
            }
        };

        let jwk = match self.jwks_cache.resolve_key(kid).await {
            Ok(k) => k,
            Err(err) => {
                self.emit_auth_audit(
                    None,
                    AuditAction::AuthenticationFailed,
                    Some(kid.chars().take(64).collect()),
                    AuditDecision::Denied,
                    "failed to resolve trusted JWKS signing key for kid",
                    &[],
                )
                .await?;
                return Err(err);
            }
        };

        if let Some(jwk_alg) = jwk.common.key_algorithm {
            if !jwk_alg_matches(jwk_alg, header.alg) {
                self.emit_auth_audit(
                    None,
                    AuditAction::AuthenticationFailed,
                    Some(kid.chars().take(64).collect()),
                    AuditDecision::Denied,
                    "JWT header algorithm does not match JWK key algorithm",
                    &[("alg", alg_label(header.alg))],
                )
                .await?;
                return Err(ApiError::Unauthenticated {
                    message: "JWT algorithm does not match signing key",
                });
            }
        }

        let decoding_key = match DecodingKey::from_jwk(&jwk) {
            Ok(k) => k,
            Err(_) => {
                self.emit_auth_audit(
                    None,
                    AuditAction::AuthenticationFailed,
                    None,
                    AuditDecision::Denied,
                    "trusted JWK could not be converted into verification key",
                    &[],
                )
                .await?;
                return Err(ApiError::Unauthenticated {
                    message: "invalid JWK signing key material",
                });
            }
        };

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.config.issuer_url()]);
        validation.set_audience(&[self.config.audience()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = self.config.clock_skew_secs();
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let token_data = match decode::<VerifiedJwtClaims>(token, &decoding_key, &validation) {
            Ok(data) => data,
            Err(_) => {
                self.emit_auth_audit(
                    None,
                    AuditAction::AuthenticationFailed,
                    None,
                    AuditDecision::Denied,
                    "JWT signature or claims validation failed",
                    &[],
                )
                .await?;
                return Err(ApiError::Unauthenticated {
                    message: "invalid, expired, or untrusted bearer token",
                });
            }
        };

        let claim =
            match ExternalIdentityClaim::try_new(&token_data.claims.iss, &token_data.claims.sub) {
                Ok(c) => c,
                Err(_) => {
                    self.emit_auth_audit(
                        None,
                        AuditAction::AuthenticationFailed,
                        None,
                        AuditDecision::Denied,
                        "JWT subject or issuer failed claim bounds",
                        &[],
                    )
                    .await?;
                    return Err(ApiError::Unauthenticated {
                        message: "invalid issuer or subject claim",
                    });
                }
            };

        let investigator =
            match IdentityMappingRepository::resolve_investigator(&self.pool, &claim).await {
                Ok(inv) => inv,
                Err(StorageError::RecordNotFound { .. }) => {
                    self.emit_auth_audit(
                        None,
                        AuditAction::AuthenticationDeniedDisabledOrUnknown,
                        None,
                        AuditDecision::Denied,
                        "external OIDC identity is not mapped to any provisioned investigator",
                        &[],
                    )
                    .await?;
                    return Err(ApiError::Unauthenticated {
                        message: "authenticated external identity is not mapped in ANVIKSHA",
                    });
                }
                Err(other) => return Err(other.into()),
            };

        if !investigator.is_active() {
            self.emit_auth_audit(
                Some(investigator.id().clone()),
                AuditAction::AuthenticationDeniedDisabledOrUnknown,
                Some(investigator.id().as_str().to_owned()),
                AuditDecision::Denied,
                "provisioned investigator account is disabled",
                &[],
            )
            .await?;
            return Err(ApiError::Unauthenticated {
                message: "investigator account is disabled",
            });
        }

        let case_ids =
            CaseMembershipRepository::list_cases_for_investigator(&self.pool, investigator.id())
                .await?;

        self.emit_auth_audit(
            Some(investigator.id().clone()),
            AuditAction::AuthenticationSucceeded,
            Some(investigator.id().as_str().to_owned()),
            AuditDecision::Allowed,
            "OIDC JWT verified and mapped to active investigator",
            &[("role", investigator.role().as_str())],
        )
        .await?;

        let now = Timestamp::now_utc()?;
        Ok(AccessContext::new(
            AuthenticatedActor::from_identity(investigator),
            AuthenticationOutcome::Authenticated,
            case_ids,
            RequestOrigin::Api,
            now,
        ))
    }
}

/// Provisions an external OIDC `(issuer, subject)` mapping to an existing investigator
/// after enforcing `Permission::InvestigatorManage` and recording an audit event.
pub async fn provision_oidc_mapping_audited(
    ctx: Option<&AccessContext>,
    policy: &PolicyEngine,
    pool: &DatabasePool,
    audit_id: AuditEventId,
    claim: &ExternalIdentityClaim,
    target_investigator_id: &InvestigatorId,
    now: Timestamp,
) -> Result<(), ApiError> {
    policy.enforce(
        ctx,
        &AuthorizationRequest::global(Permission::InvestigatorManage),
    )?;
    let actor_id = ctx.map(|c| c.actor().id().clone());

    let mut tx = pool.begin_tx().await?;
    IdentityMappingRepository::bind(&mut tx, claim, target_investigator_id, now).await?;
    let mut meta = AuditMetadata::new();
    let _ = meta.insert("target_investigator", target_investigator_id.as_str());
    let event = AuditEvent::try_new(AuditEventSpec {
        event_id: audit_id,
        actor_id,
        action: AuditAction::IdentityMappingChanged,
        resource_type: AuditResourceType::IdentityMapping,
        resource_id: Some(target_investigator_id.as_str().to_owned()),
        case_id: None,
        decision: AuditDecision::Allowed,
        timestamp: now,
        reason: "provisioned external OIDC identity mapping".to_owned(),
        origin: RequestOrigin::Api,
        metadata: meta,
    })
    .map_err(|_| ApiError::InternalError)?;
    AuditRepository::append(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(())
}

/// Grants case membership to an investigator with `Permission::CaseAssign` and audit persistence.
pub async fn grant_case_membership_audited(
    ctx: Option<&AccessContext>,
    policy: &PolicyEngine,
    pool: &DatabasePool,
    audit_id: AuditEventId,
    case_id: &CaseId,
    target_investigator_id: &InvestigatorId,
    now: Timestamp,
) -> Result<(), ApiError> {
    policy.enforce(
        ctx,
        &AuthorizationRequest::for_case(Permission::CaseAssign, case_id.clone()),
    )?;
    let actor_id = ctx.map(|c| c.actor().id().clone());

    let mut tx = pool.begin_tx().await?;
    CaseMembershipRepository::grant(&mut tx, case_id, target_investigator_id, now).await?;
    let mut meta = AuditMetadata::new();
    let _ = meta.insert("member_id", target_investigator_id.as_str());
    let event = AuditEvent::try_new(AuditEventSpec {
        event_id: audit_id,
        actor_id,
        action: AuditAction::CaseMembershipChanged,
        resource_type: AuditResourceType::CaseMembership,
        resource_id: Some(case_id.as_str().to_owned()),
        case_id: Some(case_id.clone()),
        decision: AuditDecision::Allowed,
        timestamp: now,
        reason: "granted case membership to investigator".to_owned(),
        origin: RequestOrigin::Api,
        metadata: meta,
    })
    .map_err(|_| ApiError::InternalError)?;
    AuditRepository::append(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(())
}

/// Updates an investigator's database-managed role with `Permission::InvestigatorManage` and audit persistence.
pub async fn update_investigator_role_audited(
    ctx: Option<&AccessContext>,
    policy: &PolicyEngine,
    pool: &DatabasePool,
    audit_id: AuditEventId,
    target_investigator_id: &InvestigatorId,
    next_role: InvestigatorRole,
    now: Timestamp,
) -> Result<(), ApiError> {
    policy.enforce(
        ctx,
        &AuthorizationRequest::global(Permission::InvestigatorManage),
    )?;
    let actor_id = ctx.map(|c| c.actor().id().clone());

    let mut tx = pool.begin_tx().await?;
    IdentityMappingRepository::update_role(&mut tx, target_investigator_id, next_role).await?;
    let mut meta = AuditMetadata::new();
    let _ = meta.insert("next_role", next_role.as_str());
    let event = AuditEvent::try_new(AuditEventSpec {
        event_id: audit_id,
        actor_id,
        action: AuditAction::InvestigatorModified,
        resource_type: AuditResourceType::Investigator,
        resource_id: Some(target_investigator_id.as_str().to_owned()),
        case_id: None,
        decision: AuditDecision::Allowed,
        timestamp: now,
        reason: "updated database-managed investigator role".to_owned(),
        origin: RequestOrigin::Api,
        metadata: meta,
    })
    .map_err(|_| ApiError::InternalError)?;
    AuditRepository::append(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(())
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthenticated {
            message: "missing Authorization header",
        })?;

    let token = raw
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(ApiError::Unauthenticated {
            message: "Authorization header must use Bearer token",
        })?;

    if token.len() > MAX_BEARER_TOKEN_BYTES {
        return Err(ApiError::Unauthenticated {
            message: "bearer token exceeds maximum permitted length",
        });
    }

    Ok(token)
}

const fn to_jwt_alg(alg: &OidcSigningAlgorithm) -> Algorithm {
    match alg {
        OidcSigningAlgorithm::Rs256 => Algorithm::RS256,
        OidcSigningAlgorithm::Rs384 => Algorithm::RS384,
        OidcSigningAlgorithm::Rs512 => Algorithm::RS512,
        OidcSigningAlgorithm::Es256 => Algorithm::ES256,
        OidcSigningAlgorithm::Es384 => Algorithm::ES384,
        OidcSigningAlgorithm::EdDsa => Algorithm::EdDSA,
    }
}

const fn alg_label(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::HS256 => "HS256",
        Algorithm::HS384 => "HS384",
        Algorithm::HS512 => "HS512",
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        Algorithm::PS256 => "PS256",
        Algorithm::PS384 => "PS384",
        Algorithm::PS512 => "PS512",
        Algorithm::EdDSA => "EdDSA",
    }
}

const fn jwk_alg_matches(jwk_alg: KeyAlgorithm, alg: Algorithm) -> bool {
    matches!(
        (jwk_alg, alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}
