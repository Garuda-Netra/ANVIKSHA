//! Official Reddit Data API OAuth2 Deep Search connector (`reddit-public`).
//!
//! Connects exclusively to official Reddit endpoints:
//! - Token acquisition: `POST https://www.reddit.com/api/v1/access_token` (`grant_type=client_credentials`, HTTP Basic Auth)
//! - Read-only API host: `https://oauth.reddit.com` (`Authorization: Bearer ...`, explicit `User-Agent`)
//! - Supported public endpoints:
//!   - `GET /user/{username}/about?raw_json=1`
//!   - `GET /user/{username}/submitted?limit=...&after=...&raw_json=1`
//!   - `GET /user/{username}/comments?limit=...&after=...&raw_json=1`
//!   - `GET /comments/{article_id}?limit=...&depth=...&raw_json=1`
//!   - `GET /r/{subreddit}/about?raw_json=1`
//!   - `GET /r/{subreddit}/new?limit=...&after=...&raw_json=1`
//!
//! Security & evidentiary guarantees:
//! - Never uses anonymous `.json` scraping or unauthenticated fallbacks (fails closed with
//!   [`ConnectorStatus::ApiRequired`] or [`ConnectorStatus::Unavailable`] when disabled/unconfigured).
//! - Enforces fixed HTTPS hosts, redirects disabled, pre-flight public DNS resolution (when non-proxied),
//!   and loopback-only isolation for [`RedditConnector::new_loopback_mock`].
//! - Never logs, exposes in `Debug`, or returns OAuth client IDs, client secrets, or bearer tokens.
//! - Distinguishes author-deleted (`[deleted]`), moderator/system-removed (`[removed]` / `removed_by_category`),
//!   locked/private/restricted (`Restricted`), and no-longer-visible (`NoLongerVisible`) without
//!   fabricating recovered content or individual voter identities/timestamps.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use anviksha_config::{ProxyConfig, RedditConfig, SecretString};
use anviksha_core::{
    compare_post_revisions, CaseId, CollectionCompleteness, CollectionSnapshot,
    ConfidenceAssessment, ConfidenceLevel, ContentRevision, DataOrigin, EvidenceId,
    EvidenceReference, FindingStatus, FindingType, HistoricalActivity, HistoricalIntegrityState,
    InvestigationId, MediaKind, PlatformAccountRef, PublicComment, PublicEngagement,
    PublicMediaReference, PublicPost, PublicProfileActivity, RevisionComparison, SeverityLevel,
    SourceId, SourceLocator, SourceReference, SourceTimestamp, Timestamp,
    TimestampUnavailableReason, TimezoneInfo,
};
use anviksha_evidence::{compute_sha256_streaming, EmptyPayloadPolicy};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::Deserialize;

use crate::deep_search::{
    validate_deep_connector_query, DeepCollectionQuery, DeepSearchCapabilityDescriptor,
    DeepSearchCapabilityKind, DeepSearchConnector, DeepSearchOutcome,
};
use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::reliability::{
    HttpOutcomeWithHeaders, HttpRequestConfig, HttpSuccessHeaders, ResilientHttpClient,
};
use crate::result::{
    CommentSummary, ConnectorSearchOutcome, NormalizedPayload, NormalizedResult, PostSummary,
    ProfileSummary,
};
use crate::status::{
    ConnectorCapability, ConnectorDiagnostics, ConnectorMetadata, ConnectorStatus,
    HealthCheckResult,
};
use crate::traits::{Connector, ConnectorExecutionContext};

pub const REDDIT_CONNECTOR_ID: &str = "reddit-public";
pub const DEFAULT_REDDIT_AUTH_URL: &str = "https://www.reddit.com/api/v1/access_token";
pub const DEFAULT_REDDIT_API_BASE: &str = "https://oauth.reddit.com";

const MAX_LISTING_PAGE_LIMIT: u8 = 100;
const MAX_LISTING_PAGES_CAP: usize = 10;
const MAX_POSTS_CAP: usize = 500;
const MAX_COMMENTS_CAP: usize = 1000;
const MAX_THREAD_DEPTH_CAP: u16 = 50;
const MAX_POST_THREADS_CAP: usize = 10;
const TOKEN_REFRESH_SAFETY_SECS: u64 = 30;
const MAX_CAPTURED_EVIDENCE_BYTES: usize = 2 * 1024 * 1024;

const REDDIT_ALLOWED_WEB_HOSTS: [&str; 4] = [
    "reddit.com",
    "www.reddit.com",
    "old.reddit.com",
    "new.reddit.com",
];

const REDDIT_RESERVED_SUBREDDIT_FEEDS: [&str; 5] = ["all", "popular", "mod", "friends", "random"];

const REDDIT_DEEP_CAPABILITIES: [DeepSearchCapabilityDescriptor; 6] = [
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Discovers public Reddit user submissions and public subreddit posts via official OAuth2 REST API",
        limitation_note: Some("Requires valid Reddit OAuth2 app credentials; private/quarantined communities and removed content remain restricted"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicCommentCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects public Reddit comments and bounded thread trees via /user/:name/comments and /comments/:article",
        limitation_note: Some("Bounded by max_thread_depth and max_comments; truncated 'more' branches are reported explicitly as partial"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicEngagementCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects aggregate Reddit engagement metrics (score, upvote_ratio, num_comments)",
        limitation_note: Some("Reddit Data API does not expose individual voter identities or vote timestamps; timestamps remain Unavailable"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicMediaReferences,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Preserves public Reddit icon, banner, thumbnail, and external/post media URL references",
        limitation_note: Some("Reference preservation only; downloading external media bytes is disabled"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::HistoricalSnapshots,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Captures current observable Reddit profile, post, comment, or subreddit state into a SHA-256 CollectionSnapshot",
        limitation_note: Some("Deleted or removed content cannot be recovered unless preserved in an earlier ANVIKSHA evidence snapshot"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Compares a case-scoped prior_snapshot against comparison_snapshot or a fresh Reddit OAuth capture",
        limitation_note: Some("Missing previously observed items record NoLongerVisible, never ConfirmedDeleted without authoritative evidence"),
    },
];

/// Strict pagination, tree depth, and record bounds for Reddit API collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedditCollectionBounds {
    pub listing_page_limit: u8,
    pub max_listing_pages: usize,
    pub max_posts: usize,
    pub max_comments: usize,
    pub max_thread_depth: u16,
    pub max_post_threads_per_target: usize,
}

impl Default for RedditCollectionBounds {
    fn default() -> Self {
        Self {
            listing_page_limit: 25,
            max_listing_pages: 3,
            max_posts: 100,
            max_comments: 200,
            max_thread_depth: 10,
            max_post_threads_per_target: 3,
        }
    }
}

impl RedditCollectionBounds {
    pub fn validate(&self, connector_id: &SourceId) -> ConnectorResult<()> {
        if self.listing_page_limit == 0 || self.listing_page_limit > MAX_LISTING_PAGE_LIMIT {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "listing_page_limit must be between 1 and 100",
            });
        }
        if self.max_listing_pages == 0 || self.max_listing_pages > MAX_LISTING_PAGES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_listing_pages must be between 1 and 10",
            });
        }
        if self.max_posts == 0 || self.max_posts > MAX_POSTS_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_posts must be between 1 and 500",
            });
        }
        if self.max_comments == 0 || self.max_comments > MAX_COMMENTS_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_comments must be between 1 and 1000",
            });
        }
        if self.max_thread_depth == 0 || self.max_thread_depth > MAX_THREAD_DEPTH_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_thread_depth must be between 1 and 50",
            });
        }
        if self.max_post_threads_per_target == 0
            || self.max_post_threads_per_target > MAX_POST_THREADS_CAP
        {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_post_threads_per_target must be between 1 and 10",
            });
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CachedOAuthToken {
    access_token: SecretString,
    expires_at: Instant,
}

impl std::fmt::Debug for CachedOAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedOAuthToken")
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

struct RedditOAuthState {
    enabled: bool,
    client_id: Option<SecretString>,
    client_secret: Option<SecretString>,
    user_agent: Option<String>,
    cached: tokio::sync::Mutex<Option<CachedOAuthToken>>,
}

impl RedditOAuthState {
    fn has_credentials(&self) -> bool {
        self.client_id.is_some()
            && self.client_secret.is_some()
            && self
                .user_agent
                .as_deref()
                .is_some_and(|ua| !ua.trim().is_empty())
    }
}

#[derive(Default)]
struct RedditMetrics {
    last_successful_health_check: Mutex<Option<Timestamp>>,
    last_collection_attempt: Mutex<Option<Timestamp>>,
    last_successful_collection: Mutex<Option<Timestamp>>,
    request_success_total: AtomicU64,
    request_failure_total: AtomicU64,
    rate_limit_total: AtomicU64,
    timeout_total: AtomicU64,
    partial_collection_total: AtomicU64,
    last_ratelimit_remaining: Mutex<Option<u64>>,
}

impl RedditMetrics {
    fn record_attempt(&self, ts: Timestamp) {
        if let Ok(mut g) = self.last_collection_attempt.lock() {
            *g = Some(ts);
        }
    }

    fn record_success(&self, ts: Timestamp) {
        self.request_success_total.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.last_successful_collection.lock() {
            *g = Some(ts);
        }
    }

    fn record_http_headers(&self, headers: &HttpSuccessHeaders) {
        if let Some(rem) = headers.rate_limit_remaining {
            if let Ok(mut g) = self.last_ratelimit_remaining.lock() {
                *g = Some(rem);
            }
        }
    }

    fn record_error(&self, err: &ConnectorError) {
        self.request_failure_total.fetch_add(1, Ordering::Relaxed);
        match err {
            ConnectorError::RateLimited { .. } => {
                self.rate_limit_total.fetch_add(1, Ordering::Relaxed);
            }
            ConnectorError::Timeout { .. } => {
                self.timeout_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

/// Official Reddit OAuth2 REST Deep Search connector (`reddit-public`).
pub struct RedditConnector {
    metadata: ConnectorMetadata,
    auth_url: String,
    api_base: String,
    proxy_configured: bool,
    enforce_public_dns: bool,
    http: ResilientHttpClient,
    bounds: RedditCollectionBounds,
    oauth: RedditOAuthState,
    status: RwLock<ConnectorStatus>,
    metrics: RedditMetrics,
}

impl std::fmt::Debug for RedditConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedditConnector")
            .field("connector_id", &self.metadata.id)
            .field("status", &self.status())
            .field("enabled", &self.oauth.enabled)
            .field("has_oauth_credentials", &self.oauth.has_credentials())
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl RedditConnector {
    /// Constructs a production-hardened Reddit connector targeting official OAuth endpoints.
    ///
    /// - If `reddit_cfg` is `None` or `enabled == false`, status is [`ConnectorStatus::Unavailable`].
    /// - If `enabled == true` but `client_id` / `client_secret` / `user_agent` are missing,
    ///   status fails closed to [`ConnectorStatus::ApiRequired`].
    /// - If enabled and configured with credentials, starts as [`ConnectorStatus::Limited`] until
    ///   [`Connector::health_check`] verifies token acquisition and API reachability.
    pub fn new(
        mut http_cfg: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        bounds: RedditCollectionBounds,
        reddit_cfg: Option<&RedditConfig>,
        client_id: Option<SecretString>,
        client_secret: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        let id = SourceId::new(REDDIT_CONNECTOR_ID).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: unknown_reddit_source_id(),
                reason: "invalid Reddit connector id",
            }
        })?;
        bounds.validate(&id)?;

        let enabled = reddit_cfg.is_some_and(|c| c.enabled);
        let user_agent = reddit_cfg
            .map(|c| c.user_agent.trim().to_owned())
            .filter(|ua| !ua.is_empty());

        if let Some(ref ua) = user_agent {
            http_cfg.user_agent = ua.clone();
        }
        // Respect Reddit 100 QPM rolling budget if caller left ultra-fast default pacing.
        if http_cfg.rate_limit.min_interval < Duration::from_millis(650) && proxy.is_none() {
            http_cfg.rate_limit.min_interval = Duration::from_millis(650);
        }
        http_cfg.validate(&id)?;
        let http = ResilientHttpClient::new(&id, http_cfg, proxy)?;

        let oauth = RedditOAuthState {
            enabled,
            client_id,
            client_secret,
            user_agent,
            cached: tokio::sync::Mutex::new(None),
        };

        let initial_status = derive_initial_status(oauth.enabled, oauth.has_credentials());

        Ok(Self {
            metadata: build_metadata(id),
            auth_url: DEFAULT_REDDIT_AUTH_URL.to_owned(),
            api_base: DEFAULT_REDDIT_API_BASE.to_owned(),
            proxy_configured: proxy.is_some(),
            enforce_public_dns: true,
            http,
            bounds,
            oauth,
            status: RwLock::new(initial_status),
            metrics: RedditMetrics::default(),
        })
    }

    /// Test-only loopback constructor bound strictly to `http://127.0.0.1:<port>` mock endpoints.
    #[allow(clippy::too_many_arguments)]
    pub fn new_loopback_mock(
        oauth_url: impl AsRef<str>,
        api_base: impl AsRef<str>,
        mut http_cfg: HttpRequestConfig,
        bounds: RedditCollectionBounds,
        enabled: bool,
        client_id: Option<SecretString>,
        client_secret: Option<SecretString>,
        user_agent: Option<&str>,
    ) -> ConnectorResult<Self> {
        let id = SourceId::new(REDDIT_CONNECTOR_ID).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: unknown_reddit_source_id(),
                reason: "invalid Reddit connector id",
            }
        })?;
        bounds.validate(&id)?;

        let clean_auth = validate_loopback_url(&id, oauth_url.as_ref())?;
        let clean_api = validate_loopback_url(&id, api_base.as_ref())?
            .trim_end_matches('/')
            .to_owned();

        let clean_ua = user_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if let Some(ref ua) = clean_ua {
            http_cfg.user_agent = ua.clone();
        }
        http_cfg.validate(&id)?;
        let http = ResilientHttpClient::new(&id, http_cfg, None)?;

        let oauth = RedditOAuthState {
            enabled,
            client_id,
            client_secret,
            user_agent: clean_ua,
            cached: tokio::sync::Mutex::new(None),
        };
        let initial_status = derive_initial_status(oauth.enabled, oauth.has_credentials());

        Ok(Self {
            metadata: build_metadata(id),
            auth_url: clean_auth,
            api_base: clean_api,
            proxy_configured: false,
            enforce_public_dns: false,
            http,
            bounds,
            oauth,
            status: RwLock::new(initial_status),
            metrics: RedditMetrics::default(),
        })
    }

    fn set_status(&self, next: ConnectorStatus) {
        if let Ok(mut g) = self.status.write() {
            *g = next;
        }
    }

    fn clear_cached_token_best_effort(&self) {
        if let Ok(mut g) = self.oauth.cached.try_lock() {
            *g = None;
        }
    }

    async fn acquire_or_reuse_token(
        &self,
        force_refresh: bool,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<SecretString> {
        if !self.oauth.enabled {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit connector is disabled (set ANVIKSHA_REDDIT_ENABLED=true)",
            });
        }
        let client_id =
            self.oauth
                .client_id
                .as_ref()
                .ok_or_else(|| ConnectorError::MissingCredential {
                    connector_id: self.metadata.id.clone(),
                    provider: "reddit",
                })?;
        let client_secret =
            self.oauth
                .client_secret
                .as_ref()
                .ok_or_else(|| ConnectorError::MissingCredential {
                    connector_id: self.metadata.id.clone(),
                    provider: "reddit",
                })?;

        let mut cache_guard = self.oauth.cached.lock().await;
        if !force_refresh {
            if let Some(ref tok) = *cache_guard {
                if Instant::now() < tok.expires_at {
                    return Ok(tok.access_token.clone());
                }
            }
        }
        *cache_guard = None;

        if self.enforce_public_dns && !self.proxy_configured {
            enforce_public_dns_target(&self.metadata.id, &self.auth_url).await?;
        }

        let raw_pair = format!(
            "{}:{}",
            client_id.expose_secret(),
            client_secret.expose_secret()
        );
        let basic_b64 = BASE64_STANDARD.encode(raw_pair.as_bytes());
        let auth_hdr = format!("Basic {basic_b64}");

        let out = self
            .http
            .post_form_once(
                &self.metadata.id,
                &self.auth_url,
                "grant_type=client_credentials",
                &[("Authorization", &auth_hdr)],
                cancel,
            )
            .await
            .inspect_err(|e| self.metrics.record_error(e))?;

        match out {
            HttpOutcomeWithHeaders::Success { body, .. } => {
                let tok_dto: RedditOAuthTokenDto =
                    serde_json::from_slice(&body).map_err(|_| ConnectorError::HttpTransport {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed Reddit OAuth2 token response JSON",
                    })?;
                if let Some(err_str) = tok_dto.error.as_deref() {
                    let _ = err_str;
                    return Err(ConnectorError::ProviderRestricted {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit OAuth2 server returned an authentication error",
                    });
                }
                if tok_dto.access_token.trim().is_empty() {
                    return Err(ConnectorError::HttpTransport {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit OAuth2 response returned empty access_token",
                    });
                }
                let access_secret = SecretString::new(tok_dto.access_token).map_err(|_| {
                    ConnectorError::ProviderRestricted {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit OAuth2 returned invalid secret token payload",
                    }
                })?;
                let effective_ttl = tok_dto
                    .expires_in
                    .unwrap_or(3600)
                    .saturating_sub(TOKEN_REFRESH_SAFETY_SECS);
                let cached = CachedOAuthToken {
                    access_token: access_secret.clone(),
                    expires_at: Instant::now() + Duration::from_secs(effective_ttl),
                };
                *cache_guard = Some(cached);
                Ok(access_secret)
            }
            HttpOutcomeWithHeaders::Restricted { .. } | HttpOutcomeWithHeaders::NotFound => {
                Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "Reddit OAuth2 provider rejected app credentials",
                })
            }
        }
    }

    async fn reddit_get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path_and_query: &str,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<ApiJsonResult<T>> {
        if self.enforce_public_dns && !self.proxy_configured {
            enforce_public_dns_target(&self.metadata.id, &self.api_base).await?;
        }
        let url = format!("{}{}", self.api_base, path_and_query);

        // Attempt with cached or fresh token; on single HTTP 401 refresh OAuth token ONCE.
        let mut force_refresh = false;
        for attempt in 0..2 {
            let token = self.acquire_or_reuse_token(force_refresh, cancel).await?;
            let bearer = format!("Bearer {}", token.expose_secret());
            let out = self
                .http
                .get_with_headers(
                    &self.metadata.id,
                    &url,
                    &[("Authorization", &bearer)],
                    cancel,
                )
                .await
                .inspect_err(|e| {
                    self.metrics.record_error(e);
                    if matches!(e, ConnectorError::RateLimited { .. }) {
                        self.set_status(ConnectorStatus::Limited);
                    }
                })?;

            match out {
                HttpOutcomeWithHeaders::Success { body, headers, .. } => {
                    self.metrics.record_http_headers(&headers);
                    let parsed: T = serde_json::from_slice(&body).map_err(|_| {
                        ConnectorError::HttpTransport {
                            connector_id: self.metadata.id.clone(),
                            reason: "malformed JSON from Reddit Data API endpoint",
                        }
                    })?;
                    return Ok(ApiJsonResult::Ok(parsed, body));
                }
                HttpOutcomeWithHeaders::NotFound => return Ok(ApiJsonResult::NotFound),
                HttpOutcomeWithHeaders::Restricted { status, reason } => {
                    if status == 401 && attempt == 0 {
                        force_refresh = true;
                        self.clear_cached_token_best_effort();
                        continue;
                    }
                    if status == 401 {
                        return Err(ConnectorError::ProviderRestricted {
                            connector_id: self.metadata.id.clone(),
                            reason: "Reddit OAuth2 bearer token rejected by API",
                        });
                    }
                    return Ok(ApiJsonResult::Restricted(reason));
                }
            }
        }

        Err(ConnectorError::ProviderRestricted {
            connector_id: self.metadata.id.clone(),
            reason: "Reddit OAuth2 authentication retries exhausted",
        })
    }

    fn build_source_ref(&self, url: &str) -> ConnectorResult<SourceReference> {
        let locator = SourceLocator::url(url).map_err(|_| ConnectorError::InvalidInput {
            field: "source_url",
            reason: "invalid Reddit source locator URL",
        })?;
        SourceReference::new(
            self.metadata.id.clone(),
            "Reddit Data API (OAuth2)",
            locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "failed constructing Reddit source reference",
        })
    }

    fn build_captured_evidence(&self, raw_payload: &[u8]) -> ConnectorResult<EvidenceReference> {
        let slice = if raw_payload.is_empty() {
            b"{}"
        } else {
            raw_payload
        };
        let (digest, byte_len) =
            compute_sha256_streaming(Cursor::new(slice), None, EmptyPayloadPolicy::Reject)
                .map_err(|_| ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed computing SHA-256 digest of Reddit API response",
                })?;
        let digest_hex = digest.as_str().to_owned();
        let ev_id = EvidenceId::new(format!("reddit-{}", &digest_hex[..16])).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid Reddit evidence identifier",
            }
        })?;
        EvidenceReference::captured(ev_id, digest, byte_len, Some("application/json"), None)
            .map_err(|_| ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid Reddit captured evidence reference",
            })
    }

    fn build_no_payload_evidence(&self, note: &str) -> ConnectorResult<EvidenceReference> {
        let ts_slug = Timestamp::now_utc()
            .map(|t| t.unix_secs().max(0))
            .unwrap_or(0);
        let ev_id = EvidenceId::new(format!("reddit-meta-{ts_slug}")).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid Reddit metadata evidence id",
            }
        })?;
        EvidenceReference::no_payload(ev_id, note).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid Reddit metadata evidence reference",
            }
        })
    }

    async fn collect_live_snapshot(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target: &RedditTarget,
    ) -> ConnectorResult<LiveSnapshotResult> {
        let mut raw_log = Vec::<u8>::new();
        let mut extra_notes = Vec::<String>::new();
        let mut partial_unavailable = false;
        let mut partial_restricted = false;

        match target {
            RedditTarget::User {
                username,
                display_url,
            } => {
                let about_path = format!("/user/{username}/about?raw_json=1");
                let account_thing = match self
                    .reddit_get_json::<RedditThingDto<RedditAccountDto>>(
                        &about_path,
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    ApiJsonResult::Ok(thing, body) => {
                        append_captured_chunk(&mut raw_log, &body);
                        thing
                    }
                    ApiJsonResult::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(display_url.clone()));
                    }
                    ApiJsonResult::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                if account_thing.kind != "t2" {
                    return Err(ConnectorError::HttpTransport {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit user /about payload did not return kind t2",
                    });
                }
                let acct = account_thing.data;
                if acct.is_suspended.unwrap_or(false) {
                    extra_notes.push(
                        "Reddit reports this user account is currently suspended (is_suspended=true)."
                            .to_owned(),
                    );
                }

                let mut metrics = PaginationMetrics::default();
                let (post_dtos, post_metrics, post_partial_note, p_unavail, p_rest) = self
                    .fetch_listing_pages::<RedditLinkDto>(
                        &format!("/user/{username}/submitted"),
                        self.bounds.max_posts,
                        &mut raw_log,
                        ctx.cancel.as_ref(),
                    )
                    .await?;
                metrics.absorb(&post_metrics);
                if let Some(n) = post_partial_note {
                    extra_notes.push(n);
                }
                partial_unavailable |= p_unavail;
                partial_restricted |= p_rest;

                let mut comment_dtos = Vec::<RedditCommentDto>::new();
                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicCommentCollection
                        | DeepSearchCapabilityKind::HistoricalSnapshots
                        | DeepSearchCapabilityKind::ContentRevisionComparison
                ) {
                    let (cmts, c_metrics, c_note, c_unavail, c_rest) = self
                        .fetch_listing_pages::<RedditCommentDto>(
                            &format!("/user/{username}/comments"),
                            self.bounds.max_comments,
                            &mut raw_log,
                            ctx.cancel.as_ref(),
                        )
                        .await?;
                    metrics.absorb(&c_metrics);
                    if let Some(n) = c_note {
                        extra_notes.push(n);
                    }
                    partial_unavailable |= c_unavail;
                    partial_restricted |= c_rest;
                    comment_dtos = cmts;
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Collected directly from official Reddit OAuth2 REST API endpoints",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let canonical_url = format!("https://www.reddit.com/user/{}", acct.name);
                let profile_source = self.build_source_ref(&canonical_url)?;
                let acct_ref = PlatformAccountRef::try_new(
                    "reddit",
                    acct.id.as_deref(),
                    Some(&acct.name),
                    Some(profile_source.locator().clone()),
                )
                .map_err(|_| ConnectorError::HttpTransport {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid Reddit account reference in payload",
                })?;

                let mut media_refs = Vec::new();
                if let Some(icon) = acct
                    .icon_img
                    .as_deref()
                    .or_else(|| acct.subreddit.as_ref().and_then(|s| s.icon_img.as_deref()))
                {
                    if let Some(m) = build_reddit_media_ref(
                        &ctx.case_id,
                        ctx.collected_at,
                        icon,
                        MediaKind::Image,
                        Some("Reddit profile avatar".to_owned()),
                        &profile_source,
                        &confidence,
                    ) {
                        media_refs.push(m);
                    }
                }
                if let Some(banner) = acct
                    .subreddit
                    .as_ref()
                    .and_then(|s| s.banner_img.as_deref())
                {
                    if let Some(m) = build_reddit_media_ref(
                        &ctx.case_id,
                        ctx.collected_at,
                        banner,
                        MediaKind::Image,
                        Some("Reddit profile banner".to_owned()),
                        &profile_source,
                        &confidence,
                    ) {
                        media_refs.push(m);
                    }
                }

                let mut posts = Vec::with_capacity(post_dtos.len());
                for dto in &post_dtos {
                    let (post, mut p_media, p_note) = self.convert_link_to_post(
                        ctx,
                        dto,
                        &evidence,
                        &confidence,
                        &mut extra_notes,
                    )?;
                    if let Some(note) = p_note {
                        extra_notes.push(note);
                    }
                    media_refs.append(&mut p_media);
                    posts.push(post);
                }

                let mut comments = Vec::with_capacity(comment_dtos.len());
                for dto in &comment_dtos {
                    let (cmt, c_note) =
                        self.convert_comment_dto(ctx, dto, &evidence, &confidence)?;
                    if let Some(note) = c_note {
                        extra_notes.push(note);
                    }
                    comments.push(cmt);
                }

                let inv_id = build_snapshot_inv_id(&self.metadata.id, &evidence, "reddit")?;
                let snapshot_id = build_snapshot_id(&evidence, "reddit-snap");
                let completeness = metrics.into_completeness();
                if !completeness.completed {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                }

                let mut snapshot = CollectionSnapshot {
                    snapshot_id,
                    case_id: ctx.case_id.clone(),
                    investigation_id: inv_id,
                    collected_at: ctx.collected_at,
                    collector_source: profile_source.clone(),
                    target_locator: profile_source.locator().clone(),
                    status: FindingStatus::Observed,
                    confidence: confidence.clone(),
                    evidence: evidence.clone(),
                    posts,
                    comments,
                    revisions: Vec::new(),
                    media_references: media_refs,
                    historical_records: Vec::new(),
                    completeness: Some(completeness),
                };
                finalize_snapshot_deterministically(&mut snapshot);
                snapshot
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "constructed Reddit user snapshot failed domain invariants",
                    })?;

                let (win_start, win_end) = derive_activity_window(&snapshot);
                let profile_activity = PublicProfileActivity {
                    case_id: ctx.case_id.clone(),
                    account: acct_ref,
                    window_start: win_start,
                    window_end: win_end,
                    collected_at: ctx.collected_at,
                    observed_posts: snapshot.posts.clone(),
                    observed_comments: snapshot.comments.clone(),
                    source: profile_source.clone(),
                    evidence: evidence.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                profile_activity
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit profile activity failed domain invariants",
                    })?;

                let bio = acct
                    .subreddit
                    .as_ref()
                    .and_then(|s| s.public_description.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let karma_note = format!(
                    "Reddit public karma metadata: total={:?}, link={:?}, comment={:?}, verified={:?}",
                    acct.total_karma, acct.link_karma, acct.comment_karma, acct.verified
                );
                extra_notes.push(karma_note);

                let profile_summary = ProfileSummary {
                    display_name: acct
                        .subreddit
                        .as_ref()
                        .and_then(|s| s.title.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    handle: Some(acct.name.clone()),
                    profile_url: Some(profile_source.locator().clone()),
                    account_id: acct.id.clone(),
                    bio,
                    followers_count: acct.subreddit.as_ref().and_then(|s| s.subscribers),
                    following_count: None,
                    public_items_count: Some(snapshot.posts.len() as u64),
                    account_created_at: parse_reddit_timestamp(acct.created_utc),
                };

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: Some(profile_summary),
                    profile_activity: Some(profile_activity),
                    source: profile_source,
                    confidence,
                    partial_unavailable,
                    partial_restricted,
                    notes: extra_notes,
                }))
            }
            RedditTarget::Subreddit {
                subreddit,
                display_url,
            } => {
                let about_path = format!("/r/{subreddit}/about?raw_json=1");
                let sub_thing = match self
                    .reddit_get_json::<RedditThingDto<RedditSubredditAboutDto>>(
                        &about_path,
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    ApiJsonResult::Ok(thing, body) => {
                        append_captured_chunk(&mut raw_log, &body);
                        thing
                    }
                    ApiJsonResult::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(display_url.clone()));
                    }
                    ApiJsonResult::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };
                if sub_thing.kind != "t5" {
                    return Err(ConnectorError::HttpTransport {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit subreddit /about payload did not return kind t5",
                    });
                }
                let sub_dto = sub_thing.data;
                if matches!(
                    sub_dto.subreddit_type.as_deref(),
                    Some("private" | "restricted" | "gold_only" | "employees_only")
                ) || sub_dto.quarantine.unwrap_or(false)
                {
                    return Ok(LiveSnapshotResult::Restricted(
                        "Reddit community is private, restricted, or quarantined",
                    ));
                }

                let mut metrics = PaginationMetrics::default();
                let (post_dtos, post_metrics, post_note, p_unavail, p_rest) = self
                    .fetch_listing_pages::<RedditLinkDto>(
                        &format!("/r/{subreddit}/new"),
                        self.bounds.max_posts,
                        &mut raw_log,
                        ctx.cancel.as_ref(),
                    )
                    .await?;
                metrics.absorb(&post_metrics);
                if let Some(n) = post_note {
                    extra_notes.push(n);
                }
                partial_unavailable |= p_unavail;
                partial_restricted |= p_rest;

                let mut post_comment_dtos = Vec::<RedditCommentDto>::new();
                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicCommentCollection
                ) {
                    let threads_limit = self.bounds.max_post_threads_per_target;
                    if post_dtos.len() > threads_limit {
                        let msg = format!(
                            "Subreddit comment traversal bounded to first {} posts (of {} observed)",
                            threads_limit,
                            post_dtos.len()
                        );
                        metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    for post in post_dtos.iter().take(threads_limit) {
                        let post_id = clean_reddit_id(&post.id);
                        if !is_valid_reddit_base36_id(post_id) {
                            continue;
                        }
                        if post_comment_dtos.len() >= self.bounds.max_comments {
                            let msg = format!(
                                "Reached configured Reddit max_comments cap ({})",
                                self.bounds.max_comments
                            );
                            metrics.set_incomplete(&msg);
                            extra_notes.push(msg);
                            break;
                        }
                        let remaining = self.bounds.max_comments - post_comment_dtos.len();
                        let thread_path = format!(
                            "/comments/{post_id}?limit={}&depth={}&raw_json=1",
                            self.bounds.listing_page_limit, self.bounds.max_thread_depth
                        );
                        metrics.pages_requested += 1;
                        match self
                            .reddit_get_json::<Vec<RedditThingDto<RedditListingDto<serde_json::Value>>>>(
                                &thread_path,
                                ctx.cancel.as_ref(),
                            )
                            .await
                        {
                            Ok(ApiJsonResult::Ok(listings, body)) => {
                                append_captured_chunk(&mut raw_log, &body);
                                metrics.pages_collected += 1;
                                if let Some(cmt_listing) = listings.get(1) {
                                    let mut extracted = extract_comment_tree(
                                        &cmt_listing.data.children,
                                        remaining,
                                        self.bounds.max_thread_depth as usize,
                                    );
                                    metrics.records_received += extracted.received;
                                    metrics.records_accepted += extracted.comments.len();
                                    metrics.duplicates_skipped += extracted.duplicates_skipped;
                                    if extracted.more_truncated_count > 0 || extracted.hit_cap {
                                        let msg = format!(
                                            "Subreddit thread comments truncated (more_placeholders={}, hit_cap={})",
                                            extracted.more_truncated_count, extracted.hit_cap
                                        );
                                        metrics.set_incomplete(&msg);
                                        extra_notes.push(msg);
                                    }
                                    post_comment_dtos.append(&mut extracted.comments);
                                }
                            }
                            Ok(ApiJsonResult::NotFound) => {
                                metrics.pages_collected += 1;
                            }
                            Ok(ApiJsonResult::Restricted(r)) => {
                                partial_restricted = true;
                                let msg = format!("Reddit thread context restricted: {r}");
                                metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                            Err(err) if is_cancelled_err(&err, ctx.cancel.as_ref()) => {
                                return Err(err);
                            }
                            Err(err) => {
                                partial_unavailable = true;
                                let msg = format!("Partial Reddit thread fetch failure: {err}");
                                metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                        }
                    }
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Collected directly from official Reddit subreddit OAuth2 REST API",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let sub_name = sub_dto
                    .display_name
                    .as_deref()
                    .unwrap_or(subreddit)
                    .to_owned();
                let canonical_sub_url = format!("https://www.reddit.com/r/{sub_name}");
                let sub_source = self.build_source_ref(&canonical_sub_url)?;

                let mut media_refs = Vec::new();
                if let Some(icon) = sub_dto.icon_img.as_deref() {
                    if let Some(m) = build_reddit_media_ref(
                        &ctx.case_id,
                        ctx.collected_at,
                        icon,
                        MediaKind::Image,
                        Some(format!("r/{sub_name} community icon")),
                        &sub_source,
                        &confidence,
                    ) {
                        media_refs.push(m);
                    }
                }
                if let Some(banner) = sub_dto.banner_img.as_deref() {
                    if let Some(m) = build_reddit_media_ref(
                        &ctx.case_id,
                        ctx.collected_at,
                        banner,
                        MediaKind::Image,
                        Some(format!("r/{sub_name} community banner")),
                        &sub_source,
                        &confidence,
                    ) {
                        media_refs.push(m);
                    }
                }

                let mut posts = Vec::with_capacity(post_dtos.len());
                for dto in &post_dtos {
                    let (post, mut p_media, p_note) = self.convert_link_to_post(
                        ctx,
                        dto,
                        &evidence,
                        &confidence,
                        &mut extra_notes,
                    )?;
                    if let Some(note) = p_note {
                        extra_notes.push(note);
                    }
                    media_refs.append(&mut p_media);
                    posts.push(post);
                }

                let mut comments = Vec::with_capacity(post_comment_dtos.len());
                for dto in &post_comment_dtos {
                    let (cmt, c_note) =
                        self.convert_comment_dto(ctx, dto, &evidence, &confidence)?;
                    if let Some(note) = c_note {
                        extra_notes.push(note);
                    }
                    comments.push(cmt);
                }

                extra_notes.push(format!(
                    "Reddit community metadata: {} | title={:?} | subscribers={:?} | active_users={:?} | over18={:?}",
                    sub_dto
                        .display_name_prefixed
                        .as_deref()
                        .unwrap_or(&sub_name),
                    sub_dto.title,
                    sub_dto.subscribers,
                    sub_dto.active_user_count,
                    sub_dto.over18
                ));

                let inv_id = build_snapshot_inv_id(&self.metadata.id, &evidence, "reddit")?;
                let snapshot_id = build_snapshot_id(&evidence, "reddit-snap");
                let completeness = metrics.into_completeness();
                if !completeness.completed {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                }

                let mut snapshot = CollectionSnapshot {
                    snapshot_id,
                    case_id: ctx.case_id.clone(),
                    investigation_id: inv_id,
                    collected_at: ctx.collected_at,
                    collector_source: sub_source.clone(),
                    target_locator: sub_source.locator().clone(),
                    status: FindingStatus::Observed,
                    confidence: confidence.clone(),
                    evidence: evidence.clone(),
                    posts,
                    comments,
                    revisions: Vec::new(),
                    media_references: media_refs,
                    historical_records: Vec::new(),
                    completeness: Some(completeness),
                };
                finalize_snapshot_deterministically(&mut snapshot);
                snapshot
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "constructed Reddit subreddit snapshot failed validation",
                    })?;

                let profile_summary = ProfileSummary {
                    display_name: sub_dto.title.clone(),
                    handle: sub_dto.display_name_prefixed.clone(),
                    profile_url: Some(sub_source.locator().clone()),
                    account_id: sub_dto.id.clone(),
                    bio: sub_dto
                        .public_description
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    followers_count: sub_dto.subscribers,
                    following_count: None,
                    public_items_count: Some(snapshot.posts.len() as u64),
                    account_created_at: parse_reddit_timestamp(sub_dto.created_utc),
                };

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: Some(profile_summary),
                    profile_activity: None,
                    source: sub_source,
                    confidence,
                    partial_unavailable,
                    partial_restricted,
                    notes: extra_notes,
                }))
            }
            RedditTarget::Post {
                post_id,
                focus_comment_id,
                display_url,
                ..
            } => {
                let thread_path = match focus_comment_id {
                    Some(cid) => format!(
                        "/comments/{post_id}?comment={cid}&limit={}&depth={}&raw_json=1",
                        self.bounds.listing_page_limit, self.bounds.max_thread_depth
                    ),
                    None => format!(
                        "/comments/{post_id}?limit={}&depth={}&raw_json=1",
                        self.bounds.listing_page_limit, self.bounds.max_thread_depth
                    ),
                };

                let listings = match self
                    .reddit_get_json::<Vec<RedditThingDto<RedditListingDto<serde_json::Value>>>>(
                        &thread_path,
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    ApiJsonResult::Ok(l, body) => {
                        append_captured_chunk(&mut raw_log, &body);
                        l
                    }
                    ApiJsonResult::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(display_url.clone()));
                    }
                    ApiJsonResult::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                let post_listing =
                    listings
                        .first()
                        .ok_or_else(|| ConnectorError::HttpTransport {
                            connector_id: self.metadata.id.clone(),
                            reason: "Reddit /comments response missing post Listing[0]",
                        })?;
                let first_post_val = match post_listing.data.children.first() {
                    Some(v) => v,
                    None => {
                        return Ok(LiveSnapshotResult::NotFound(display_url.clone()));
                    }
                };
                let link_thing: RedditThingDto<RedditLinkDto> =
                    serde_json::from_value(first_post_val.clone()).map_err(|_| {
                        ConnectorError::HttpTransport {
                            connector_id: self.metadata.id.clone(),
                            reason: "Reddit Listing[0] item is not a valid t3 Link payload",
                        }
                    })?;
                if link_thing.kind != "t3" {
                    return Err(ConnectorError::HttpTransport {
                        connector_id: self.metadata.id.clone(),
                        reason: "Reddit post payload kind is not t3",
                    });
                }

                let mut metrics = PaginationMetrics {
                    pages_requested: 1,
                    pages_collected: 1,
                    records_received: 1,
                    records_accepted: 1,
                    ..PaginationMetrics::default()
                };

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Observed directly from official Reddit /comments/:article OAuth2 API",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let (root_post, media_refs, p_note) = self.convert_link_to_post(
                    ctx,
                    &link_thing.data,
                    &evidence,
                    &confidence,
                    &mut extra_notes,
                )?;
                if let Some(n) = p_note {
                    extra_notes.push(n);
                }
                let post_source = root_post.source.clone();

                let mut comments = Vec::new();
                if let Some(cmt_listing) = listings.get(1) {
                    let extracted = extract_comment_tree(
                        &cmt_listing.data.children,
                        self.bounds.max_comments,
                        self.bounds.max_thread_depth as usize,
                    );
                    metrics.records_received += extracted.received;
                    metrics.duplicates_skipped += extracted.duplicates_skipped;
                    if extracted.more_truncated_count > 0 || extracted.hit_cap {
                        let msg = format!(
                            "Reddit comment tree incomplete (more_placeholders={}, hit_cap={}, max_depth={})",
                            extracted.more_truncated_count,
                            extracted.hit_cap,
                            self.bounds.max_thread_depth
                        );
                        metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    for dto in &extracted.comments {
                        let (cmt, c_note) =
                            self.convert_comment_dto(ctx, dto, &evidence, &confidence)?;
                        if let Some(n) = c_note {
                            extra_notes.push(n);
                        }
                        comments.push(cmt);
                    }
                    metrics.records_accepted += comments.len();
                }

                let completeness = metrics.into_completeness();
                if !completeness.completed {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                }

                let inv_id = build_snapshot_inv_id(&self.metadata.id, &evidence, "reddit")?;
                let snapshot_id = build_snapshot_id(&evidence, "reddit-snap");
                let mut snapshot = CollectionSnapshot {
                    snapshot_id,
                    case_id: ctx.case_id.clone(),
                    investigation_id: inv_id,
                    collected_at: ctx.collected_at,
                    collector_source: post_source.clone(),
                    target_locator: post_source.locator().clone(),
                    status: FindingStatus::Observed,
                    confidence: confidence.clone(),
                    evidence: evidence.clone(),
                    posts: vec![root_post],
                    comments,
                    revisions: Vec::new(),
                    media_references: media_refs,
                    historical_records: Vec::new(),
                    completeness: Some(completeness),
                };
                finalize_snapshot_deterministically(&mut snapshot);
                snapshot
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "constructed Reddit post snapshot failed domain invariants",
                    })?;

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: None,
                    profile_activity: None,
                    source: post_source,
                    confidence,
                    partial_unavailable,
                    partial_restricted,
                    notes: extra_notes,
                }))
            }
        }
    }

    async fn fetch_listing_pages<T: for<'de> Deserialize<'de> + HasRedditId>(
        &self,
        base_path: &str,
        max_items: usize,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<(Vec<T>, PaginationMetrics, Option<String>, bool, bool)> {
        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::<String>::new();
        let mut seen_cursors = BTreeSet::<String>::new();
        let mut after: Option<String> = None;
        let mut metrics = PaginationMetrics::default();

        for page_idx in 0..self.bounds.max_listing_pages {
            if items.len() >= max_items {
                let msg = format!("Reached configured Reddit max_items cap ({max_items})");
                metrics.set_incomplete(&msg);
                return Ok((items, metrics, Some(msg), false, false));
            }
            let remaining = max_items - items.len();
            let req_limit = (self.bounds.listing_page_limit as usize).min(remaining);
            let url_path = match &after {
                Some(cursor) => format!("{base_path}?limit={req_limit}&after={cursor}&raw_json=1"),
                None => format!("{base_path}?limit={req_limit}&raw_json=1"),
            };
            metrics.pages_requested += 1;

            match self
                .reddit_get_json::<RedditThingDto<RedditListingDto<RedditThingDto<T>>>>(
                    &url_path, cancel,
                )
                .await
            {
                Ok(ApiJsonResult::Ok(listing, body)) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    let page_len = listing.data.children.len();
                    metrics.records_received += page_len;

                    if page_len == 0 {
                        if let Some(ref extra_after) = listing.data.after {
                            let msg = format!(
                                "Reddit listing page returned 0 items alongside non-empty after cursor `{extra_after}`"
                            );
                            metrics.set_incomplete(&msg);
                            return Ok((items, metrics, Some(msg), false, false));
                        }
                        break;
                    }

                    for child in listing.data.children {
                        if items.len() >= max_items {
                            break;
                        }
                        let clean_id = clean_reddit_id(child.data.reddit_id()).to_owned();
                        if !clean_id.is_empty() && !seen_ids.insert(clean_id) {
                            metrics.duplicates_skipped += 1;
                            continue;
                        }
                        items.push(child.data);
                        metrics.records_accepted += 1;
                    }

                    match listing.data.after {
                        Some(next_cursor) if !next_cursor.trim().is_empty() => {
                            let clean = next_cursor.trim().to_owned();
                            if !is_valid_reddit_cursor(&clean) {
                                let msg =
                                    "Reddit API returned malformed pagination `after` cursor; halted safely"
                                        .to_owned();
                                metrics.set_incomplete(&msg);
                                return Ok((items, metrics, Some(msg), false, false));
                            }
                            if !seen_cursors.insert(clean.clone()) {
                                let msg =
                                    "Reddit API repeated pagination `after` cursor; halted loop safely"
                                        .to_owned();
                                metrics.set_incomplete(&msg);
                                return Ok((items, metrics, Some(msg), false, false));
                            }
                            if page_idx + 1 >= self.bounds.max_listing_pages {
                                let msg = format!(
                                    "Reached configured Reddit max_listing_pages cap ({}) before end of feed",
                                    self.bounds.max_listing_pages
                                );
                                metrics.set_incomplete(&msg);
                                return Ok((items, metrics, Some(msg), false, false));
                            }
                            after = Some(clean);
                        }
                        _ => break,
                    }
                }
                Ok(ApiJsonResult::NotFound) => {
                    metrics.pages_collected += 1;
                    break;
                }
                Ok(ApiJsonResult::Restricted(reason)) => {
                    let msg = format!(
                        "Reddit listing restricted on page {}: {reason}",
                        page_idx + 1
                    );
                    metrics.set_incomplete(&msg);
                    return Ok((items, metrics, Some(msg), false, true));
                }
                Err(err) if is_cancelled_err(&err, cancel) => return Err(err),
                Err(err) => {
                    let msg = format!(
                        "Reddit listing partial failure on page {}: {err}",
                        page_idx + 1
                    );
                    metrics.set_incomplete(&msg);
                    return Ok((items, metrics, Some(msg), true, false));
                }
            }
        }

        if !metrics.completed {
            let note = metrics.incomplete_reason.clone();
            return Ok((items, metrics, note, false, false));
        }
        Ok((items, metrics, None, false, false))
    }

    fn convert_link_to_post(
        &self,
        ctx: &ConnectorExecutionContext,
        dto: &RedditLinkDto,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        extra_notes: &mut Vec<String>,
    ) -> ConnectorResult<(PublicPost, Vec<PublicMediaReference>, Option<String>)> {
        let post_id = clean_reddit_id(&dto.id).to_owned();
        if post_id.is_empty() {
            return Err(ConnectorError::HttpTransport {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit post missing id field",
            });
        }

        let permalink_url = build_reddit_permalink_url(dto.permalink.as_deref(), &post_id);
        let source = self.build_source_ref(&permalink_url)?;
        let post_url = Some(source.locator().clone());

        let deleted_or_removed = classify_reddit_removal(
            dto.author.as_deref(),
            dto.selftext.as_deref(),
            dto.removed_by_category.as_deref(),
        );

        let author_name = dto
            .author
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "[deleted]")
            .map(ToOwned::to_owned);
        let author_profile_url = author_name
            .as_deref()
            .and_then(|u| SourceLocator::url(format!("https://www.reddit.com/user/{u}")).ok());
        let author = PlatformAccountRef::try_new(
            "reddit",
            dto.author_fullname.as_deref(),
            author_name.as_deref().or(Some("[deleted]")),
            author_profile_url,
        )
        .map_err(|_| ConnectorError::HttpTransport {
            connector_id: self.metadata.id.clone(),
            reason: "invalid Reddit post author reference",
        })?;

        let subreddit_label = dto
            .subreddit_name_prefixed
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let content_text = format_reddit_post_content(
            subreddit_label,
            dto.title.as_deref(),
            dto.selftext.as_deref(),
            deleted_or_removed.as_deref(),
        );

        let published_at = parse_reddit_timestamp(dto.created_utc);
        let likes_count = dto.score.and_then(|s| u64::try_from(s).ok());
        let availability_note = format!(
            "Reddit exposes aggregate post engagement only (score={:?}, upvote_ratio={:?}); individual voter identities and timestamps are not exposed by Reddit Data API",
            dto.score, dto.upvote_ratio
        );
        let engagement = PublicEngagement {
            likes_count,
            replies_count: dto.num_comments,
            shares_count: dto.num_crossposts,
            views_count: None,
            bookmarks_count: None,
            like_timestamps_status: FindingStatus::Unavailable,
            availability_note: Some(availability_note),
            engagement_records: Vec::new(),
        };

        let mut media_refs = Vec::new();
        if let Some(thumb) = dto.thumbnail.as_deref() {
            if let Some(m) = build_reddit_media_ref(
                &ctx.case_id,
                ctx.collected_at,
                thumb,
                MediaKind::Thumbnail,
                Some(format!("Reddit thumbnail for post t3_{post_id}")),
                &source,
                confidence,
            ) {
                media_refs.push(m);
            }
        }
        if let Some(ext_url) = dto.url_overridden_by_dest.as_deref().or(dto.url.as_deref()) {
            let media_kind = infer_reddit_media_kind(ext_url, dto.is_video.unwrap_or(false));
            if let Some(m) = build_reddit_media_ref(
                &ctx.case_id,
                ctx.collected_at,
                ext_url,
                media_kind,
                Some(format!("Reddit post link/media reference for t3_{post_id}")),
                &source,
                confidence,
            ) {
                media_refs.push(m);
            }
        }

        let mut note_parts = Vec::new();
        if let Some(reason_label) = deleted_or_removed {
            note_parts.push(format!("post t3_{post_id} status={reason_label}"));
        }
        if dto.locked.unwrap_or(false) {
            note_parts.push(format!(
                "post t3_{post_id} is locked (new replies disabled)"
            ));
        }
        if dto.over_18.unwrap_or(false) {
            note_parts.push(format!("post t3_{post_id} marked NSFW/over_18=true"));
        }
        if let Some(SourceTimestamp::Available { timestamp: ed, .. }) =
            parse_reddit_edited_timestamp(dto.edited.as_ref())
        {
            extra_notes.push(format!(
                "post t3_{post_id} carries source edited timestamp {}",
                ed.to_rfc3339()
            ));
        }

        let note = if note_parts.is_empty() {
            None
        } else {
            Some(note_parts.join("; "))
        };

        let post = PublicPost {
            case_id: ctx.case_id.clone(),
            post_id: format!("reddit:t3_{post_id}"),
            platform: "reddit".to_owned(),
            post_url,
            author,
            content_text,
            published_at,
            collected_at: ctx.collected_at,
            engagement: Some(engagement),
            media_references: media_refs.clone(),
            source,
            evidence: evidence.clone(),
            confidence: confidence.clone(),
            status: FindingStatus::Observed,
            historical_state: None,
        };
        Ok((post, media_refs, note))
    }

    fn convert_comment_dto(
        &self,
        ctx: &ConnectorExecutionContext,
        dto: &RedditCommentDto,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
    ) -> ConnectorResult<(PublicComment, Option<String>)> {
        let comment_id = clean_reddit_id(&dto.id).to_owned();
        if comment_id.is_empty() {
            return Err(ConnectorError::HttpTransport {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit comment missing id field",
            });
        }
        let root_post_id = dto
            .link_id
            .as_deref()
            .map(clean_reddit_id)
            .filter(|s| !s.is_empty())
            .map(|id| format!("reddit:t3_{id}"))
            .unwrap_or_else(|| "reddit:unknown-post".to_owned());

        let parent_comment_id = dto
            .parent_id
            .as_deref()
            .and_then(|pid| pid.strip_prefix("t1_"))
            .filter(|s| !s.is_empty())
            .map(|id| format!("reddit:t1_{id}"));

        let permalink_url = build_reddit_permalink_url(dto.permalink.as_deref(), &comment_id);
        let source = self.build_source_ref(&permalink_url)?;

        let removal_label = classify_reddit_removal(
            dto.author.as_deref(),
            dto.body.as_deref(),
            dto.removed_by_category.as_deref(),
        );

        let author_name = dto
            .author
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "[deleted]")
            .map(ToOwned::to_owned);
        let author_url = author_name
            .as_deref()
            .and_then(|u| SourceLocator::url(format!("https://www.reddit.com/user/{u}")).ok());
        let author = PlatformAccountRef::try_new(
            "reddit",
            dto.author_fullname.as_deref(),
            author_name.as_deref().or(Some("[deleted]")),
            author_url,
        )
        .map_err(|_| ConnectorError::HttpTransport {
            connector_id: self.metadata.id.clone(),
            reason: "invalid Reddit comment author reference",
        })?;

        let comment_text = if removal_label.is_some() {
            None
        } else {
            dto.body
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };

        let engagement = PublicEngagement {
            likes_count: dto.score.and_then(|s| u64::try_from(s).ok()),
            replies_count: None,
            shares_count: None,
            views_count: None,
            bookmarks_count: None,
            like_timestamps_status: FindingStatus::Unavailable,
            availability_note: Some(format!(
                "Reddit comment aggregate score={:?}; individual voters and vote timestamps are not exposed by Reddit Data API",
                dto.score
            )),
            engagement_records: Vec::new(),
        };

        let note = removal_label.map(|r| {
            format!("comment t1_{comment_id} is {r}; content withheld rather than fabricated")
        });

        let cmt = PublicComment {
            case_id: ctx.case_id.clone(),
            comment_id: format!("reddit:t1_{comment_id}"),
            post_id: root_post_id,
            post_url: Some(source.locator().clone()),
            parent_comment_id,
            platform: "reddit".to_owned(),
            author,
            comment_text,
            published_at: parse_reddit_timestamp(dto.created_utc),
            collected_at: ctx.collected_at,
            engagement: Some(engagement),
            source,
            evidence: evidence.clone(),
            confidence: confidence.clone(),
            status: FindingStatus::Observed,
        };
        Ok((cmt, note))
    }

    fn compare_snapshots_for_reddit(
        &self,
        ctx: &ConnectorExecutionContext,
        prior: &CollectionSnapshot,
        current: &CollectionSnapshot,
    ) -> ConnectorResult<(HistoricalActivity, Vec<ContentRevision>, Vec<String>)> {
        if prior.case_id != ctx.case_id || current.case_id != ctx.case_id {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit snapshot comparison violates case isolation boundary",
            });
        }
        if prior.collector_source.source_id() != &self.metadata.id
            || current.collector_source.source_id() != &self.metadata.id
        {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare Reddit snapshots collected by a different connector",
            });
        }
        if prior.target_locator != current.target_locator {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare snapshots collected for incompatible Reddit targets",
            });
        }
        if current.collected_at < prior.collected_at {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "current snapshot collected_at precedes prior snapshot",
            });
        }

        let mut notes = Vec::new();
        if let Some(ref c) = prior.completeness {
            if !c.completed {
                notes.push(format!(
                    "Prior snapshot was incomplete ({}); disappearance may reflect capture bounds.",
                    c.incomplete_reason.as_deref().unwrap_or("partial capture")
                ));
            }
        }
        if let Some(ref c) = current.completeness {
            if !c.completed {
                notes.push(format!(
                    "Current snapshot was incomplete ({}); missing items are NOT treated as confirmed deletions.",
                    c.incomplete_reason.as_deref().unwrap_or("partial capture")
                ));
            }
        }

        let curr_posts: BTreeMap<&str, &PublicPost> = current
            .posts
            .iter()
            .map(|p| (p.post_id.as_str(), p))
            .collect();
        let prior_posts: BTreeMap<&str, &PublicPost> = prior
            .posts
            .iter()
            .map(|p| (p.post_id.as_str(), p))
            .collect();

        let mut revisions = Vec::new();
        let mut changed_or_removed_count = 0usize;
        let mut newly_observed_count = 0usize;
        let mut missing_count = 0usize;
        let mut confirmed_deleted = None;

        for (idx, (pid, prev_post)) in prior_posts.iter().enumerate() {
            match curr_posts.get(pid) {
                Some(curr_post) => {
                    let rev_id = format!("reddit-rev-{}-{idx}", pid.len());
                    match compare_post_revisions(
                        prev_post,
                        curr_post,
                        rev_id,
                        ctx.collected_at,
                        true,
                    )
                    .map_err(|_| ConnectorError::InvalidInput {
                        field: "comparison_snapshot",
                        reason: "Reddit comparison posts failed domain invariants",
                    })? {
                        RevisionComparison::Modified(rev) => {
                            changed_or_removed_count += 1;
                            revisions.push(rev);
                        }
                        RevisionComparison::ConfirmedDeletedObserved(hs) => {
                            confirmed_deleted = Some(hs);
                        }
                        RevisionComparison::NoLongerVisibleObserved(_) => {
                            missing_count += 1;
                        }
                        RevisionComparison::Unchanged { .. }
                        | RevisionComparison::InsufficientEvidence { .. } => {}
                    }
                }
                None => {
                    missing_count += 1;
                    notes.push(format!(
                        "Previously observed Reddit post `{pid}` is no longer visible in current capture; unconfirmed absence (`NoLongerVisible`)."
                    ));
                }
            }
        }

        for pid in curr_posts.keys() {
            if !prior_posts.contains_key(pid) {
                newly_observed_count += 1;
            }
        }

        let curr_cmts: BTreeSet<&str> = current
            .comments
            .iter()
            .map(|c| c.comment_id.as_str())
            .collect();
        for prev_c in &prior.comments {
            if !curr_cmts.contains(prev_c.comment_id.as_str()) {
                missing_count += 1;
            }
        }

        let integrity_state = if let Some(hs) = confirmed_deleted {
            hs
        } else if !revisions.is_empty() {
            HistoricalIntegrityState::EditedWithConfirmedRevisions {
                revision_count: revisions.len(),
                latest_revision_at: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::NotExposedBySource,
                ),
            }
        } else if missing_count > 0 {
            HistoricalIntegrityState::NoLongerVisible {
                last_observed_at: prior.collected_at,
                first_detected_missing_at: Some(ctx.collected_at),
                explanation: format!(
                    "{missing_count} previously observed Reddit record(s) absent from current capture; cannot confirm permanent deletion without an authoritative deletion confirmation"
                ),
            }
        } else {
            HistoricalIntegrityState::PreviouslyObserved {
                first_observed_at: prior.collected_at,
                last_observed_at: current.collected_at,
            }
        };

        let confirmed_deleted_ts = match &integrity_state {
            HistoricalIntegrityState::ConfirmedDeleted { confirmed_at, .. } => {
                Some(confirmed_at.clone())
            }
            _ => None,
        };

        notes.push(format!(
            "Reddit snapshot comparison: newly_observed={newly_observed_count}, changed={changed_or_removed_count}, no_longer_visible={missing_count}"
        ));

        let activity = HistoricalActivity {
            case_id: ctx.case_id.clone(),
            subject_id: prior.snapshot_id.clone(),
            platform: "reddit".to_owned(),
            account: current
                .posts
                .first()
                .map(|p| p.author.clone())
                .or_else(|| prior.posts.first().map(|p| p.author.clone())),
            integrity_state,
            revisions: revisions.clone(),
            snapshot_ids: vec![prior.snapshot_id.clone(), current.snapshot_id.clone()],
            first_observed_at: Some(prior.collected_at),
            last_successfully_observed_at: if missing_count == 0 {
                Some(current.collected_at)
            } else {
                Some(prior.collected_at)
            },
            first_detected_missing_at: if missing_count > 0 {
                Some(ctx.collected_at)
            } else {
                None
            },
            confirmed_deleted_at: confirmed_deleted_ts,
            imported_from_authorized_evidence: false,
            collected_at: ctx.collected_at,
            source: current.collector_source.clone(),
            evidence: current.evidence.clone(),
            confidence: current.confidence.clone(),
            status: FindingStatus::Observed,
        };
        activity
            .validate()
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit HistoricalActivity comparison failed domain invariants",
            })?;

        Ok((activity, revisions, notes))
    }

    fn not_found_deep_outcome(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target_url: &str,
        missing_target: &str,
    ) -> ConnectorResult<DeepSearchOutcome> {
        let source = self.build_source_ref(target_url)?;
        let conf = ConfidenceAssessment::new(
            ConfidenceLevel::Medium,
            "Official Reddit OAuth2 REST API returned HTTP 404 NOT_FOUND",
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid confidence assessment",
        })?;
        let norm = NormalizedResult {
            connector_id: self.metadata.id.clone(),
            finding_type: FindingType::HistoricalSnapshot,
            status: FindingStatus::NotFound,
            confidence: conf,
            severity: SeverityLevel::Informational,
            source,
            collected_at: ctx.collected_at,
            source_timestamp: SourceTimestamp::unavailable(
                TimestampUnavailableReason::NotExposedBySource,
            ),
            evidence_id: None,
            evidence_sha256: None,
            payload: NormalizedPayload::Absent {
                query_target: missing_target.to_owned(),
            },
        };
        Ok(DeepSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            capability: query.capability,
            status: FindingStatus::NotFound,
            snapshot: None,
            profile_activity: None,
            historical_activity: None,
            normalized_results: vec![norm],
            notes: vec![
                "Reddit OAuth2 REST API returned NOT_FOUND; non-existence or permanent deletion is NOT inferred."
                    .to_owned(),
            ],
        })
    }

    fn restricted_deep_outcome(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target_url: &str,
        reason: &'static str,
    ) -> ConnectorResult<DeepSearchOutcome> {
        let source = self.build_source_ref(target_url)?;
        let conf = ConfidenceAssessment::new(
            ConfidenceLevel::Medium,
            "Reddit reported private, restricted, quarantined, or auth-gated community/resource",
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid confidence assessment",
        })?;
        let norm = NormalizedResult {
            connector_id: self.metadata.id.clone(),
            finding_type: FindingType::HistoricalSnapshot,
            status: FindingStatus::Restricted,
            confidence: conf,
            severity: SeverityLevel::Informational,
            source,
            collected_at: ctx.collected_at,
            source_timestamp: SourceTimestamp::unavailable(
                TimestampUnavailableReason::RestrictedBySource,
            ),
            evidence_id: None,
            evidence_sha256: None,
            payload: NormalizedPayload::Restricted {
                reason: reason.to_owned(),
                required_authorization: Some(
                    "Target may be private, quarantined, suspended, or require moderator/owner access"
                        .to_owned(),
                ),
            },
        };
        Ok(DeepSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            capability: query.capability,
            status: FindingStatus::Restricted,
            snapshot: None,
            profile_activity: None,
            historical_activity: None,
            normalized_results: vec![norm],
            notes: vec![format!("Reddit access restricted: {reason}")],
        })
    }
}

enum ApiJsonResult<T> {
    Ok(T, Vec<u8>),
    NotFound,
    Restricted(&'static str),
}

enum LiveSnapshotResult {
    Captured(CapturedLiveData),
    NotFound(String),
    Restricted(&'static str),
}

struct CapturedLiveData {
    snapshot: CollectionSnapshot,
    profile_summary: Option<ProfileSummary>,
    profile_activity: Option<PublicProfileActivity>,
    source: SourceReference,
    confidence: ConfidenceAssessment,
    partial_unavailable: bool,
    partial_restricted: bool,
    notes: Vec<String>,
}

#[async_trait]
impl Connector for RedditConnector {
    fn metadata(&self) -> &ConnectorMetadata {
        &self.metadata
    }

    fn status(&self) -> ConnectorStatus {
        self.status
            .read()
            .map(|g| *g)
            .unwrap_or(ConnectorStatus::Unavailable)
    }

    fn diagnostics(&self) -> ConnectorDiagnostics {
        let status = self.status();
        let api_reachability = if !self.oauth.enabled {
            "Reddit connector disabled (ANVIKSHA_REDDIT_ENABLED=false)"
        } else if !self.oauth.has_credentials() {
            "Reddit OAuth2 credentials/User-Agent missing (API_REQUIRED)"
        } else {
            match status {
                ConnectorStatus::Active => {
                    "Reddit OAuth2 token + https://oauth.reddit.com reachable on last check"
                }
                ConnectorStatus::Limited => {
                    "Reddit OAuth2 configured; unverified, paced, or rate-limited"
                }
                _ => "Reddit OAuth2 endpoint unreachable or unavailable",
            }
        };

        ConnectorDiagnostics {
            connector_id: self.metadata.id.clone(),
            status,
            api_reachability,
            last_successful_health_check: self
                .metrics
                .last_successful_health_check
                .lock()
                .ok()
                .and_then(|g| *g),
            last_collection_attempt: self
                .metrics
                .last_collection_attempt
                .lock()
                .ok()
                .and_then(|g| *g),
            last_successful_collection: self
                .metrics
                .last_successful_collection
                .lock()
                .ok()
                .and_then(|g| *g),
            request_success_total: self.metrics.request_success_total.load(Ordering::Relaxed),
            request_failure_total: self.metrics.request_failure_total.load(Ordering::Relaxed),
            rate_limit_total: self.metrics.rate_limit_total.load(Ordering::Relaxed),
            timeout_total: self.metrics.timeout_total.load(Ordering::Relaxed),
            partial_collection_total: self
                .metrics
                .partial_collection_total
                .load(Ordering::Relaxed),
            capability_availability_note:
                "Health check verifies OAuth2 client_credentials exchange and /r/reddit/about; private communities, removed items, and individual voter timestamps remain unavailable",
        }
    }

    fn validate_config(&self) -> ConnectorResult<()> {
        self.bounds.validate(&self.metadata.id)?;
        if !self.oauth.enabled {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit connector is disabled by configuration",
            });
        }
        if !self.oauth.has_credentials() {
            return Err(ConnectorError::MissingCredential {
                connector_id: self.metadata.id.clone(),
                provider: "reddit",
            });
        }
        Ok(())
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;

        if !self.oauth.enabled {
            self.set_status(ConnectorStatus::Unavailable);
            return Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::Unavailable,
                checked_at,
                detail: "Reddit connector is disabled (ANVIKSHA_REDDIT_ENABLED=false)".to_owned(),
            });
        }
        if !self.oauth.has_credentials() {
            self.set_status(ConnectorStatus::ApiRequired);
            return Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::ApiRequired,
                checked_at,
                detail: "Reddit OAuth2 client credentials and User-Agent are required".to_owned(),
            });
        }

        match self
            .reddit_get_json::<serde_json::Value>("/r/reddit/about?raw_json=1", None)
            .await
        {
            Ok(ApiJsonResult::Ok(_, _)) => {
                self.set_status(ConnectorStatus::Active);
                if let Ok(mut g) = self.metrics.last_successful_health_check.lock() {
                    *g = Some(checked_at);
                }
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(HealthCheckResult {
                    connector_id: self.metadata.id.clone(),
                    status: ConnectorStatus::Active,
                    checked_at,
                    detail: "Reddit OAuth2 token exchange and oauth.reddit.com verified".to_owned(),
                })
            }
            Ok(ApiJsonResult::NotFound | ApiJsonResult::Restricted(_)) => {
                self.set_status(ConnectorStatus::Limited);
                Ok(HealthCheckResult {
                    connector_id: self.metadata.id.clone(),
                    status: ConnectorStatus::Limited,
                    checked_at,
                    detail:
                        "Reddit OAuth2 token valid but probe endpoint returned restricted/not-found"
                            .to_owned(),
                })
            }
            Err(err @ ConnectorError::MissingCredential { .. })
            | Err(err @ ConnectorError::ProviderRestricted { .. }) => {
                self.set_status(ConnectorStatus::ApiRequired);
                Err(err)
            }
            Err(err @ ConnectorError::RateLimited { .. }) => {
                self.set_status(ConnectorStatus::Limited);
                Err(err)
            }
            Err(err) => {
                self.set_status(ConnectorStatus::Unavailable);
                Err(err)
            }
        }
    }

    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome> {
        if !self.status().can_execute() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Reddit connector is disabled or missing required OAuth2 credentials",
            });
        }
        if !is_valid_reddit_search_input(input) {
            return Err(ConnectorError::UnsupportedInput {
                connector_id: self.metadata.id.clone(),
                input_kind: input.kind(),
            });
        }

        let target = resolve_reddit_target(&self.metadata.id, input)?;
        self.metrics.record_attempt(ctx.collected_at);
        let dummy_query = DeepCollectionQuery {
            capability: match target {
                RedditTarget::Post { .. } => DeepSearchCapabilityKind::PublicCommentCollection,
                _ => DeepSearchCapabilityKind::PublicPostDiscovery,
            },
            target: input.clone(),
            allow_media_download: false,
            prior_snapshot: None,
            comparison_snapshot: None,
        };

        let result = match self
            .collect_live_snapshot(ctx, &dummy_query, &target)
            .await?
        {
            LiveSnapshotResult::NotFound(missing) => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::Profile,
                status: FindingStatus::NotFound,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Official Reddit OAuth2 API returned 404 NOT_FOUND",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Informational,
                source: self.build_source_ref(target.display_url())?,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::NotExposedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Absent {
                    query_target: missing,
                },
            },
            LiveSnapshotResult::Restricted(reason) => NormalizedResult {
                connector_id: self.metadata.id.clone(),
                finding_type: FindingType::Profile,
                status: FindingStatus::Restricted,
                confidence: ConfidenceAssessment::new(
                    ConfidenceLevel::Medium,
                    "Reddit resource is restricted, private, or quarantined",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence",
                })?,
                severity: SeverityLevel::Informational,
                source: self.build_source_ref(target.display_url())?,
                collected_at: ctx.collected_at,
                source_timestamp: SourceTimestamp::unavailable(
                    TimestampUnavailableReason::RestrictedBySource,
                ),
                evidence_id: None,
                evidence_sha256: None,
                payload: NormalizedPayload::Restricted {
                    reason: reason.to_owned(),
                    required_authorization: Some("Public access unavailable".to_owned()),
                },
            },
            LiveSnapshotResult::Captured(cap) => {
                self.metrics.record_success(ctx.collected_at);
                if let Some(summary) = cap.profile_summary {
                    NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::Profile,
                        status: FindingStatus::Observed,
                        confidence: cap.confidence,
                        severity: SeverityLevel::Informational,
                        source: cap.source,
                        collected_at: ctx.collected_at,
                        source_timestamp: summary.account_created_at.clone(),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Profile(summary),
                    }
                } else {
                    let post = cap.snapshot.posts.into_iter().next().ok_or_else(|| {
                        ConnectorError::HttpTransport {
                            connector_id: self.metadata.id.clone(),
                            reason: "Reddit thread response had no root post",
                        }
                    })?;
                    let comments = cap
                        .snapshot
                        .comments
                        .into_iter()
                        .map(|c| CommentSummary {
                            author_handle: c.author.handle().map(ToOwned::to_owned),
                            comment_text: c.comment_text,
                            commented_at: c.published_at,
                        })
                        .collect();
                    NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::Post,
                        status: FindingStatus::Observed,
                        confidence: cap.confidence,
                        severity: SeverityLevel::Informational,
                        source: cap.source,
                        collected_at: ctx.collected_at,
                        source_timestamp: post.published_at.clone(),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Post(PostSummary {
                            post_url: post.post_url,
                            author_handle: post.author.handle().map(ToOwned::to_owned),
                            content_excerpt: post.content_text,
                            published_at: post.published_at,
                            likes_count: post.engagement.as_ref().and_then(|e| e.likes_count),
                            comments_count: post.engagement.as_ref().and_then(|e| e.replies_count),
                            comments,
                        }),
                    }
                }
            }
        };

        self.set_status(ConnectorStatus::Active);
        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec!["Queried official Reddit OAuth2 Data API.".to_owned()],
        })
    }
}

#[async_trait]
impl DeepSearchConnector for RedditConnector {
    fn deep_capabilities(&self) -> &[DeepSearchCapabilityDescriptor] {
        &REDDIT_DEEP_CAPABILITIES
    }

    fn accepts_target(&self, input: &SearchInput) -> bool {
        is_valid_reddit_search_input(input)
    }

    async fn collect_deep(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
    ) -> ConnectorResult<DeepSearchOutcome> {
        validate_deep_connector_query(self, query)?;

        let target = resolve_reddit_target(&self.metadata.id, &query.target)?;
        self.metrics.record_attempt(ctx.collected_at);
        let target_display = target.display_url();

        if query.capability == DeepSearchCapabilityKind::ContentRevisionComparison {
            let prior = query
                .prior_snapshot
                .as_ref()
                .ok_or(ConnectorError::InvalidInput {
                field: "prior_snapshot",
                reason:
                    "Reddit ContentRevisionComparison requires an earlier captured prior_snapshot",
            })?;
            if prior.case_id != ctx.case_id {
                return Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "prior_snapshot belongs to a different case boundary",
                });
            }
            if let Some(ref supplied_curr) = query.comparison_snapshot {
                let (hist, _revs, mut cmp_notes) =
                    self.compare_snapshots_for_reddit(ctx, prior, supplied_curr)?;
                if supplied_curr
                    .completeness
                    .as_ref()
                    .is_some_and(|c| !c.completed)
                    || prior.completeness.as_ref().is_some_and(|c| !c.completed)
                {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.record_success(ctx.collected_at);
                }
                cmp_notes.push(
                    "Completed deterministic Reddit revision comparison over supplied snapshots."
                        .to_owned(),
                );
                let norm = NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type: FindingType::HistoricalSnapshot,
                    status: FindingStatus::Observed,
                    confidence: supplied_curr.confidence.clone(),
                    severity: SeverityLevel::Informational,
                    source: supplied_curr.collector_source.clone(),
                    collected_at: ctx.collected_at,
                    source_timestamp: SourceTimestamp::available(
                        supplied_curr.collected_at,
                        TimezoneInfo::Utc,
                        None,
                    )
                    .unwrap_or_else(|_| {
                        SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                    }),
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::Historical(hist.clone()),
                };
                return Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: FindingStatus::Observed,
                    snapshot: Some(supplied_curr.clone()),
                    profile_activity: None,
                    historical_activity: Some(hist),
                    normalized_results: vec![norm],
                    notes: cmp_notes,
                });
            }
        }

        match self.collect_live_snapshot(ctx, query, &target).await? {
            LiveSnapshotResult::NotFound(missing_target) => {
                self.set_status(ConnectorStatus::Active);
                if let Some(ref prior) = query.prior_snapshot {
                    if prior.case_id != ctx.case_id {
                        return Err(ConnectorError::ProviderRestricted {
                            connector_id: self.metadata.id.clone(),
                            reason: "prior_snapshot violates case isolation boundary",
                        });
                    }
                    let source = self.build_source_ref(target_display)?;
                    let conf = ConfidenceAssessment::new(
                        ConfidenceLevel::High,
                        "Previously observed Reddit content returned 404; unconfirmed absence",
                    )
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "invalid confidence",
                    })?;
                    let ev = self.build_no_payload_evidence(
                        "Reddit API returned 404; absence does not confirm permanent deletion",
                    )?;
                    let hist = HistoricalActivity {
                        case_id: ctx.case_id.clone(),
                        subject_id: prior.snapshot_id.clone(),
                        platform: "reddit".to_owned(),
                        account: prior.posts.first().map(|p| p.author.clone()),
                        integrity_state: HistoricalIntegrityState::NoLongerVisible {
                            last_observed_at: prior.collected_at,
                            first_detected_missing_at: Some(ctx.collected_at),
                            explanation: "Reddit OAuth2 REST API returned HTTP 404; absence cannot prove permanent deletion without authoritative confirmation".to_owned(),
                        },
                        revisions: Vec::new(),
                        snapshot_ids: vec![prior.snapshot_id.clone()],
                        first_observed_at: Some(prior.collected_at),
                        last_successfully_observed_at: Some(prior.collected_at),
                        first_detected_missing_at: Some(ctx.collected_at),
                        confirmed_deleted_at: None,
                        imported_from_authorized_evidence: false,
                        collected_at: ctx.collected_at,
                        source: source.clone(),
                        evidence: ev,
                        confidence: conf.clone(),
                        status: FindingStatus::Observed,
                    };
                    let norm = NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::HistoricalSnapshot,
                        status: FindingStatus::NotFound,
                        confidence: conf,
                        severity: SeverityLevel::Informational,
                        source,
                        collected_at: ctx.collected_at,
                        source_timestamp: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Historical(hist.clone()),
                    };
                    return Ok(DeepSearchOutcome {
                        connector_id: self.metadata.id.clone(),
                        connector_status: self.status(),
                        capability: query.capability,
                        status: FindingStatus::NotFound,
                        snapshot: None,
                        profile_activity: None,
                        historical_activity: Some(hist),
                        normalized_results: vec![norm],
                        notes: vec![
                            "Previously observed Reddit content returned HTTP 404 (classified NoLongerVisible)."
                                .to_owned(),
                        ],
                    });
                }
                self.not_found_deep_outcome(ctx, query, target_display, &missing_target)
            }
            LiveSnapshotResult::Restricted(reason) => {
                self.restricted_deep_outcome(ctx, query, target_display, reason)
            }
            LiveSnapshotResult::Captured(mut cap) => {
                self.set_status(ConnectorStatus::Active);
                self.metrics.record_success(ctx.collected_at);
                if cap.partial_unavailable {
                    cap.notes.push(
                        "Partial secondary Reddit API unavailability occurred during collection."
                            .to_owned(),
                    );
                }

                let finding_type = match query.capability {
                    DeepSearchCapabilityKind::PublicCommentCollection => FindingType::Comment,
                    DeepSearchCapabilityKind::HistoricalSnapshots
                    | DeepSearchCapabilityKind::ContentRevisionComparison => {
                        FindingType::HistoricalSnapshot
                    }
                    _ => FindingType::Post,
                };

                let mut hist_opt = None;
                if let Some(ref prior) = query.prior_snapshot {
                    let (hist, revs, mut cmp_notes) =
                        self.compare_snapshots_for_reddit(ctx, prior, &cap.snapshot)?;
                    cap.snapshot.revisions = revs;
                    cap.snapshot.historical_records.push(hist.clone());
                    cap.notes.append(&mut cmp_notes);
                    hist_opt = Some(hist);
                }

                let primary_src_ts = cap
                    .snapshot
                    .posts
                    .first()
                    .map(|p| p.published_at.clone())
                    .unwrap_or_else(|| {
                        SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                    });

                let mut normalized_results = Vec::new();
                if let Some(ref hist) = hist_opt {
                    normalized_results.push(NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::HistoricalSnapshot,
                        status: FindingStatus::Observed,
                        confidence: cap.confidence.clone(),
                        severity: SeverityLevel::Informational,
                        source: cap.source.clone(),
                        collected_at: ctx.collected_at,
                        source_timestamp: SourceTimestamp::available(
                            cap.snapshot.collected_at,
                            TimezoneInfo::Utc,
                            None,
                        )
                        .unwrap_or_else(|_| {
                            SourceTimestamp::unavailable(
                                TimestampUnavailableReason::NotExposedBySource,
                            )
                        }),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Historical(hist.clone()),
                    });
                }

                normalized_results.push(NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type,
                    status: FindingStatus::Observed,
                    confidence: cap.confidence.clone(),
                    severity: SeverityLevel::Informational,
                    source: cap.source.clone(),
                    collected_at: ctx.collected_at,
                    source_timestamp: primary_src_ts,
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::DeepSnapshot(cap.snapshot.clone()),
                });

                if let Some(ref summary) = cap.profile_summary {
                    normalized_results.push(NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::Profile,
                        status: FindingStatus::Observed,
                        confidence: cap.confidence.clone(),
                        severity: SeverityLevel::Informational,
                        source: cap.source.clone(),
                        collected_at: ctx.collected_at,
                        source_timestamp: summary.account_created_at.clone(),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Profile(summary.clone()),
                    });
                }

                let overall_status = if cap.partial_restricted {
                    FindingStatus::Restricted
                } else {
                    FindingStatus::Observed
                };

                Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: overall_status,
                    snapshot: Some(cap.snapshot),
                    profile_activity: cap.profile_activity,
                    historical_activity: hist_opt,
                    normalized_results,
                    notes: cap.notes,
                })
            }
        }
    }
}

// === Validated Reddit URL / Target Parsing ===

#[derive(Debug, Clone, PartialEq, Eq)]
enum RedditTarget {
    User {
        username: String,
        display_url: String,
    },
    Subreddit {
        subreddit: String,
        display_url: String,
    },
    Post {
        subreddit: Option<String>,
        post_id: String,
        focus_comment_id: Option<String>,
        display_url: String,
    },
}

impl RedditTarget {
    fn display_url(&self) -> &str {
        match self {
            Self::User { display_url, .. }
            | Self::Subreddit { display_url, .. }
            | Self::Post { display_url, .. } => display_url,
        }
    }
}

/// Validates whether a [`SearchInput`] matches an official Reddit username, user URL, subreddit URL, or post URL.
pub fn is_valid_reddit_search_input(input: &SearchInput) -> bool {
    let cid = unknown_reddit_source_id();
    resolve_reddit_target(&cid, input).is_ok()
}

fn resolve_reddit_target(
    connector_id: &SourceId,
    input: &SearchInput,
) -> ConnectorResult<RedditTarget> {
    match input {
        SearchInput::Username { raw, .. } => {
            if !is_valid_reddit_username(raw) {
                return Err(ConnectorError::UnsupportedInput {
                    connector_id: connector_id.clone(),
                    input_kind: SearchInputKind::Username,
                });
            }
            let clean = raw.trim().to_owned();
            let display_url = format!("https://www.reddit.com/user/{clean}");
            Ok(RedditTarget::User {
                username: clean,
                display_url,
            })
        }
        SearchInput::ProfileUrl(raw_url) => {
            parse_reddit_profile_or_subreddit_url(connector_id, raw_url)
        }
        SearchInput::PostUrl(raw_url) => parse_reddit_post_url(connector_id, raw_url),
        other => Err(ConnectorError::UnsupportedInput {
            connector_id: connector_id.clone(),
            input_kind: other.kind(),
        }),
    }
}

fn parse_reddit_https_url(connector_id: &SourceId, raw: &str) -> ConnectorResult<reqwest::Url> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| ConnectorError::InvalidInput {
        field: "url",
        reason: "malformed Reddit URL",
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "url",
            reason: "Reddit URLs must use https:// without embedded credentials",
        });
    }
    if parsed.port().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "url",
            reason: "Reddit URLs must not specify custom ports",
        });
    }
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !REDDIT_ALLOWED_WEB_HOSTS.iter().any(|h| *h == host) {
        return Err(ConnectorError::UnsupportedInput {
            connector_id: connector_id.clone(),
            input_kind: SearchInputKind::ProfileUrl,
        });
    }
    Ok(parsed)
}

fn parse_reddit_profile_or_subreddit_url(
    connector_id: &SourceId,
    raw: &str,
) -> ConnectorResult<RedditTarget> {
    let parsed = parse_reddit_https_url(connector_id, raw)?;
    let segments: Vec<&str> = parsed
        .path_segments()
        .map(|s| s.filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();

    match segments.as_slice() {
        ["user" | "u", user] | ["user" | "u", user, "submitted" | "comments" | "overview"] => {
            if !is_valid_reddit_username(user) {
                return Err(ConnectorError::InvalidInput {
                    field: "profile_url",
                    reason: "invalid Reddit username in profile URL",
                });
            }
            let username = (*user).to_owned();
            let display_url = format!("https://www.reddit.com/user/{username}");
            Ok(RedditTarget::User {
                username,
                display_url,
            })
        }
        ["r", sub] | ["r", sub, "new" | "hot" | "top" | "rising"] => {
            if !is_valid_reddit_subreddit_name(sub) {
                return Err(ConnectorError::InvalidInput {
                    field: "profile_url",
                    reason: "invalid or reserved virtual Reddit subreddit name",
                });
            }
            let subreddit = (*sub).to_owned();
            let display_url = format!("https://www.reddit.com/r/{subreddit}");
            Ok(RedditTarget::Subreddit {
                subreddit,
                display_url,
            })
        }
        _ => Err(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "URL path is not a recognized Reddit /user/:name or /r/:subreddit route",
        }),
    }
}

fn parse_reddit_post_url(connector_id: &SourceId, raw: &str) -> ConnectorResult<RedditTarget> {
    let parsed = parse_reddit_https_url(connector_id, raw).map_err(|e| match e {
        ConnectorError::UnsupportedInput { .. } => ConnectorError::UnsupportedInput {
            connector_id: connector_id.clone(),
            input_kind: SearchInputKind::PostUrl,
        },
        other => other,
    })?;
    let segments: Vec<&str> = parsed
        .path_segments()
        .map(|s| s.filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();

    match segments.as_slice() {
        ["r", sub, "comments", pid] | ["r", sub, "comments", pid, _] => {
            if !is_valid_reddit_subreddit_name(sub) || !is_valid_reddit_base36_id(pid) {
                return Err(ConnectorError::InvalidInput {
                    field: "post_url",
                    reason: "invalid Reddit subreddit or post id in post URL",
                });
            }
            let display_url = format!("https://www.reddit.com/r/{sub}/comments/{pid}");
            Ok(RedditTarget::Post {
                subreddit: Some((*sub).to_owned()),
                post_id: (*pid).to_owned(),
                focus_comment_id: None,
                display_url,
            })
        }
        ["r", sub, "comments", pid, _, cid] => {
            if !is_valid_reddit_subreddit_name(sub)
                || !is_valid_reddit_base36_id(pid)
                || !is_valid_reddit_base36_id(cid)
            {
                return Err(ConnectorError::InvalidInput {
                    field: "post_url",
                    reason: "invalid Reddit subreddit, post id, or comment id in URL",
                });
            }
            let display_url = format!("https://www.reddit.com/r/{sub}/comments/{pid}");
            Ok(RedditTarget::Post {
                subreddit: Some((*sub).to_owned()),
                post_id: (*pid).to_owned(),
                focus_comment_id: Some((*cid).to_owned()),
                display_url,
            })
        }
        ["comments", pid] | ["comments", pid, _] => {
            if !is_valid_reddit_base36_id(pid) {
                return Err(ConnectorError::InvalidInput {
                    field: "post_url",
                    reason: "invalid Reddit post id in /comments/ URL",
                });
            }
            let display_url = format!("https://www.reddit.com/comments/{pid}");
            Ok(RedditTarget::Post {
                subreddit: None,
                post_id: (*pid).to_owned(),
                focus_comment_id: None,
                display_url,
            })
        }
        _ => Err(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "URL path is not a recognized Reddit /comments/:id post route",
        }),
    }
}

fn is_valid_reddit_username(raw: &str) -> bool {
    let t = raw.trim();
    if !(3..=20).contains(&t.len()) {
        return false;
    }
    if t.eq_ignore_ascii_case("me") || t.eq_ignore_ascii_case("deleted") {
        return false;
    }
    t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_reddit_subreddit_name(raw: &str) -> bool {
    let t = raw.trim();
    if !(2..=21).contains(&t.len()) || t.starts_with('_') {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if REDDIT_RESERVED_SUBREDDIT_FEEDS.iter().any(|r| *r == lower) {
        return false;
    }
    t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_reddit_base36_id(raw: &str) -> bool {
    let t = raw.trim();
    (1..=16).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_valid_reddit_cursor(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn clean_reddit_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("t1_")
        .or_else(|| trimmed.strip_prefix("t2_"))
        .or_else(|| trimmed.strip_prefix("t3_"))
        .or_else(|| trimmed.strip_prefix("t5_"))
        .unwrap_or(trimmed)
}

// === Pagination, Comment Tree Extraction & Data Helpers ===

#[derive(Default)]
struct PaginationMetrics {
    pages_requested: u64,
    pages_collected: u64,
    records_received: usize,
    records_accepted: usize,
    duplicates_skipped: usize,
    completed: bool,
    incomplete_reason: Option<String>,
}

impl PaginationMetrics {
    fn set_incomplete(&mut self, reason: &str) {
        self.completed = false;
        if self.incomplete_reason.is_none() {
            self.incomplete_reason = Some(reason.to_owned());
        }
    }

    fn absorb(&mut self, other: &Self) {
        self.pages_requested += other.pages_requested;
        self.pages_collected += other.pages_collected;
        self.records_received += other.records_received;
        self.records_accepted += other.records_accepted;
        self.duplicates_skipped += other.duplicates_skipped;
        if let Some(ref r) = other.incomplete_reason {
            self.set_incomplete(r);
        }
    }

    fn into_completeness(mut self) -> CollectionCompleteness {
        if self.incomplete_reason.is_none() {
            self.completed = true;
        }
        CollectionCompleteness {
            pages_requested: self.pages_requested,
            pages_collected: self.pages_collected,
            records_received: self.records_received as u64,
            records_accepted: self.records_accepted.min(self.records_received) as u64,
            duplicates_skipped: self.duplicates_skipped as u64,
            completed: self.completed,
            incomplete_reason: self.incomplete_reason,
        }
    }
}

struct ExtractedCommentTree {
    comments: Vec<RedditCommentDto>,
    received: usize,
    duplicates_skipped: usize,
    more_truncated_count: usize,
    hit_cap: bool,
}

fn extract_comment_tree(
    nodes: &[serde_json::Value],
    max_comments: usize,
    max_depth: usize,
) -> ExtractedCommentTree {
    let mut out = ExtractedCommentTree {
        comments: Vec::new(),
        received: 0,
        duplicates_skipped: 0,
        more_truncated_count: 0,
        hit_cap: false,
    };
    let mut seen_ids = BTreeSet::<String>::new();
    walk_comment_nodes(nodes, 1, max_comments, max_depth, &mut seen_ids, &mut out);
    out
}

fn walk_comment_nodes(
    nodes: &[serde_json::Value],
    depth: usize,
    max_comments: usize,
    max_depth: usize,
    seen_ids: &mut BTreeSet<String>,
    out: &mut ExtractedCommentTree,
) {
    if depth > max_depth {
        if !nodes.is_empty() {
            out.hit_cap = true;
        }
        return;
    }

    for val in nodes {
        let Some(kind) = val.get("kind").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if kind == "more" {
            let count = val
                .get("data")
                .and_then(|d| d.get("children"))
                .and_then(serde_json::Value::as_array)
                .map_or(1, Vec::len)
                .max(1);
            out.more_truncated_count += count;
            continue;
        }
        if kind != "t1" {
            continue;
        }
        let Ok(thing) = serde_json::from_value::<RedditThingDto<RedditCommentDto>>(val.clone())
        else {
            continue;
        };
        out.received += 1;
        if out.comments.len() >= max_comments {
            out.hit_cap = true;
            return;
        }
        let clean_id = clean_reddit_id(&thing.data.id).to_owned();
        if !clean_id.is_empty() && !seen_ids.insert(clean_id) {
            out.duplicates_skipped += 1;
            continue;
        }
        let replies_val = thing.data.replies.clone();
        out.comments.push(thing.data);

        if let Some(serde_json::Value::Object(obj)) = replies_val {
            if let Some(children) = obj
                .get("data")
                .and_then(|d| d.get("children"))
                .and_then(serde_json::Value::as_array)
            {
                walk_comment_nodes(children, depth + 1, max_comments, max_depth, seen_ids, out);
            }
        }
    }
}

fn parse_reddit_timestamp(raw_utc: Option<f64>) -> SourceTimestamp {
    let Some(secs_f) = raw_utc else {
        return SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    };
    if !secs_f.is_finite() || secs_f < 0.0 || secs_f > 253_402_300_799.0 {
        return SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat);
    }
    let secs_i = secs_f.trunc() as i64;
    match Timestamp::from_unix(secs_i, 0) {
        Ok(ts) => SourceTimestamp::available(ts, TimezoneInfo::Utc, None).unwrap_or_else(|_| {
            SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
        }),
        Err(_) => {
            SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
        }
    }
}

fn parse_reddit_edited_timestamp(raw: Option<&serde_json::Value>) -> Option<SourceTimestamp> {
    let val = raw?;
    if let Some(secs_f) = val.as_f64() {
        let ts = parse_reddit_timestamp(Some(secs_f));
        if matches!(ts, SourceTimestamp::Available { .. }) {
            return Some(ts);
        }
    }
    None
}

fn classify_reddit_removal(
    author: Option<&str>,
    body: Option<&str>,
    removed_by_category: Option<&str>,
) -> Option<String> {
    if let Some(cat) = removed_by_category.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(format!("removed_by_category={cat}"));
    }
    let body_t = body.map(str::trim);
    let author_t = author.map(str::trim);
    if body_t == Some("[removed]") {
        return Some("removed_by_moderator_or_filter".to_owned());
    }
    if body_t == Some("[deleted]") || author_t == Some("[deleted]") {
        return Some("deleted_by_author".to_owned());
    }
    None
}

fn format_reddit_post_content(
    subreddit_prefixed: Option<&str>,
    title: Option<&str>,
    selftext: Option<&str>,
    deleted_or_removed: Option<&str>,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(sub) = subreddit_prefixed {
        parts.push(format!("[{sub}]"));
    }
    if let Some(t) = title
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "[deleted]")
    {
        parts.push(t.to_owned());
    }
    if deleted_or_removed.is_none() {
        if let Some(body) = selftext.map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(body.to_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" — "))
    }
}

fn build_reddit_permalink_url(permalink: Option<&str>, post_id: &str) -> String {
    if let Some(p) = permalink.map(str::trim) {
        if p.starts_with('/') {
            return format!("https://www.reddit.com{p}");
        }
        if p.starts_with("https://") {
            return p.to_owned();
        }
    }
    format!("https://www.reddit.com/comments/{post_id}")
}

fn build_reddit_media_ref(
    case_id: &CaseId,
    collected_at: Timestamp,
    raw_url: &str,
    media_type: MediaKind,
    alt_text: Option<String>,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
) -> Option<PublicMediaReference> {
    let trimmed = raw_url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return None;
    }
    let media_url = SourceLocator::url(trimmed).ok()?;
    Some(PublicMediaReference {
        case_id: case_id.clone(),
        media_id: Some(trimmed.chars().take(120).collect()),
        media_url: Some(media_url),
        media_type,
        mime_type: None,
        download_permitted_by_source: false,
        downloaded_evidence: None,
        alt_text,
        observed_at: collected_at,
        source_timestamp: SourceTimestamp::unavailable(
            TimestampUnavailableReason::NotExposedBySource,
        ),
        source: SourceReference::new(
            source.source_id().clone(),
            "Reddit Public Media Reference",
            source.locator().clone(),
            DataOrigin::PublicWeb,
        )
        .ok()?,
        confidence: confidence.clone(),
        status: FindingStatus::Observed,
    })
}

fn infer_reddit_media_kind(url: &str, is_video: bool) -> MediaKind {
    if is_video || url.contains("v.redd.it") || url.ends_with(".mp4") {
        return MediaKind::Video;
    }
    let lower = url.to_ascii_lowercase();
    if lower.contains("i.redd.it")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".png")
        || lower.ends_with(".gif")
        || lower.ends_with(".webp")
    {
        return MediaKind::Image;
    }
    MediaKind::Other("external_link".to_owned())
}

fn derive_activity_window(snapshot: &CollectionSnapshot) -> (SourceTimestamp, SourceTimestamp) {
    let mut best_min: Option<(Timestamp, SourceTimestamp)> = None;
    let mut best_max: Option<(Timestamp, SourceTimestamp)> = None;
    for p in &snapshot.posts {
        if let SourceTimestamp::Available { timestamp, .. } = &p.published_at {
            if best_min.as_ref().is_none_or(|(m, _)| timestamp < m) {
                best_min = Some((*timestamp, p.published_at.clone()));
            }
            if best_max.as_ref().is_none_or(|(m, _)| timestamp > m) {
                best_max = Some((*timestamp, p.published_at.clone()));
            }
        }
    }
    let unavail = SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    (
        best_min.map(|(_, s)| s).unwrap_or_else(|| unavail.clone()),
        best_max.map(|(_, s)| s).unwrap_or(unavail),
    )
}

fn finalize_snapshot_deterministically(snapshot: &mut CollectionSnapshot) {
    snapshot.posts.sort_by(|a, b| a.post_id.cmp(&b.post_id));
    snapshot
        .comments
        .sort_by(|a, b| a.comment_id.cmp(&b.comment_id));
    snapshot.media_references.sort_by(|a, b| {
        a.media_url
            .as_ref()
            .map(SourceLocator::as_str)
            .cmp(&b.media_url.as_ref().map(SourceLocator::as_str))
    });
    snapshot
        .revisions
        .sort_by(|a, b| a.revision_id.cmp(&b.revision_id));
}

fn append_captured_chunk(log: &mut Vec<u8>, chunk: &[u8]) {
    if log.len() >= MAX_CAPTURED_EVIDENCE_BYTES {
        return;
    }
    if !log.is_empty() {
        log.push(b'\n');
    }
    let room = MAX_CAPTURED_EVIDENCE_BYTES - log.len();
    let take = chunk.len().min(room);
    log.extend_from_slice(&chunk[..take]);
}

fn build_snapshot_inv_id(
    connector_id: &SourceId,
    evidence: &EvidenceReference,
    prefix: &str,
) -> ConnectorResult<InvestigationId> {
    let suffix = evidence
        .sha256()
        .map(|s| &s.as_str()[..12])
        .unwrap_or("snapshot");
    InvestigationId::new(format!("{prefix}-{suffix}")).map_err(|_| {
        ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "invalid Reddit snapshot investigation id",
        }
    })
}

fn build_snapshot_id(evidence: &EvidenceReference, prefix: &str) -> String {
    let suffix = evidence
        .sha256()
        .map(|s| &s.as_str()[..16])
        .unwrap_or("captured");
    format!("{prefix}-{suffix}")
}

fn derive_initial_status(enabled: bool, has_credentials: bool) -> ConnectorStatus {
    if !enabled {
        ConnectorStatus::Unavailable
    } else if !has_credentials {
        ConnectorStatus::ApiRequired
    } else {
        ConnectorStatus::Limited
    }
}

fn build_metadata(id: SourceId) -> ConnectorMetadata {
    ConnectorMetadata {
        id,
        name: "Reddit Public Data API Connector",
        description:
            "Queries official Reddit OAuth2 REST endpoints for public profiles, subreddits, posts, and comment threads.",
        provider_id: "reddit",
        version: "0.1.0",
        requires_credentials: true,
        capabilities: vec![
            ConnectorCapability {
                input_kind: SearchInputKind::ProfileUrl,
                finding_types: vec![FindingType::Profile, FindingType::HistoricalSnapshot],
                data_origin: DataOrigin::PublicWeb,
                summary: "Reddit user (/user/:name) or public subreddit (/r/:sub) lookup",
            },
            ConnectorCapability {
                input_kind: SearchInputKind::PostUrl,
                finding_types: vec![FindingType::Post, FindingType::Comment],
                data_origin: DataOrigin::PublicWeb,
                summary: "Reddit public submission and comment thread URL lookup",
            },
            ConnectorCapability {
                input_kind: SearchInputKind::Username,
                finding_types: vec![FindingType::Profile, FindingType::Post],
                data_origin: DataOrigin::PublicWeb,
                summary: "Reddit account username lookup via official OAuth2 REST API",
            },
        ],
    }
}

fn validate_loopback_url(connector_id: &SourceId, raw: &str) -> ConnectorResult<String> {
    let parsed =
        reqwest::Url::parse(raw.trim()).map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "invalid loopback mock Reddit URL",
        })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "loopback mock Reddit URL must use http:// or https://",
        });
    }
    if parsed.host_str() != Some("127.0.0.1") {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "loopback mock constructor strictly requires 127.0.0.1 host",
        });
    }
    Ok(parsed.as_str().to_owned())
}

async fn enforce_public_dns_target(connector_id: &SourceId, url: &str) -> ConnectorResult<()> {
    let parsed = reqwest::Url::parse(url).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: connector_id.clone(),
        reason: "malformed Reddit endpoint URL",
    })?;
    if parsed.scheme() != "https" {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "production Reddit endpoints require https://",
        });
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "Reddit URL missing host",
        })?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs =
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| ConnectorError::HttpTransport {
                connector_id: connector_id.clone(),
                reason: "DNS lookup failed for Reddit endpoint",
            })?;
    let mut resolved = 0usize;
    for addr in addrs {
        resolved += 1;
        if !is_public_routabled_ip(addr.ip()) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: connector_id.clone(),
                reason: "Reddit endpoint resolved to disallowed private or loopback IP address",
            });
        }
    }
    if resolved == 0 {
        return Err(ConnectorError::HttpTransport {
            connector_id: connector_id.clone(),
            reason: "DNS lookup yielded no addresses for Reddit endpoint",
        });
    }
    Ok(())
}

fn is_public_routabled_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4 == Ipv4Addr::new(100, 64, 0, 1))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn is_cancelled_err(
    err: &ConnectorError,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> bool {
    matches!(err, ConnectorError::ProviderUnavailable { reason, .. } if reason.contains("cancelled"))
        || cancel.is_some_and(|rx| *rx.borrow())
}

fn unknown_reddit_source_id() -> SourceId {
    match SourceId::new(REDDIT_CONNECTOR_ID) {
        Ok(id) => id,
        Err(_) => unreachable!("static REDDIT_CONNECTOR_ID is valid"),
    }
}

// === Official Reddit API JSON Deserialization DTOs ===

#[derive(Debug, Deserialize)]
struct RedditOAuthTokenDto {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedditThingDto<T> {
    kind: String,
    data: T,
}

#[derive(Debug, Deserialize)]
struct RedditListingDto<T> {
    after: Option<String>,
    children: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct RedditAccountDto {
    id: Option<String>,
    name: String,
    created_utc: Option<f64>,
    link_karma: Option<i64>,
    comment_karma: Option<i64>,
    total_karma: Option<i64>,
    verified: Option<bool>,
    is_suspended: Option<bool>,
    icon_img: Option<String>,
    subreddit: Option<RedditUserSubredditDto>,
}

#[derive(Debug, Deserialize)]
struct RedditUserSubredditDto {
    title: Option<String>,
    public_description: Option<String>,
    subscribers: Option<u64>,
    icon_img: Option<String>,
    banner_img: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedditSubredditAboutDto {
    id: Option<String>,
    display_name: Option<String>,
    display_name_prefixed: Option<String>,
    title: Option<String>,
    public_description: Option<String>,
    subscribers: Option<u64>,
    active_user_count: Option<u64>,
    created_utc: Option<f64>,
    over18: Option<bool>,
    quarantine: Option<bool>,
    subreddit_type: Option<String>,
    icon_img: Option<String>,
    banner_img: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedditLinkDto {
    id: String,
    author: Option<String>,
    author_fullname: Option<String>,
    subreddit_name_prefixed: Option<String>,
    title: Option<String>,
    selftext: Option<String>,
    permalink: Option<String>,
    url: Option<String>,
    url_overridden_by_dest: Option<String>,
    thumbnail: Option<String>,
    is_video: Option<bool>,
    created_utc: Option<f64>,
    edited: Option<serde_json::Value>,
    score: Option<i64>,
    upvote_ratio: Option<f64>,
    num_comments: Option<u64>,
    num_crossposts: Option<u64>,
    locked: Option<bool>,
    over_18: Option<bool>,
    removed_by_category: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedditCommentDto {
    id: String,
    link_id: Option<String>,
    parent_id: Option<String>,
    author: Option<String>,
    author_fullname: Option<String>,
    body: Option<String>,
    permalink: Option<String>,
    created_utc: Option<f64>,
    score: Option<i64>,
    removed_by_category: Option<String>,
    replies: Option<serde_json::Value>,
}

trait HasRedditId {
    fn reddit_id(&self) -> &str;
}

impl HasRedditId for RedditLinkDto {
    fn reddit_id(&self) -> &str {
        &self.id
    }
}

impl HasRedditId for RedditCommentDto {
    fn reddit_id(&self) -> &str {
        &self.id
    }
}
