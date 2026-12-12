//! Bluesky AT Protocol public AppView Deep Search & OSINT connector.
//!
//! Queries ONLY official, unauthenticated public XRPC read endpoints hosted on
//! Bluesky's public AppView (`https://public.api.bsky.app/xrpc/...`):
//! - `app.bsky.actor.getProfile`
//! - `app.bsky.feed.getAuthorFeed`
//! - `app.bsky.feed.getPostThread`
//! - `app.bsky.feed.getLikes`
//! - `app.bsky.feed.getRepostedBy`
//! - `com.atproto.identity.resolveHandle`
//!
//! Security & forensic guarantees:
//! - Production constructor binds strictly to HTTPS `public.api.bsky.app` (no user-controlled base URLs).
//! - Rejects arbitrary hosts, disables HTTP redirects, enforces connect + request timeouts,
//!   bounds response sizes and pagination loops, and validates resolved DNS IPs against private/loopback ranges
//!   (noting that when an explicit proxy is configured, DNS resolution occurs on the proxy).
//! - Never bypasses authentication, never scrapes private/blocked accounts, and never downloads media bytes.
//! - Preserves missing/unexposed fields explicitly and never treats `#notFoundPost` or missing snapshots as
//!   authoritative confirmation of deletion.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use anviksha_config::ProxyConfig;
use anviksha_core::{
    compare_post_revisions, CaseId, CollectionCompleteness, CollectionSnapshot,
    ConfidenceAssessment, ConfidenceLevel, ContentRevision, DataOrigin, EngagementActionKind,
    EvidenceId, EvidenceReference, FindingStatus, FindingType, HistoricalActivity,
    HistoricalIntegrityState, InvestigationId, MediaKind, PlatformAccountRef, PublicComment,
    PublicEngagement, PublicEngagementRecord, PublicMediaReference, PublicPost,
    PublicProfileActivity, RevisionComparison, SeverityLevel, SourceId, SourceLocator,
    SourceReference, SourceTimestamp, Timestamp, TimestampUnavailableReason, TimezoneInfo,
};
use anviksha_evidence::{compute_sha256_streaming, EmptyPayloadPolicy};
use async_trait::async_trait;
use serde::Deserialize;

use crate::deep_search::{
    validate_deep_connector_query, DeepCollectionQuery, DeepSearchCapabilityDescriptor,
    DeepSearchCapabilityKind, DeepSearchConnector, DeepSearchOutcome,
};
use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::reliability::{
    ExtendedHttpOutcome, HttpOutcome, HttpRequestConfig, ResilientHttpClient,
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

pub const DEFAULT_BLUESKY_PUBLIC_API_BASE: &str = "https://public.api.bsky.app";
pub const BLUESKY_CONNECTOR_ID: &str = "bluesky-public";
pub const BLUESKY_ALLOWED_API_HOSTS: &[&str] = &["public.api.bsky.app"];

const BLUESKY_HEALTH_ACTOR: &str = "bsky.app";
const MAX_FEED_LIMIT: u8 = 100;
const MAX_FEED_PAGES_CAP: usize = 10;
const MAX_ENGAGEMENT_PAGES_CAP: usize = 5;
const MAX_THREAD_DEPTH_CAP: u16 = 20;
const MAX_PARENT_HEIGHT_CAP: u16 = 20;
const MAX_PROFILE_THREAD_FETCHES_CAP: usize = 10;
const MAX_FEED_RECORDS_CAP: usize = 500;
const MAX_ENGAGEMENT_RECORDS_CAP: usize = 1000;
const MAX_COMMENT_RECORDS_CAP: usize = 1000;
const MAX_CURSOR_LEN: usize = 512;

const BLUESKY_DEEP_CAPABILITIES: [DeepSearchCapabilityDescriptor; 6] = [
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Discovers public Bluesky posts via app.bsky.feed.getAuthorFeed or getPostThread",
        limitation_note: Some("Requires valid ATProto handle or https://bsky.app URL; bounded pagination"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicCommentCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects public thread replies via app.bsky.feed.getPostThread within bounded depth",
        limitation_note: Some("#notFoundPost and #blockedPost nodes remain unconfirmed/restricted; deleted text is never invented"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicEngagementCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects public engagement counts, liker DIDs/handles + timestamps (getLikes), and reposter DIDs/handles (getRepostedBy)",
        limitation_note: Some("View counts and individual repost timestamps are not exposed by the public AppView API"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicMediaReferences,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Preserves public Bluesky image, video, thumbnail, avatar, and banner URL references",
        limitation_note: Some("Reference preservation only; downloading external media bytes is disabled"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::HistoricalSnapshots,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Captures current public Bluesky profile/post state into an immutable SHA-256 CollectionSnapshot",
        limitation_note: Some("AppView does not expose deleted historical post revisions that were not previously captured"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Compares a case-scoped ANVIKSHA prior_snapshot against comparison_snapshot or a fresh Bluesky capture",
        limitation_note: Some("Missing previously observed items are recorded as NoLongerVisible, never ConfirmedDeleted"),
    },
];

/// Strict pagination and recursion bounds preventing unbounded API crawls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlueskyCollectionBounds {
    pub feed_page_limit: u8,
    pub max_feed_pages: usize,
    pub engagement_page_limit: u8,
    pub max_engagement_pages: usize,
    pub thread_depth: u16,
    pub parent_height: u16,
    pub max_profile_post_threads: usize,
    pub max_feed_records: usize,
    pub max_engagement_records: usize,
    pub max_comment_records: usize,
}

impl Default for BlueskyCollectionBounds {
    fn default() -> Self {
        Self {
            feed_page_limit: 25,
            max_feed_pages: 2,
            engagement_page_limit: 50,
            max_engagement_pages: 2,
            thread_depth: 6,
            parent_height: 2,
            max_profile_post_threads: 3,
            max_feed_records: 100,
            max_engagement_records: 200,
            max_comment_records: 200,
        }
    }
}

impl BlueskyCollectionBounds {
    pub fn validate(&self, connector_id: &SourceId) -> ConnectorResult<()> {
        if self.feed_page_limit == 0 || self.feed_page_limit > MAX_FEED_LIMIT {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "feed_page_limit must be between 1 and 100",
            });
        }
        if self.max_feed_pages == 0 || self.max_feed_pages > MAX_FEED_PAGES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_feed_pages must be between 1 and 10",
            });
        }
        if self.engagement_page_limit == 0 || self.engagement_page_limit > MAX_FEED_LIMIT {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "engagement_page_limit must be between 1 and 100",
            });
        }
        if self.max_engagement_pages == 0 || self.max_engagement_pages > MAX_ENGAGEMENT_PAGES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_engagement_pages must be between 1 and 5",
            });
        }
        if self.thread_depth == 0 || self.thread_depth > MAX_THREAD_DEPTH_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "thread_depth must be between 1 and 20",
            });
        }
        if self.parent_height > MAX_PARENT_HEIGHT_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "parent_height cannot exceed 20",
            });
        }
        if self.max_profile_post_threads == 0
            || self.max_profile_post_threads > MAX_PROFILE_THREAD_FETCHES_CAP
        {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_profile_post_threads must be between 1 and 10",
            });
        }
        if self.max_feed_records == 0 || self.max_feed_records > MAX_FEED_RECORDS_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_feed_records must be between 1 and 500",
            });
        }
        if self.max_engagement_records == 0
            || self.max_engagement_records > MAX_ENGAGEMENT_RECORDS_CAP
        {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_engagement_records must be between 1 and 1000",
            });
        }
        if self.max_comment_records == 0 || self.max_comment_records > MAX_COMMENT_RECORDS_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_comment_records must be between 1 and 1000",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlueskyTarget {
    Actor {
        actor: String,
        display_url: String,
    },
    Post {
        actor: String,
        rkey: String,
        display_url: String,
    },
}

enum ResolvedPostUri {
    AtUri(String),
    NotFound(String),
    Restricted(&'static str),
}

enum XrpcJsonResult<T> {
    Ok(T, Vec<u8>),
    NotFound(Vec<u8>),
    Restricted(&'static str, Vec<u8>),
}

#[derive(Debug, Deserialize)]
struct XrpcErrorDto {
    error: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveHandleDto {
    did: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileViewDetailedDto {
    did: String,
    handle: String,
    display_name: Option<String>,
    description: Option<String>,
    avatar: Option<String>,
    banner: Option<String>,
    followers_count: Option<u64>,
    follows_count: Option<u64>,
    posts_count: Option<u64>,
    created_at: Option<String>,
    indexed_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActorBasicDto {
    did: String,
    handle: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StrongRefDto {
    uri: String,
    #[allow(dead_code)]
    cid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplyRefDto {
    root: Option<StrongRefDto>,
    parent: Option<StrongRefDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostRecordDto {
    text: Option<String>,
    created_at: Option<String>,
    reply: Option<ReplyRefDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostViewDto {
    uri: String,
    cid: Option<String>,
    author: ActorBasicDto,
    record: Option<PostRecordDto>,
    reply_count: Option<u64>,
    repost_count: Option<u64>,
    like_count: Option<u64>,
    quote_count: Option<u64>,
    embed: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct FeedViewPostDto {
    post: PostViewDto,
}

#[derive(Debug, Deserialize)]
struct AuthorFeedResponseDto {
    cursor: Option<String>,
    #[serde(default)]
    feed: Vec<FeedViewPostDto>,
}

#[derive(Debug, Deserialize)]
struct GetPostThreadResponseDto {
    thread: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetLikesResponseDto {
    cursor: Option<String>,
    #[serde(default)]
    likes: Vec<LikeEntryDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LikeEntryDto {
    created_at: Option<String>,
    actor: ActorBasicDto,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetRepostedByResponseDto {
    cursor: Option<String>,
    #[serde(default)]
    reposted_by: Vec<ActorBasicDto>,
}

#[derive(Debug, Default)]
struct BlueskyMetrics {
    request_success_total: AtomicU64,
    request_failure_total: AtomicU64,
    rate_limit_total: AtomicU64,
    timeout_total: AtomicU64,
    partial_collection_total: AtomicU64,
    last_successful_health_check: Mutex<Option<Timestamp>>,
    last_collection_attempt: Mutex<Option<Timestamp>>,
    last_successful_collection: Mutex<Option<Timestamp>>,
}

impl BlueskyMetrics {
    fn record_attempt(&self, ts: Timestamp) {
        if let Ok(mut g) = self.last_collection_attempt.lock() {
            *g = Some(ts);
        }
    }

    fn record_success(&self, ts: Timestamp) {
        if let Ok(mut g) = self.last_successful_collection.lock() {
            *g = Some(ts);
        }
    }

    fn record_health_ok(&self, ts: Timestamp) {
        if let Ok(mut g) = self.last_successful_health_check.lock() {
            *g = Some(ts);
        }
    }
}

#[derive(Debug, Default, Clone)]
struct PaginationMetrics {
    pages_requested: usize,
    pages_collected: usize,
    records_received: usize,
    records_accepted: usize,
    duplicates_skipped: usize,
    incomplete_reason: Option<String>,
}

impl PaginationMetrics {
    fn absorb(&mut self, other: &Self) {
        self.pages_requested = self.pages_requested.saturating_add(other.pages_requested);
        self.pages_collected = self.pages_collected.saturating_add(other.pages_collected);
        self.records_received = self.records_received.saturating_add(other.records_received);
        self.records_accepted = self.records_accepted.saturating_add(other.records_accepted);
        self.duplicates_skipped = self
            .duplicates_skipped
            .saturating_add(other.duplicates_skipped);
        if let Some(ref reason) = other.incomplete_reason {
            self.set_incomplete(reason);
        }
    }

    fn set_incomplete(&mut self, reason: impl Into<String>) {
        let msg = reason.into();
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return;
        }
        match &mut self.incomplete_reason {
            Some(existing) if !existing.contains(trimmed) => {
                existing.push_str("; ");
                existing.push_str(trimmed);
            }
            None => {
                self.incomplete_reason = Some(trimmed.to_owned());
            }
            _ => {}
        }
    }

    fn into_completeness(self) -> CollectionCompleteness {
        let pages_collected = self.pages_collected.min(self.pages_requested) as u64;
        let records_accepted = self.records_accepted.min(self.records_received) as u64;
        let completed = self.incomplete_reason.is_none();
        CollectionCompleteness {
            pages_requested: self.pages_requested as u64,
            pages_collected,
            records_received: self.records_received as u64,
            records_accepted,
            duplicates_skipped: self.duplicates_skipped as u64,
            completed,
            incomplete_reason: self.incomplete_reason,
        }
    }
}

/// Official Bluesky AT Protocol public AppView connector.
///
/// Production instances created via [`BlueskyConnector::new`] connect strictly to
/// `https://public.api.bsky.app` with redirects disabled and DNS anti-rebinding validation.
pub struct BlueskyConnector {
    metadata: ConnectorMetadata,
    base_url: String,
    http: ResilientHttpClient,
    http_timeout: Duration,
    bounds: BlueskyCollectionBounds,
    proxy_configured: bool,
    is_loopback_test: bool,
    status: RwLock<ConnectorStatus>,
    metrics: BlueskyMetrics,
}

impl BlueskyConnector {
    /// Creates a production Bluesky connector pinned strictly to `https://public.api.bsky.app`.
    pub fn new(
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        bounds: BlueskyCollectionBounds,
    ) -> ConnectorResult<Self> {
        Self::build_internal(
            DEFAULT_BLUESKY_PUBLIC_API_BASE.to_owned(),
            http_config,
            proxy,
            bounds,
            false,
        )
    }

    /// Creates a loopback-only test instance strictly accepting `127.0.0.1:<port>` mock servers.
    ///
    /// Rejects non-loopback hosts, hostnames, private LAN IPs, and external endpoints so this
    /// helper cannot weaken production SSRF boundaries.
    pub fn new_loopback_mock(
        loopback_base_url: impl Into<String>,
        http_config: HttpRequestConfig,
        bounds: BlueskyCollectionBounds,
    ) -> ConnectorResult<Self> {
        let base = loopback_base_url
            .into()
            .trim()
            .trim_end_matches('/')
            .to_owned();
        validate_loopback_mock_url(&base)?;
        Self::build_internal(base, http_config, None, bounds, true)
    }

    fn build_internal(
        base_url: String,
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        bounds: BlueskyCollectionBounds,
        is_loopback_test: bool,
    ) -> ConnectorResult<Self> {
        let id = SourceId::new(BLUESKY_CONNECTOR_ID).map_err(|_| ConnectorError::InvalidInput {
            field: "source_id",
            reason: "failed constructing static bluesky connector id",
        })?;
        bounds.validate(&id)?;
        let timeout = http_config.timeout;
        let http = ResilientHttpClient::new(&id, http_config, proxy)?;

        let metadata = ConnectorMetadata {
            id,
            name: "Bluesky AT Protocol Public API",
            description: "Queries public Bluesky AppView XRPC endpoints without credentials",
            provider_id: "bluesky-atproto",
            version: "0.1.0",
            requires_credentials: false,
            capabilities: vec![
                ConnectorCapability {
                    input_kind: SearchInputKind::Username,
                    finding_types: vec![
                        FindingType::Profile,
                        FindingType::Post,
                        FindingType::HistoricalSnapshot,
                        FindingType::UsernameMatch,
                    ],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public Bluesky profile, posts, engagement, and media refs by ATProto handle",
                },
                ConnectorCapability {
                    input_kind: SearchInputKind::ProfileUrl,
                    finding_types: vec![
                        FindingType::Profile,
                        FindingType::Post,
                        FindingType::HistoricalSnapshot,
                    ],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public Bluesky collection from https://bsky.app/profile/<actor>",
                },
                ConnectorCapability {
                    input_kind: SearchInputKind::PostUrl,
                    finding_types: vec![
                        FindingType::Post,
                        FindingType::Comment,
                        FindingType::HistoricalSnapshot,
                    ],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public Bluesky thread, comments, engagement, and media refs from post URL",
                },
            ],
        };

        let instance = Self {
            metadata,
            base_url,
            http,
            http_timeout: timeout,
            bounds,
            proxy_configured: proxy.is_some(),
            is_loopback_test,
            status: RwLock::new(ConnectorStatus::Limited),
            metrics: BlueskyMetrics::default(),
        };
        instance.validate_config()?;
        Ok(instance)
    }

    /// Marks this connector temporarily unavailable (for failure-mode or maintenance testing).
    pub fn set_unavailable(&self) {
        if let Ok(mut guard) = self.status.write() {
            *guard = ConnectorStatus::Unavailable;
        }
    }

    /// Verifies fixed trusted host pinning and mitigates DNS-rebinding in production mode.
    async fn ensure_safe_destination(&self) -> ConnectorResult<()> {
        if self.is_loopback_test {
            return validate_loopback_mock_url(&self.base_url);
        }

        validate_production_base_url(&self.metadata.id, &self.base_url)?;
        if self.proxy_configured {
            return Ok(());
        }

        let lookup = tokio::time::timeout(
            self.http_timeout,
            tokio::net::lookup_host((BLUESKY_ALLOWED_API_HOSTS[0], 443)),
        )
        .await
        .map_err(|_| ConnectorError::Timeout {
            connector_id: self.metadata.id.clone(),
        })?
        .map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "DNS resolution failed for Bluesky public API host",
        })?;

        let addrs: Vec<IpAddr> = lookup.map(|sa| sa.ip()).collect();
        if addrs.is_empty() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "DNS returned no IP addresses for Bluesky public API host",
            });
        }
        if addrs.iter().copied().any(is_non_public_ip) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky host resolved to non-public or loopback IP address (blocked by anti-SSRF guard)",
            });
        }
        Ok(())
    }

    async fn xrpc_get<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: &[(&str, &str)],
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<XrpcJsonResult<T>> {
        if cancel.is_some_and(|rx| *rx.borrow()) {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "connector execution cancelled",
            });
        }
        if let Err(err) = self.ensure_safe_destination().await {
            if matches!(err, ConnectorError::Timeout { .. }) {
                self.metrics.timeout_total.fetch_add(1, Ordering::Relaxed);
            }
            self.metrics
                .request_failure_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }

        let mut url =
            reqwest::Url::parse(&format!("{}/xrpc/{method}", self.base_url)).map_err(|_| {
                ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed constructing Bluesky XRPC URL",
                }
            })?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }

        let headers = [("Accept", "application/json")];
        let outcome = match self
            .http
            .get_allowing_bad_request(&self.metadata.id, url.as_str(), &headers, cancel)
            .await
        {
            Ok(o) => o,
            Err(err) => {
                match &err {
                    ConnectorError::RateLimited { .. } => {
                        self.metrics
                            .rate_limit_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .request_failure_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    ConnectorError::Timeout { .. } => {
                        self.metrics.timeout_total.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .request_failure_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    _ if is_cancelled_err(&err, cancel) => {}
                    _ => {
                        self.metrics
                            .request_failure_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                return Err(err);
            }
        };

        match outcome {
            ExtendedHttpOutcome::Standard(HttpOutcome::Success { body, .. }) => {
                let parsed: T = serde_json::from_slice(&body).map_err(|_| {
                    self.metrics
                        .request_failure_total
                        .fetch_add(1, Ordering::Relaxed);
                    ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed JSON payload returned by Bluesky XRPC endpoint",
                    }
                })?;
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(XrpcJsonResult::Ok(parsed, body))
            }
            ExtendedHttpOutcome::Standard(HttpOutcome::NotFound) => {
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(XrpcJsonResult::NotFound(Vec::new()))
            }
            ExtendedHttpOutcome::Standard(HttpOutcome::Restricted { reason, .. }) => {
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(XrpcJsonResult::Restricted(reason, Vec::new()))
            }
            ExtendedHttpOutcome::BadRequest { body } => {
                if let Ok(err_dto) = serde_json::from_slice::<XrpcErrorDto>(&body) {
                    let msg_lower = err_dto.message.unwrap_or_default().to_ascii_lowercase();
                    let err_lower = err_dto.error.unwrap_or_default().to_ascii_lowercase();
                    if msg_lower.contains("not found")
                        || msg_lower.contains("unable to resolve handle")
                        || msg_lower.contains("could not find")
                    {
                        self.metrics
                            .request_success_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(XrpcJsonResult::NotFound(body));
                    }
                    if msg_lower.contains("suspended")
                        || msg_lower.contains("taken down")
                        || msg_lower.contains("blocked")
                        || err_lower.contains("accounttakedown")
                        || err_lower.contains("accountsuspended")
                    {
                        self.metrics
                            .request_success_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(XrpcJsonResult::Restricted(
                            "Bluesky account or record is suspended or restricted",
                            body,
                        ));
                    }
                }
                self.metrics
                    .request_failure_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(ConnectorError::HttpTransport {
                    connector_id: self.metadata.id.clone(),
                    reason: "Bluesky XRPC endpoint rejected request with HTTP 400",
                })
            }
        }
    }

    async fn resolve_post_at_uri(
        &self,
        actor: &str,
        rkey: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<ResolvedPostUri> {
        if is_valid_atproto_did(actor) {
            return Ok(ResolvedPostUri::AtUri(format!(
                "at://{actor}/app.bsky.feed.post/{rkey}"
            )));
        }

        match self
            .xrpc_get::<ResolveHandleDto>(
                "com.atproto.identity.resolveHandle",
                &[("handle", actor)],
                cancel,
            )
            .await?
        {
            XrpcJsonResult::Ok(dto, body) => {
                append_captured_chunk(raw_log, &body);
                if !is_valid_atproto_did(&dto.did) {
                    return Err(ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "Bluesky resolveHandle returned an invalid DID format",
                    });
                }
                Ok(ResolvedPostUri::AtUri(format!(
                    "at://{}/app.bsky.feed.post/{rkey}",
                    dto.did.trim()
                )))
            }
            XrpcJsonResult::NotFound(body) => {
                append_captured_chunk(raw_log, &body);
                Ok(ResolvedPostUri::NotFound(actor.to_owned()))
            }
            XrpcJsonResult::Restricted(reason, body) => {
                append_captured_chunk(raw_log, &body);
                Ok(ResolvedPostUri::Restricted(reason))
            }
        }
    }

    async fn fetch_profile(
        &self,
        actor: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<XrpcJsonResult<ProfileViewDetailedDto>> {
        let res = self
            .xrpc_get::<ProfileViewDetailedDto>(
                "app.bsky.actor.getProfile",
                &[("actor", actor)],
                cancel,
            )
            .await?;
        match &res {
            XrpcJsonResult::Ok(_, b)
            | XrpcJsonResult::NotFound(b)
            | XrpcJsonResult::Restricted(_, b) => append_captured_chunk(raw_log, b),
        }
        Ok(res)
    }

    async fn fetch_author_feed_paginated(
        &self,
        actor: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<(Vec<PostViewDto>, Vec<String>, PaginationMetrics)> {
        let mut all_posts = Vec::new();
        let mut seen_uris = BTreeSet::new();
        let mut notes = Vec::new();
        let mut metrics = PaginationMetrics::default();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let limit_str = self.bounds.feed_page_limit.to_string();

        for page_idx in 0..self.bounds.max_feed_pages {
            if cancel.is_some_and(|rx| *rx.borrow()) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "connector execution cancelled",
                });
            }

            metrics.pages_requested += 1;
            let mut params = vec![
                ("actor", actor),
                ("limit", limit_str.as_str()),
                ("filter", "posts_with_replies"),
            ];
            let cursor_holder;
            if let Some(ref c) = cursor {
                cursor_holder = c.clone();
                params.push(("cursor", cursor_holder.as_str()));
            }

            match self
                .xrpc_get::<AuthorFeedResponseDto>("app.bsky.feed.getAuthorFeed", &params, cancel)
                .await?
            {
                XrpcJsonResult::Ok(page, body) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    let empty_page = page.feed.is_empty();
                    let mut hit_record_cap = false;

                    for item in page.feed {
                        metrics.records_received += 1;
                        if !seen_uris.insert(item.post.uri.clone()) {
                            metrics.duplicates_skipped += 1;
                            continue;
                        }
                        if all_posts.len() >= self.bounds.max_feed_records {
                            hit_record_cap = true;
                            let reason = format!(
                                "Reached configured Bluesky max_feed_records cap ({})",
                                self.bounds.max_feed_records
                            );
                            metrics.set_incomplete(&reason);
                            notes.push(reason);
                            break;
                        }
                        metrics.records_accepted += 1;
                        all_posts.push(item.post);
                    }

                    if hit_record_cap {
                        break;
                    }

                    let raw_cursor = page.cursor.as_deref().map(str::trim).unwrap_or("");
                    if raw_cursor.is_empty() {
                        break;
                    }
                    if !is_valid_cursor(raw_cursor) {
                        return Err(ConnectorError::ProviderUnavailable {
                            connector_id: self.metadata.id.clone(),
                            reason: "Bluesky getAuthorFeed pagination returned a malformed cursor",
                        });
                    }
                    let next_cursor = raw_cursor.to_owned();

                    if empty_page {
                        let reason =
                            "Stopped Bluesky feed pagination on empty page carrying a dangling cursor"
                                .to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }

                    if !seen_cursors.insert(next_cursor.clone()) {
                        let reason = "Stopped Bluesky feed pagination early due to repeated cursor"
                            .to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }

                    if all_posts.len() >= self.bounds.max_feed_records {
                        let reason = format!(
                            "Reached configured Bluesky max_feed_records cap ({})",
                            self.bounds.max_feed_records
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }

                    if page_idx + 1 == self.bounds.max_feed_pages {
                        let reason = format!(
                            "Reached configured Bluesky feed pagination cap ({} page(s))",
                            self.bounds.max_feed_pages
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    cursor = Some(next_cursor);
                }
                XrpcJsonResult::NotFound(body) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    break;
                }
                XrpcJsonResult::Restricted(reason, body) => {
                    append_captured_chunk(raw_log, &body);
                    let msg = format!("Author feed restricted on page {}: {reason}", page_idx + 1);
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
            }
        }

        Ok((all_posts, notes, metrics))
    }

    async fn fetch_post_engagement(
        &self,
        at_uri: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<(
        Vec<PublicEngagementRecord>,
        Vec<String>,
        bool,
        bool,
        PaginationMetrics,
    )> {
        let mut records = Vec::new();
        let mut seen_actors = BTreeSet::new();
        let mut notes = Vec::new();
        let mut metrics = PaginationMetrics::default();
        let mut likes_partial_failure = false;
        let mut likes_restricted = false;

        let limit_str = self.bounds.engagement_page_limit.to_string();

        // 1. Paginated `app.bsky.feed.getLikes` (returns real actor DID/handle + like `createdAt`).
        let mut like_cursor: Option<String> = None;
        let mut seen_like_cursors = BTreeSet::new();
        for page_idx in 0..self.bounds.max_engagement_pages {
            if cancel.is_some_and(|rx| *rx.borrow()) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "connector execution cancelled",
                });
            }
            if records.len() >= self.bounds.max_engagement_records {
                let reason = format!(
                    "Reached configured Bluesky max_engagement_records cap ({})",
                    self.bounds.max_engagement_records
                );
                metrics.set_incomplete(&reason);
                notes.push(reason);
                break;
            }

            metrics.pages_requested += 1;
            let mut params = vec![("uri", at_uri), ("limit", limit_str.as_str())];
            let c_hold;
            if let Some(ref c) = like_cursor {
                c_hold = c.clone();
                params.push(("cursor", c_hold.as_str()));
            }
            match self
                .xrpc_get::<GetLikesResponseDto>("app.bsky.feed.getLikes", &params, cancel)
                .await
            {
                Ok(XrpcJsonResult::Ok(resp, body)) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    let empty = resp.likes.is_empty();
                    let mut hit_cap = false;

                    for like in resp.likes {
                        metrics.records_received += 1;
                        if let Ok(actor) = build_platform_account(&self.metadata.id, &like.actor) {
                            let actor_key = (
                                0u8,
                                actor
                                    .account_id()
                                    .or_else(|| actor.handle())
                                    .unwrap_or("")
                                    .to_owned(),
                            );
                            if !seen_actors.insert(actor_key) {
                                metrics.duplicates_skipped += 1;
                                continue;
                            }
                            if records.len() >= self.bounds.max_engagement_records {
                                hit_cap = true;
                                let reason = format!(
                                    "Reached configured Bluesky max_engagement_records cap ({})",
                                    self.bounds.max_engagement_records
                                );
                                metrics.set_incomplete(&reason);
                                notes.push(reason);
                                break;
                            }
                            metrics.records_accepted += 1;
                            let ts = parse_bluesky_timestamp(like.created_at.as_deref());
                            records.push(PublicEngagementRecord {
                                action: EngagementActionKind::Like,
                                actor,
                                action_timestamp: ts,
                            });
                        }
                    }

                    if hit_cap {
                        break;
                    }

                    let raw_c = resp.cursor.as_deref().map(str::trim).unwrap_or("");
                    if raw_c.is_empty() {
                        break;
                    }
                    if !is_valid_cursor(raw_c) {
                        return Err(ConnectorError::ProviderUnavailable {
                            connector_id: self.metadata.id.clone(),
                            reason: "Bluesky getLikes pagination returned a malformed cursor",
                        });
                    }
                    let nc = raw_c.to_owned();
                    if empty {
                        let reason =
                            "Stopped Bluesky getLikes pagination on empty page carrying a dangling cursor"
                                .to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    if !seen_like_cursors.insert(nc.clone()) {
                        let reason =
                            "Stopped Bluesky getLikes pagination early due to repeated cursor"
                                .to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    if page_idx + 1 == self.bounds.max_engagement_pages {
                        let reason = format!(
                            "Reached Bluesky getLikes pagination cap ({} page(s))",
                            self.bounds.max_engagement_pages
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    like_cursor = Some(nc);
                }
                Ok(XrpcJsonResult::NotFound(body)) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    break;
                }
                Ok(XrpcJsonResult::Restricted(reason, body)) => {
                    append_captured_chunk(raw_log, &body);
                    likes_restricted = true;
                    let msg = format!("Bluesky getLikes restricted: {reason}");
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
                Err(err) if is_cancelled_err(&err, cancel) => return Err(err),
                Err(err) => {
                    likes_partial_failure = true;
                    let msg = format!("Partial failure fetching getLikes: {err}");
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
            }
        }

        // 2. Paginated `app.bsky.feed.getRepostedBy` (actor DID/handle; AppView omits per-repost timestamp).
        let mut repost_cursor: Option<String> = None;
        let mut seen_repost_cursors = BTreeSet::new();
        for page_idx in 0..self.bounds.max_engagement_pages {
            if cancel.is_some_and(|rx| *rx.borrow()) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "connector execution cancelled",
                });
            }
            if records.len() >= self.bounds.max_engagement_records {
                let reason = format!(
                    "Reached configured Bluesky max_engagement_records cap ({})",
                    self.bounds.max_engagement_records
                );
                metrics.set_incomplete(&reason);
                if !notes.iter().any(|n| n.contains("max_engagement_records")) {
                    notes.push(reason);
                }
                break;
            }

            metrics.pages_requested += 1;
            let mut params = vec![("uri", at_uri), ("limit", limit_str.as_str())];
            let c_hold;
            if let Some(ref c) = repost_cursor {
                c_hold = c.clone();
                params.push(("cursor", c_hold.as_str()));
            }
            match self
                .xrpc_get::<GetRepostedByResponseDto>(
                    "app.bsky.feed.getRepostedBy",
                    &params,
                    cancel,
                )
                .await
            {
                Ok(XrpcJsonResult::Ok(resp, body)) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    let empty = resp.reposted_by.is_empty();
                    let mut hit_cap = false;

                    for reposter in resp.reposted_by {
                        metrics.records_received += 1;
                        if let Ok(actor) = build_platform_account(&self.metadata.id, &reposter) {
                            let actor_key = (
                                1u8,
                                actor
                                    .account_id()
                                    .or_else(|| actor.handle())
                                    .unwrap_or("")
                                    .to_owned(),
                            );
                            if !seen_actors.insert(actor_key) {
                                metrics.duplicates_skipped += 1;
                                continue;
                            }
                            if records.len() >= self.bounds.max_engagement_records {
                                hit_cap = true;
                                let reason = format!(
                                    "Reached configured Bluesky max_engagement_records cap ({})",
                                    self.bounds.max_engagement_records
                                );
                                metrics.set_incomplete(&reason);
                                notes.push(reason);
                                break;
                            }
                            metrics.records_accepted += 1;
                            records.push(PublicEngagementRecord {
                                action: EngagementActionKind::Repost,
                                actor,
                                action_timestamp: SourceTimestamp::unavailable(
                                    TimestampUnavailableReason::NotExposedBySource,
                                ),
                            });
                        }
                    }

                    if hit_cap {
                        break;
                    }

                    let raw_c = resp.cursor.as_deref().map(str::trim).unwrap_or("");
                    if raw_c.is_empty() {
                        break;
                    }
                    if !is_valid_cursor(raw_c) {
                        return Err(ConnectorError::ProviderUnavailable {
                            connector_id: self.metadata.id.clone(),
                            reason: "Bluesky getRepostedBy pagination returned a malformed cursor",
                        });
                    }
                    let nc = raw_c.to_owned();
                    if empty {
                        let reason = "Stopped Bluesky getRepostedBy pagination on empty page carrying a dangling cursor".to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    if !seen_repost_cursors.insert(nc.clone()) {
                        let reason =
                            "Stopped Bluesky getRepostedBy pagination early due to repeated cursor"
                                .to_owned();
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    if page_idx + 1 == self.bounds.max_engagement_pages {
                        let reason = format!(
                            "Reached Bluesky getRepostedBy pagination cap ({} page(s))",
                            self.bounds.max_engagement_pages
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    repost_cursor = Some(nc);
                }
                Ok(XrpcJsonResult::NotFound(body)) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    break;
                }
                Ok(XrpcJsonResult::Restricted(reason, body)) => {
                    append_captured_chunk(raw_log, &body);
                    likes_restricted = true;
                    let msg = format!("Bluesky getRepostedBy restricted: {reason}");
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
                Err(err) if is_cancelled_err(&err, cancel) => return Err(err),
                Err(err) => {
                    likes_partial_failure = true;
                    let msg = format!("Partial failure fetching getRepostedBy: {err}");
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
            }
        }

        Ok((
            records,
            notes,
            likes_partial_failure,
            likes_restricted,
            metrics,
        ))
    }

    fn build_source_ref(&self, locator_url: &str) -> ConnectorResult<SourceReference> {
        let locator =
            SourceLocator::url(locator_url).map_err(|_| ConnectorError::InvalidInput {
                field: "source_locator",
                reason: "invalid Bluesky source locator URL",
            })?;
        SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "failed constructing Bluesky source reference",
        })
    }

    fn build_captured_evidence(&self, raw_bytes: &[u8]) -> ConnectorResult<EvidenceReference> {
        let (sha256, byte_len) =
            compute_sha256_streaming(Cursor::new(raw_bytes), None, EmptyPayloadPolicy::Reject)
                .map_err(ConnectorError::EvidenceCaptureFailed)?;
        let ev_id =
            EvidenceId::new(format!("bsky-cap-{}", &sha256.as_str()[..16])).map_err(|_| {
                ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed creating evidence identifier for captured Bluesky bytes",
                }
            })?;
        EvidenceReference::captured(ev_id, sha256, byte_len, Some("application/json"), None)
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "failed creating captured evidence reference",
            })
    }

    fn build_no_payload_evidence(&self, reason: &str) -> ConnectorResult<EvidenceReference> {
        let ev_id = EvidenceId::new("bsky-nopayload").map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "failed creating non-payload evidence reference",
            }
        })?;
        EvidenceReference::no_payload(ev_id, reason).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "failed constructing no-payload evidence reference",
            }
        })
    }

    fn not_found_deep_outcome(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target_url: &str,
        query_label: String,
    ) -> ConnectorResult<DeepSearchOutcome> {
        let source = self.build_source_ref(target_url)?;
        let conf = ConfidenceAssessment::new(
            ConfidenceLevel::High,
            "Bluesky public AppView returned not found (does not prove account/post non-existence or permanent deletion)",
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
                query_target: query_label,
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
                "Bluesky public API returned NOT_FOUND; non-existence or permanent deletion is NOT inferred."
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
            "Bluesky public AppView reported restricted, blocked, or suspended resource",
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
                required_authorization: None,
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
            notes: vec![format!("Bluesky access restricted: {reason}")],
        })
    }

    fn convert_post_view(
        &self,
        ctx: &ConnectorExecutionContext,
        view: &PostViewDto,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        mut engagement_records: Vec<PublicEngagementRecord>,
        extra_note: Option<&str>,
    ) -> ConnectorResult<(PublicPost, Vec<PublicMediaReference>)> {
        if !is_valid_at_uri(&view.uri) {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky returned an invalid post AT-URI",
            });
        }
        if let Some(ref cid) = view.cid {
            if !is_valid_atproto_cid(cid) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "Bluesky returned an invalid post CID",
                });
            }
        }
        sort_engagement_records(&mut engagement_records);
        let author = build_platform_account(&self.metadata.id, &view.author)?;
        let post_url_str = build_post_web_url(&view.uri, &view.author);
        let post_locator = post_url_str
            .as_deref()
            .and_then(|u| SourceLocator::url(u).ok());
        let src_locator = post_locator.clone().unwrap_or_else(|| {
            SourceLocator::identifier(&view.uri)
                .unwrap_or_else(|_| SourceLocator::ArchiveEntry("bluesky:post".to_owned()))
        });
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            src_locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid post source reference",
        })?;

        let published_at = view
            .record
            .as_ref()
            .and_then(|r| r.created_at.as_deref())
            .map(|raw| parse_bluesky_timestamp(Some(raw)))
            .unwrap_or_else(|| {
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
            });

        let media_references = view
            .embed
            .as_ref()
            .map(|emb| {
                extract_post_embed_media(
                    &ctx.case_id,
                    emb,
                    &view.uri,
                    ctx.collected_at,
                    &published_at,
                    &source,
                    confidence,
                )
            })
            .unwrap_or_default();

        let (like_timestamps_status, mut availability_note) = if engagement_records.iter().any(
            |r| {
                r.action == EngagementActionKind::Like
                    && matches!(r.action_timestamp, SourceTimestamp::Available { .. })
            },
        ) {
            (
                FindingStatus::Observed,
                extra_note.map(ToOwned::to_owned).or_else(|| {
                    Some("Like actor timestamps observed via app.bsky.feed.getLikes; repost timestamps not exposed by AppView".to_owned())
                }),
            )
        } else {
            (
                FindingStatus::Unavailable,
                Some(extra_note.unwrap_or(
                    "Individual like/repost actor timestamps were not collected or view counts are unexposed by Bluesky AppView",
                ).to_owned()),
            )
        };

        let mut meta_parts = Vec::new();
        if let Some(ref cid) = view.cid {
            if !cid.trim().is_empty() {
                meta_parts.push(format!("post_cid={}", cid.trim()));
            }
        }
        if let Some(q) = view.quote_count {
            meta_parts.push(format!("quote_count={q}"));
        }
        if !meta_parts.is_empty() {
            let extra_meta = meta_parts.join(", ");
            availability_note = Some(match availability_note {
                Some(base) => format!("{base} ({extra_meta})"),
                None => extra_meta,
            });
        }

        let engagement = if view.like_count.is_some()
            || view.reply_count.is_some()
            || view.repost_count.is_some()
            || view.quote_count.is_some()
            || view.cid.is_some()
            || !engagement_records.is_empty()
        {
            Some(PublicEngagement {
                likes_count: view.like_count,
                replies_count: view.reply_count,
                shares_count: view.repost_count,
                views_count: None,
                bookmarks_count: None,
                like_timestamps_status,
                availability_note,
                engagement_records,
            })
        } else {
            None
        };

        let post = PublicPost {
            case_id: ctx.case_id.clone(),
            post_id: view.uri.clone(),
            platform: "bluesky".to_owned(),
            post_url: post_locator,
            author,
            content_text: view.record.as_ref().and_then(|r| r.text.clone()),
            published_at,
            collected_at: ctx.collected_at,
            engagement,
            media_references: media_references.clone(),
            source,
            evidence: evidence.clone(),
            confidence: confidence.clone(),
            status: FindingStatus::Observed,
            historical_state: Some(HistoricalIntegrityState::LastSuccessfullyObserved {
                last_observed_at: ctx.collected_at,
            }),
        };

        post.validate()
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "normalized Bluesky post failed core domain invariants",
            })?;

        Ok((post, media_references))
    }

    async fn collect_live_snapshot(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target: &BlueskyTarget,
    ) -> ConnectorResult<LiveSnapshotResult> {
        let mut raw_log = Vec::new();
        let mut extra_notes = Vec::new();
        let mut partial_unavailable = false;
        let mut partial_restricted = false;

        match target {
            BlueskyTarget::Actor { actor, display_url } => {
                let profile_dto = match self
                    .fetch_profile(actor, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    XrpcJsonResult::Ok(p, _) => p,
                    XrpcJsonResult::NotFound(_) => {
                        return Ok(LiveSnapshotResult::NotFound(actor.clone()));
                    }
                    XrpcJsonResult::Restricted(reason, _) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                let canonical_handle = clean_valid_handle(&profile_dto.handle);
                let account_url = format!(
                    "https://bsky.app/profile/{}",
                    canonical_handle.as_deref().unwrap_or(&profile_dto.did)
                );
                let source = self.build_source_ref(&account_url)?;
                let account = build_platform_account_parts(
                    &self.metadata.id,
                    &profile_dto.did,
                    canonical_handle.as_deref(),
                    Some(&account_url),
                )?;

                let (post_views, mut feed_notes, mut snapshot_metrics) = self
                    .fetch_author_feed_paginated(
                        &profile_dto.did,
                        &mut raw_log,
                        ctx.cancel.as_ref(),
                    )
                    .await?;
                extra_notes.append(&mut feed_notes);

                let mut per_post_engagement: BTreeMap<String, Vec<PublicEngagementRecord>> =
                    BTreeMap::new();
                let mut collected_comments = Vec::new();
                let mut seen_comment_ids = BTreeSet::new();
                let mut restricted_or_missing_nodes = Vec::new();

                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicEngagementCollection
                ) {
                    if post_views.len() > self.bounds.max_profile_post_threads {
                        let msg = format!(
                            "Engagement sub-queries capped at {} profile post(s) out of {}",
                            self.bounds.max_profile_post_threads,
                            post_views.len()
                        );
                        snapshot_metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    for post in post_views.iter().take(self.bounds.max_profile_post_threads) {
                        if ctx.cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(ConnectorError::ProviderUnavailable {
                                connector_id: self.metadata.id.clone(),
                                reason: "connector execution cancelled",
                            });
                        }
                        let (eng_recs, mut eng_notes, p_fail, p_rest, eng_metrics) = self
                            .fetch_post_engagement(&post.uri, &mut raw_log, ctx.cancel.as_ref())
                            .await?;
                        snapshot_metrics.absorb(&eng_metrics);
                        extra_notes.append(&mut eng_notes);
                        if p_fail {
                            partial_unavailable = true;
                        }
                        if p_rest {
                            partial_restricted = true;
                        }
                        per_post_engagement.insert(post.uri.clone(), eng_recs);
                    }
                }

                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicCommentCollection
                ) {
                    let depth_str = self.bounds.thread_depth.to_string();
                    let parent_str = self.bounds.parent_height.to_string();
                    let mut fetched = 0usize;
                    let posts_with_replies = post_views
                        .iter()
                        .filter(|p| p.reply_count.unwrap_or(0) > 0)
                        .count();
                    if posts_with_replies > self.bounds.max_profile_post_threads {
                        let msg = format!(
                            "Reply thread sub-queries capped at {} post(s) out of {}",
                            self.bounds.max_profile_post_threads, posts_with_replies
                        );
                        snapshot_metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    for post in &post_views {
                        if ctx.cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(ConnectorError::ProviderUnavailable {
                                connector_id: self.metadata.id.clone(),
                                reason: "connector execution cancelled",
                            });
                        }
                        if fetched >= self.bounds.max_profile_post_threads {
                            break;
                        }
                        if post.reply_count.unwrap_or(0) == 0 {
                            continue;
                        }
                        if collected_comments.len() >= self.bounds.max_comment_records {
                            let msg = format!(
                                "Reached configured Bluesky max_comment_records cap ({})",
                                self.bounds.max_comment_records
                            );
                            snapshot_metrics.set_incomplete(&msg);
                            extra_notes.push(msg);
                            break;
                        }
                        fetched += 1;
                        snapshot_metrics.pages_requested += 1;
                        match self
                            .xrpc_get::<GetPostThreadResponseDto>(
                                "app.bsky.feed.getPostThread",
                                &[
                                    ("uri", post.uri.as_str()),
                                    ("depth", depth_str.as_str()),
                                    ("parentHeight", parent_str.as_str()),
                                ],
                                ctx.cancel.as_ref(),
                            )
                            .await
                        {
                            Ok(XrpcJsonResult::Ok(thread_resp, body)) => {
                                append_captured_chunk(&mut raw_log, &body);
                                snapshot_metrics.pages_collected += 1;
                                let temp_ev = self.build_captured_evidence(&raw_log)?;
                                let conf = ConfidenceAssessment::new(
                                    ConfidenceLevel::High,
                                    "Observed via official Bluesky app.bsky.feed.getPostThread API",
                                )
                                .map_err(|_| {
                                    ConnectorError::InvalidConfiguration {
                                        connector_id: self.metadata.id.clone(),
                                        reason: "invalid confidence",
                                    }
                                })?;
                                let mut parsed = ThreadParseAccumulator::with_limit(
                                    self.bounds
                                        .max_comment_records
                                        .saturating_sub(collected_comments.len()),
                                );
                                self.collect_thread_node(
                                    ctx,
                                    &thread_resp.thread,
                                    None,
                                    None,
                                    0,
                                    &temp_ev,
                                    &conf,
                                    &mut parsed,
                                )?;
                                snapshot_metrics.records_received += parsed.comments_received;
                                snapshot_metrics.duplicates_skipped += parsed.duplicate_comments;
                                for comment in parsed.comments {
                                    if seen_comment_ids.insert(comment.comment_id.clone()) {
                                        snapshot_metrics.records_accepted += 1;
                                        collected_comments.push(comment);
                                    } else {
                                        snapshot_metrics.duplicates_skipped += 1;
                                    }
                                }
                                if parsed.hit_comment_cap {
                                    let msg = format!(
                                        "Reached configured Bluesky max_comment_records cap ({})",
                                        self.bounds.max_comment_records
                                    );
                                    snapshot_metrics.set_incomplete(&msg);
                                    extra_notes.push(msg);
                                }
                                restricted_or_missing_nodes.extend(parsed.node_gaps);
                            }
                            Ok(XrpcJsonResult::NotFound(body)) => {
                                append_captured_chunk(&mut raw_log, &body);
                                snapshot_metrics.pages_collected += 1;
                            }
                            Ok(XrpcJsonResult::Restricted(reason, body)) => {
                                append_captured_chunk(&mut raw_log, &body);
                                partial_restricted = true;
                                let msg = format!("Thread restricted: {reason}");
                                snapshot_metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                            Err(err) if is_cancelled_err(&err, ctx.cancel.as_ref()) => {
                                return Err(err)
                            }
                            Err(err) => {
                                partial_unavailable = true;
                                let msg = format!("Partial thread fetch failure: {err}");
                                snapshot_metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                        }
                    }
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Observed directly from official Bluesky public AppView XRPC endpoints",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let mut posts = Vec::with_capacity(post_views.len());
                let mut media_references = extract_profile_media_refs(
                    &ctx.case_id,
                    &profile_dto,
                    ctx.collected_at,
                    &source,
                    &confidence,
                );

                for pv in &post_views {
                    let eng_recs = per_post_engagement.remove(&pv.uri).unwrap_or_default();
                    let (post, mut post_media) =
                        self.convert_post_view(ctx, pv, &evidence, &confidence, eng_recs, None)?;
                    media_references.append(&mut post_media);
                    posts.push(post);
                }

                let inv_id = InvestigationId::new(format!(
                    "bsky-{}",
                    &evidence
                        .sha256()
                        .map(|s| &s.as_str()[..12])
                        .unwrap_or("snapshot")
                ))
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid snapshot investigation id",
                })?;
                let snapshot_id = format!(
                    "bsky-snap-{}",
                    evidence
                        .sha256()
                        .map(|s| &s.as_str()[..16])
                        .unwrap_or("captured")
                );

                let (win_start, win_end) = compute_post_time_window(&posts);
                let mut snapshot = CollectionSnapshot {
                    snapshot_id,
                    case_id: ctx.case_id.clone(),
                    investigation_id: inv_id,
                    collected_at: ctx.collected_at,
                    collector_source: source.clone(),
                    target_locator: SourceLocator::url(display_url)
                        .unwrap_or_else(|_| source.locator().clone()),
                    status: FindingStatus::Observed,
                    confidence: confidence.clone(),
                    evidence: evidence.clone(),
                    posts,
                    comments: collected_comments,
                    revisions: Vec::new(),
                    media_references,
                    historical_records: Vec::new(),
                    completeness: Some(snapshot_metrics.into_completeness()),
                };
                finalize_snapshot_deterministically(&mut snapshot);
                snapshot
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "constructed Bluesky snapshot failed domain validation",
                    })?;

                let profile_activity = PublicProfileActivity {
                    case_id: ctx.case_id.clone(),
                    account,
                    window_start: win_start,
                    window_end: win_end,
                    collected_at: ctx.collected_at,
                    observed_posts: snapshot.posts.clone(),
                    observed_comments: snapshot.comments.clone(),
                    source: source.clone(),
                    evidence: evidence.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                profile_activity
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "profile activity failed domain invariants",
                    })?;

                let profile_summary = profile_summary_from_dto(&profile_dto, &account_url);

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: Some(profile_summary),
                    profile_activity: Some(profile_activity),
                    source,
                    confidence,
                    evidence,
                    partial_unavailable,
                    partial_restricted,
                    restricted_or_missing_nodes,
                    notes: extra_notes,
                    _raw_len: raw_log.len(),
                }))
            }
            BlueskyTarget::Post {
                actor,
                rkey,
                display_url,
            } => {
                let at_uri = match self
                    .resolve_post_at_uri(actor, rkey, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    ResolvedPostUri::AtUri(u) => u,
                    ResolvedPostUri::NotFound(handle) => {
                        return Ok(LiveSnapshotResult::NotFound(handle));
                    }
                    ResolvedPostUri::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                let depth_str = self.bounds.thread_depth.to_string();
                let parent_str = self.bounds.parent_height.to_string();
                let thread_resp = match self
                    .xrpc_get::<GetPostThreadResponseDto>(
                        "app.bsky.feed.getPostThread",
                        &[
                            ("uri", at_uri.as_str()),
                            ("depth", depth_str.as_str()),
                            ("parentHeight", parent_str.as_str()),
                        ],
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    XrpcJsonResult::Ok(resp, body) => {
                        append_captured_chunk(&mut raw_log, &body);
                        resp
                    }
                    XrpcJsonResult::NotFound(_) => {
                        return Ok(LiveSnapshotResult::NotFound(at_uri));
                    }
                    XrpcJsonResult::Restricted(reason, _) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                // Check root node type explicitly: `#notFoundPost` vs `#blockedPost` vs `#threadViewPost`.
                match classify_thread_node(&thread_resp.thread) {
                    ThreadNodeClass::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(at_uri));
                    }
                    ThreadNodeClass::Blocked => {
                        return Ok(LiveSnapshotResult::Restricted(
                            "Bluesky thread node is blocked (`app.bsky.feed.defs#blockedPost`)",
                        ));
                    }
                    ThreadNodeClass::ViewPost => {}
                }

                let mut snapshot_metrics = PaginationMetrics {
                    pages_requested: 1,
                    pages_collected: 1,
                    ..PaginationMetrics::default()
                };
                let mut eng_recs = Vec::new();
                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicEngagementCollection
                ) {
                    let (recs, mut eng_notes, p_fail, p_rest, eng_metrics) = self
                        .fetch_post_engagement(&at_uri, &mut raw_log, ctx.cancel.as_ref())
                        .await?;
                    eng_recs = recs;
                    snapshot_metrics.absorb(&eng_metrics);
                    extra_notes.append(&mut eng_notes);
                    if p_fail {
                        partial_unavailable = true;
                    }
                    if p_rest {
                        partial_restricted = true;
                    }
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Observed directly from official Bluesky public AppView XRPC endpoints",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let mut acc = ThreadParseAccumulator::with_limit(self.bounds.max_comment_records);
                let root_post = self.extract_root_post_and_replies(
                    ctx,
                    &thread_resp.thread,
                    &evidence,
                    &confidence,
                    eng_recs,
                    &mut acc,
                )?;
                snapshot_metrics.records_received +=
                    1 + acc.parent_posts.len() + acc.comments_received;
                snapshot_metrics.records_accepted +=
                    1 + acc.parent_posts.len() + acc.comments.len();
                snapshot_metrics.duplicates_skipped += acc.duplicate_comments;
                if acc.hit_comment_cap {
                    let msg = format!(
                        "Reached configured Bluesky max_comment_records cap ({})",
                        self.bounds.max_comment_records
                    );
                    snapshot_metrics.set_incomplete(&msg);
                    extra_notes.push(msg);
                }

                let source = root_post.source.clone();
                let mut media_refs = root_post.media_references.clone();
                for post in &acc.parent_posts {
                    media_refs.extend(post.media_references.iter().cloned());
                }

                let mut posts = Vec::new();
                posts.push(root_post);
                posts.extend(acc.parent_posts);

                let inv_id = InvestigationId::new(format!(
                    "bsky-{}",
                    &evidence
                        .sha256()
                        .map(|s| &s.as_str()[..12])
                        .unwrap_or("snapshot")
                ))
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid snapshot investigation id",
                })?;
                let snapshot_id = format!(
                    "bsky-snap-{}",
                    evidence
                        .sha256()
                        .map(|s| &s.as_str()[..16])
                        .unwrap_or("captured")
                );

                let mut snapshot = CollectionSnapshot {
                    snapshot_id,
                    case_id: ctx.case_id.clone(),
                    investigation_id: inv_id,
                    collected_at: ctx.collected_at,
                    collector_source: source.clone(),
                    target_locator: SourceLocator::url(display_url)
                        .unwrap_or_else(|_| source.locator().clone()),
                    status: FindingStatus::Observed,
                    confidence: confidence.clone(),
                    evidence: evidence.clone(),
                    posts,
                    comments: acc.comments,
                    revisions: Vec::new(),
                    media_references: media_refs,
                    historical_records: Vec::new(),
                    completeness: Some(snapshot_metrics.into_completeness()),
                };
                finalize_snapshot_deterministically(&mut snapshot);
                snapshot
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "constructed Bluesky thread snapshot failed domain validation",
                    })?;

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: None,
                    profile_activity: None,
                    source,
                    confidence,
                    evidence,
                    partial_unavailable,
                    partial_restricted,
                    restricted_or_missing_nodes: acc.node_gaps,
                    notes: extra_notes,
                    _raw_len: raw_log.len(),
                }))
            }
        }
    }

    fn extract_root_post_and_replies(
        &self,
        ctx: &ConnectorExecutionContext,
        node: &serde_json::Value,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        eng_recs: Vec<PublicEngagementRecord>,
        acc: &mut ThreadParseAccumulator,
    ) -> ConnectorResult<PublicPost> {
        let post_val = node
            .get("post")
            .ok_or(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky getPostThread missing root post object",
            })?;
        let post_view: PostViewDto = serde_json::from_value(post_val.clone()).map_err(|_| {
            ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "malformed post object inside Bluesky thread",
            }
        })?;
        let (root_post, _) =
            self.convert_post_view(ctx, &post_view, evidence, confidence, eng_recs, None)?;

        // Optional parent context chain (capped cleanly).
        let mut parent_opt = node.get("parent");
        let mut parent_hops = 0u16;
        while let Some(pnode) = parent_opt {
            if parent_hops >= self.bounds.parent_height {
                break;
            }
            parent_hops += 1;
            match classify_thread_node(pnode) {
                ThreadNodeClass::ViewPost => {
                    if let Some(pval) = pnode.get("post") {
                        if let Ok(pview) = serde_json::from_value::<PostViewDto>(pval.clone()) {
                            if let Ok((pp, _)) = self.convert_post_view(
                                ctx,
                                &pview,
                                evidence,
                                confidence,
                                Vec::new(),
                                None,
                            ) {
                                acc.parent_posts.push(pp);
                            }
                        }
                    }
                    parent_opt = pnode.get("parent");
                }
                ThreadNodeClass::NotFound => {
                    if let Some(uri) = pnode.get("uri").and_then(|v| v.as_str()) {
                        acc.node_gaps.push(ThreadNodeGap::NotFound(uri.to_owned()));
                    }
                    break;
                }
                ThreadNodeClass::Blocked => {
                    if let Some(uri) = pnode.get("uri").and_then(|v| v.as_str()) {
                        acc.node_gaps.push(ThreadNodeGap::Blocked(uri.to_owned()));
                    }
                    break;
                }
            }
        }

        if let Some(replies) = node.get("replies").and_then(|v| v.as_array()) {
            for r in replies {
                self.collect_thread_node(
                    ctx,
                    r,
                    Some(&root_post.post_id),
                    Some(&root_post.post_id),
                    1,
                    evidence,
                    confidence,
                    acc,
                )?;
            }
        }

        Ok(root_post)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_thread_node(
        &self,
        ctx: &ConnectorExecutionContext,
        node: &serde_json::Value,
        root_post_id: Option<&str>,
        immediate_parent_id: Option<&str>,
        depth: u16,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        acc: &mut ThreadParseAccumulator,
    ) -> ConnectorResult<()> {
        if depth > self.bounds.thread_depth {
            return Ok(());
        }
        match classify_thread_node(node) {
            ThreadNodeClass::NotFound => {
                if let Some(uri) = node.get("uri").and_then(|v| v.as_str()) {
                    acc.node_gaps.push(ThreadNodeGap::NotFound(uri.to_owned()));
                }
                return Ok(());
            }
            ThreadNodeClass::Blocked => {
                if let Some(uri) = node.get("uri").and_then(|v| v.as_str()) {
                    acc.node_gaps.push(ThreadNodeGap::Blocked(uri.to_owned()));
                }
                return Ok(());
            }
            ThreadNodeClass::ViewPost => {}
        }

        let Some(post_val) = node.get("post") else {
            return Ok(());
        };
        let post_view: PostViewDto = serde_json::from_value(post_val.clone()).map_err(|_| {
            ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "malformed reply post inside Bluesky getPostThread",
            }
        })?;
        if !is_valid_at_uri(&post_view.uri) {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky reply post contains an invalid AT-URI",
            });
        }
        if let Some(ref cid) = post_view.cid {
            if !is_valid_atproto_cid(cid) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "Bluesky reply post contains an invalid CID",
                });
            }
        }

        let record_root_uri = post_view
            .record
            .as_ref()
            .and_then(|r| r.reply.as_ref())
            .and_then(|rep| rep.root.as_ref())
            .map(|s| s.uri.as_str())
            .filter(|u| is_valid_at_uri(u));
        let record_parent_uri = post_view
            .record
            .as_ref()
            .and_then(|r| r.reply.as_ref())
            .and_then(|rep| rep.parent.as_ref())
            .map(|s| s.uri.as_str())
            .filter(|u| is_valid_at_uri(u));

        let effective_root = root_post_id.or(record_root_uri).unwrap_or(&post_view.uri);
        if depth > 0 && post_view.uri != effective_root {
            acc.comments_received += 1;
            if !acc.seen_comment_ids.insert(post_view.uri.clone()) {
                acc.duplicate_comments += 1;
            } else if acc.comments.len() >= acc.max_comments {
                acc.hit_comment_cap = true;
                return Ok(());
            } else {
                let author = build_platform_account(&self.metadata.id, &post_view.author)?;
                let post_url = build_post_web_url(&post_view.uri, &post_view.author)
                    .and_then(|u| SourceLocator::url(u).ok());
                let src_loc = post_url.clone().unwrap_or_else(|| {
                    SourceLocator::identifier(&post_view.uri)
                        .unwrap_or_else(|_| SourceLocator::ArchiveEntry("bluesky:reply".to_owned()))
                });
                let src = SourceReference::new(
                    self.metadata.id.clone(),
                    self.metadata.name,
                    src_loc,
                    DataOrigin::PublicWeb,
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid reply source reference",
                })?;
                let published_at = post_view
                    .record
                    .as_ref()
                    .and_then(|r| r.created_at.as_deref())
                    .map(|s| parse_bluesky_timestamp(Some(s)))
                    .unwrap_or_else(|| {
                        SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                    });
                let engagement = if post_view.like_count.is_some()
                    || post_view.reply_count.is_some()
                    || post_view.repost_count.is_some()
                {
                    Some(PublicEngagement {
                        likes_count: post_view.like_count,
                        replies_count: post_view.reply_count,
                        shares_count: post_view.repost_count,
                        views_count: None,
                        bookmarks_count: None,
                        like_timestamps_status: FindingStatus::Unavailable,
                        availability_note: Some(
                            "Individual reply like timestamps were not fetched in thread view"
                                .to_owned(),
                        ),
                        engagement_records: Vec::new(),
                    })
                } else {
                    None
                };

                let parent_id = record_parent_uri
                    .or(immediate_parent_id)
                    .or(Some(effective_root))
                    .map(ToOwned::to_owned);

                let comment = PublicComment {
                    case_id: ctx.case_id.clone(),
                    comment_id: post_view.uri.clone(),
                    post_id: record_root_uri.unwrap_or(effective_root).to_owned(),
                    post_url,
                    parent_comment_id: parent_id,
                    platform: "bluesky".to_owned(),
                    author,
                    comment_text: post_view.record.as_ref().and_then(|r| r.text.clone()),
                    published_at,
                    collected_at: ctx.collected_at,
                    engagement,
                    source: src,
                    evidence: evidence.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                comment
                    .validate()
                    .map_err(|_| ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "normalized Bluesky comment failed core domain invariants",
                    })?;
                acc.comments.push(comment);
            }
        }

        if let Some(replies) = node.get("replies").and_then(|v| v.as_array()) {
            for r in replies {
                self.collect_thread_node(
                    ctx,
                    r,
                    Some(effective_root),
                    Some(&post_view.uri),
                    depth + 1,
                    evidence,
                    confidence,
                    acc,
                )?;
            }
        }

        Ok(())
    }

    fn compare_snapshots_for_bluesky(
        &self,
        ctx: &ConnectorExecutionContext,
        prior: &CollectionSnapshot,
        current: &CollectionSnapshot,
    ) -> ConnectorResult<(HistoricalActivity, Vec<ContentRevision>, Vec<String>)> {
        if prior.case_id != ctx.case_id || current.case_id != ctx.case_id {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky historical snapshot comparison violates case isolation boundary",
            });
        }
        if prior.collector_source.source_id() != &self.metadata.id
            || current.collector_source.source_id() != &self.metadata.id
        {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare Bluesky snapshots collected by a different connector",
            });
        }
        if prior.target_locator != current.target_locator {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare snapshots collected for incompatible Bluesky targets",
            });
        }
        if current.collected_at < prior.collected_at {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "current snapshot collected_at precedes prior snapshot",
            });
        }

        let mut comparison_notes = Vec::new();
        let any_partial = prior.completeness.as_ref().is_some_and(|c| !c.completed)
            || current.completeness.as_ref().is_some_and(|c| !c.completed);
        if any_partial {
            comparison_notes.push(
                "One or both compared snapshots are marked incomplete/capped; absence does not indicate removal"
                    .to_owned(),
            );
        }

        let mut revisions = Vec::new();
        let mut missing_from_current = Vec::new();
        let mut newly_observed_count = 0usize;
        let mut confirmed_deleted = None;

        for (idx, prior_post) in prior.posts.iter().enumerate() {
            if let Some(curr_post) = current
                .posts
                .iter()
                .find(|cp| cp.post_id == prior_post.post_id && cp.platform == prior_post.platform)
            {
                let rev_id = format!("bsky-rev-{}-{idx}", prior_post.post_id.len());
                match compare_post_revisions(prior_post, curr_post, rev_id, ctx.collected_at, true)
                    .map_err(|_| ConnectorError::InvalidInput {
                        field: "comparison_snapshot",
                        reason: "snapshot comparison posts failed domain invariants",
                    })? {
                    RevisionComparison::Modified(rev) => revisions.push(rev),
                    RevisionComparison::ConfirmedDeletedObserved(hs) => {
                        confirmed_deleted = Some(hs);
                    }
                    RevisionComparison::NoLongerVisibleObserved(_) => {
                        missing_from_current.push(prior_post.post_id.clone());
                    }
                    RevisionComparison::Unchanged { .. }
                    | RevisionComparison::InsufficientEvidence { .. } => {}
                }
            } else {
                missing_from_current.push(prior_post.post_id.clone());
            }
        }

        for curr_post in &current.posts {
            if !prior
                .posts
                .iter()
                .any(|pp| pp.post_id == curr_post.post_id && pp.platform == curr_post.platform)
            {
                newly_observed_count += 1;
            }
        }
        if newly_observed_count > 0 {
            comparison_notes.push(format!(
                "Detected {newly_observed_count} newly observed Bluesky post(s) not present in prior snapshot"
            ));
        }
        if !revisions.is_empty() {
            comparison_notes.push(format!(
                "Detected {} modified Bluesky item(s) between compatible snapshots",
                revisions.len()
            ));
        }
        if !missing_from_current.is_empty() {
            comparison_notes.push(format!(
                "{} previously captured Bluesky item(s) are no longer visible in latest observation",
                missing_from_current.len()
            ));
        }

        let (integrity_state, first_detected_missing_at, confirmed_deleted_at) = if let Some(
            HistoricalIntegrityState::ConfirmedDeleted {
                confirmed_at,
                confirmation_source,
            },
        ) =
            confirmed_deleted
        {
            (
                HistoricalIntegrityState::ConfirmedDeleted {
                    confirmed_at: confirmed_at.clone(),
                    confirmation_source,
                },
                None,
                Some(confirmed_at),
            )
        } else if !revisions.is_empty() {
            let latest = revisions
                .last()
                .map(|r| r.revision_timestamp.clone())
                .unwrap_or_else(|| {
                    SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                });
            (
                HistoricalIntegrityState::EditedWithConfirmedRevisions {
                    revision_count: revisions.len(),
                    latest_revision_at: latest,
                },
                None,
                None,
            )
        } else if !missing_from_current.is_empty() {
            (
                    HistoricalIntegrityState::NoLongerVisible {
                        last_observed_at: prior.collected_at,
                        first_detected_missing_at: Some(current.collected_at),
                        explanation: format!(
                            "{} previously captured Bluesky item(s) not visible in latest observation; absence does not prove permanent deletion",
                            missing_from_current.len()
                        ),
                    },
                    Some(current.collected_at),
                    None,
                )
        } else {
            (
                HistoricalIntegrityState::LastSuccessfullyObserved {
                    last_observed_at: current.collected_at,
                },
                None,
                None,
            )
        };

        let hist = HistoricalActivity {
            case_id: ctx.case_id.clone(),
            subject_id: prior.snapshot_id.clone(),
            platform: "bluesky".to_owned(),
            account: current
                .posts
                .first()
                .map(|p| p.author.clone())
                .or_else(|| prior.posts.first().map(|p| p.author.clone())),
            integrity_state,
            revisions: revisions.clone(),
            snapshot_ids: vec![prior.snapshot_id.clone(), current.snapshot_id.clone()],
            first_observed_at: Some(prior.collected_at),
            last_successfully_observed_at: Some(current.collected_at),
            first_detected_missing_at,
            confirmed_deleted_at,
            imported_from_authorized_evidence: false,
            collected_at: ctx.collected_at,
            source: current.collector_source.clone(),
            evidence: current.evidence.clone(),
            confidence: current.confidence.clone(),
            status: FindingStatus::Observed,
        };
        hist.validate()
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky historical comparison failed domain validation",
            })?;

        Ok((hist, revisions, comparison_notes))
    }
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
    evidence: EvidenceReference,
    partial_unavailable: bool,
    partial_restricted: bool,
    restricted_or_missing_nodes: Vec<ThreadNodeGap>,
    notes: Vec<String>,
    _raw_len: usize,
}

struct ThreadParseAccumulator {
    parent_posts: Vec<PublicPost>,
    comments: Vec<PublicComment>,
    seen_comment_ids: BTreeSet<String>,
    comments_received: usize,
    duplicate_comments: usize,
    max_comments: usize,
    hit_comment_cap: bool,
    node_gaps: Vec<ThreadNodeGap>,
}

impl Default for ThreadParseAccumulator {
    fn default() -> Self {
        Self::with_limit(MAX_COMMENT_RECORDS_CAP)
    }
}

impl ThreadParseAccumulator {
    fn with_limit(max_comments: usize) -> Self {
        Self {
            parent_posts: Vec::new(),
            comments: Vec::new(),
            seen_comment_ids: BTreeSet::new(),
            comments_received: 0,
            duplicate_comments: 0,
            max_comments,
            hit_comment_cap: false,
            node_gaps: Vec::new(),
        }
    }
}

enum ThreadNodeGap {
    NotFound(String),
    Blocked(String),
}

enum ThreadNodeClass {
    ViewPost,
    NotFound,
    Blocked,
}

fn classify_thread_node(node: &serde_json::Value) -> ThreadNodeClass {
    if let Some(ty) = node.get("$type").and_then(|v| v.as_str()) {
        if ty.contains("notFoundPost") {
            return ThreadNodeClass::NotFound;
        }
        if ty.contains("blockedPost") {
            return ThreadNodeClass::Blocked;
        }
        if ty.contains("threadViewPost") {
            return ThreadNodeClass::ViewPost;
        }
    }
    if node.get("notFound").and_then(|v| v.as_bool()) == Some(true) {
        return ThreadNodeClass::NotFound;
    }
    if node.get("blocked").and_then(|v| v.as_bool()) == Some(true) {
        return ThreadNodeClass::Blocked;
    }
    ThreadNodeClass::ViewPost
}

#[async_trait]
impl Connector for BlueskyConnector {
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
        let api_reachability = match status {
            ConnectorStatus::Active => {
                "Bluesky public AppView XRPC endpoint reachable on last health check"
            }
            ConnectorStatus::Limited => {
                "Bluesky public AppView XRPC endpoint unverified or rate-limited"
            }
            _ => "Bluesky public AppView XRPC endpoint unreachable or unavailable",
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
                "Health check verifies app.bsky.actor.getProfile reachability only; individual feeds, threads, likes, and reposts depend on pagination bounds and public visibility",
        }
    }

    fn validate_config(&self) -> ConnectorResult<()> {
        self.bounds.validate(&self.metadata.id)?;
        if self.is_loopback_test {
            validate_loopback_mock_url(&self.base_url)
        } else {
            validate_production_base_url(&self.metadata.id, &self.base_url)
        }
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;
        let mut raw_log = Vec::new();
        let (new_status, detail) = match self
            .fetch_profile(BLUESKY_HEALTH_ACTOR, &mut raw_log, None)
            .await
        {
            Ok(XrpcJsonResult::Ok(_, _)) => {
                self.metrics.record_health_ok(checked_at);
                (
                    ConnectorStatus::Active,
                    "Bluesky public AppView XRPC reachability verified".to_owned(),
                )
            }
            Ok(XrpcJsonResult::NotFound(_)) => (
                ConnectorStatus::Limited,
                "Bluesky endpoint responded cleanly (health actor not found)".to_owned(),
            ),
            Ok(XrpcJsonResult::Restricted(reason, _)) => {
                (ConnectorStatus::Unavailable, reason.to_owned())
            }
            Err(ConnectorError::RateLimited { .. }) => (
                ConnectorStatus::Limited,
                "Bluesky public API reached rate limit (HTTP 429); backing off".to_owned(),
            ),
            Err(_) => (
                ConnectorStatus::Unavailable,
                "Bluesky public API endpoint unreachable or timed out".to_owned(),
            ),
        };

        if let Ok(mut guard) = self.status.write() {
            *guard = new_status;
        }

        Ok(HealthCheckResult {
            connector_id: self.metadata.id.clone(),
            status: new_status,
            detail,
            checked_at,
        })
    }

    async fn search(
        &self,
        ctx: &ConnectorExecutionContext,
        input: &SearchInput,
    ) -> ConnectorResult<ConnectorSearchOutcome> {
        if !self.status().can_execute() {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Bluesky connector is currently unavailable",
            });
        }

        let target = resolve_bluesky_target(&self.metadata.id, input)?;
        self.metrics.record_attempt(ctx.collected_at);
        let mut raw_log = Vec::new();

        let (result, note) = match &target {
            BlueskyTarget::Actor { actor, display_url } => {
                let source = self.build_source_ref(display_url)?;
                match self
                    .fetch_profile(actor, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    XrpcJsonResult::NotFound(_) => (
                        absent_result(
                            &self.metadata.id,
                            FindingType::Profile,
                            source,
                            ctx.collected_at,
                            actor.clone(),
                        )?,
                        "Bluesky public profile lookup returned NOT_FOUND.".to_owned(),
                    ),
                    XrpcJsonResult::Restricted(reason, _) => (
                        restricted_result(
                            &self.metadata.id,
                            FindingType::Profile,
                            source,
                            ctx.collected_at,
                            reason,
                        )?,
                        format!("Bluesky public profile lookup restricted: {reason}"),
                    ),
                    XrpcJsonResult::Ok(dto, _) => {
                        let canonical_handle = clean_valid_handle(&dto.handle);
                        let web_url = format!(
                            "https://bsky.app/profile/{}",
                            canonical_handle.as_deref().unwrap_or(&dto.did)
                        );
                        let src = self.build_source_ref(&web_url)?;
                        let summary = profile_summary_from_dto(&dto, &web_url);
                        let conf = ConfidenceAssessment::new(
                            ConfidenceLevel::High,
                            "Observed from official Bluesky app.bsky.actor.getProfile endpoint",
                        )
                        .map_err(|_| {
                            ConnectorError::InvalidConfiguration {
                                connector_id: self.metadata.id.clone(),
                                reason: "invalid confidence",
                            }
                        })?;
                        let res = NormalizedResult {
                            connector_id: self.metadata.id.clone(),
                            finding_type: FindingType::Profile,
                            status: FindingStatus::Observed,
                            confidence: conf,
                            severity: SeverityLevel::Informational,
                            source: src,
                            collected_at: ctx.collected_at,
                            source_timestamp: summary.account_created_at.clone(),
                            evidence_id: None,
                            evidence_sha256: None,
                            payload: NormalizedPayload::Profile(summary),
                        };
                        (
                            res,
                            "Queried official Bluesky public profile endpoint without guessing missing fields.".to_owned(),
                        )
                    }
                }
            }
            BlueskyTarget::Post {
                actor,
                rkey,
                display_url,
            } => {
                let source = self.build_source_ref(display_url)?;
                match self
                    .resolve_post_at_uri(actor, rkey, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    ResolvedPostUri::NotFound(missing) => (
                        absent_result(
                            &self.metadata.id,
                            FindingType::Post,
                            source,
                            ctx.collected_at,
                            missing,
                        )?,
                        "Bluesky handle resolution returned NOT_FOUND.".to_owned(),
                    ),
                    ResolvedPostUri::Restricted(reason) => (
                        restricted_result(
                            &self.metadata.id,
                            FindingType::Post,
                            source,
                            ctx.collected_at,
                            reason,
                        )?,
                        format!("Bluesky identity resolution restricted: {reason}"),
                    ),
                    ResolvedPostUri::AtUri(at_uri) => {
                        let depth_str = self.bounds.thread_depth.to_string();
                        let parent_str = self.bounds.parent_height.to_string();
                        match self
                            .xrpc_get::<GetPostThreadResponseDto>(
                                "app.bsky.feed.getPostThread",
                                &[
                                    ("uri", at_uri.as_str()),
                                    ("depth", depth_str.as_str()),
                                    ("parentHeight", parent_str.as_str()),
                                ],
                                ctx.cancel.as_ref(),
                            )
                            .await?
                        {
                            XrpcJsonResult::NotFound(_) => (
                                absent_result(
                                    &self.metadata.id,
                                    FindingType::Post,
                                    source,
                                    ctx.collected_at,
                                    at_uri,
                                )?,
                                "Bluesky getPostThread returned NOT_FOUND.".to_owned(),
                            ),
                            XrpcJsonResult::Restricted(reason, _) => (
                                restricted_result(
                                    &self.metadata.id,
                                    FindingType::Post,
                                    source,
                                    ctx.collected_at,
                                    reason,
                                )?,
                                format!("Bluesky getPostThread restricted: {reason}"),
                            ),
                            XrpcJsonResult::Ok(thread_resp, body) => {
                                append_captured_chunk(&mut raw_log, &body);
                                match classify_thread_node(&thread_resp.thread) {
                                    ThreadNodeClass::NotFound => (
                                        absent_result(
                                            &self.metadata.id,
                                            FindingType::Post,
                                            source,
                                            ctx.collected_at,
                                            at_uri,
                                        )?,
                                        "Bluesky thread returned #notFoundPost (unconfirmed absence)."
                                            .to_owned(),
                                    ),
                                    ThreadNodeClass::Blocked => (
                                        restricted_result(
                                            &self.metadata.id,
                                            FindingType::Post,
                                            source,
                                            ctx.collected_at,
                                            "Bluesky thread node blocked",
                                        )?,
                                        "Bluesky thread returned #blockedPost.".to_owned(),
                                    ),
                                    ThreadNodeClass::ViewPost => {
                                        let evidence = self.build_captured_evidence(&raw_log)?;
                                        let conf = ConfidenceAssessment::new(
                                            ConfidenceLevel::High,
                                            "Observed from official Bluesky app.bsky.feed.getPostThread endpoint",
                                        )
                                        .map_err(|_| ConnectorError::InvalidConfiguration {
                                            connector_id: self.metadata.id.clone(),
                                            reason: "invalid confidence",
                                        })?;
                                        let mut acc = ThreadParseAccumulator::default();
                                        let post = self.extract_root_post_and_replies(
                                            ctx,
                                            &thread_resp.thread,
                                            &evidence,
                                            &conf,
                                            Vec::new(),
                                            &mut acc,
                                        )?;
                                        let comments: Vec<CommentSummary> = acc
                                            .comments
                                            .iter()
                                            .map(|c| CommentSummary {
                                                author_handle: c
                                                    .author
                                                    .handle()
                                                    .map(ToOwned::to_owned),
                                                comment_text: c.comment_text.clone(),
                                                commented_at: c.published_at.clone(),
                                            })
                                            .collect();
                                        let summary = PostSummary {
                                            post_url: post.post_url.clone(),
                                            author_handle: post
                                                .author
                                                .handle()
                                                .map(ToOwned::to_owned),
                                            published_at: post.published_at.clone(),
                                            content_excerpt: post.content_text.clone(),
                                            likes_count: post
                                                .engagement
                                                .as_ref()
                                                .and_then(|e| e.likes_count),
                                            comments_count: post
                                                .engagement
                                                .as_ref()
                                                .and_then(|e| e.replies_count),
                                            comments,
                                        };
                                        let res = NormalizedResult {
                                            connector_id: self.metadata.id.clone(),
                                            finding_type: FindingType::Post,
                                            status: FindingStatus::Observed,
                                            confidence: conf,
                                            severity: SeverityLevel::Informational,
                                            source: post.source,
                                            collected_at: ctx.collected_at,
                                            source_timestamp: post.published_at,
                                            evidence_id: None,
                                            evidence_sha256: None,
                                            payload: NormalizedPayload::Post(summary),
                                        };
                                        (
                                            res,
                                            "Queried official Bluesky post thread endpoint.".to_owned(),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        self.metrics.record_success(ctx.collected_at);
        Ok(ConnectorSearchOutcome {
            connector_id: self.metadata.id.clone(),
            connector_status: self.status(),
            results: vec![result],
            notes: vec![note],
        })
    }
}

#[async_trait]
impl DeepSearchConnector for BlueskyConnector {
    fn deep_capabilities(&self) -> &[DeepSearchCapabilityDescriptor] {
        &BLUESKY_DEEP_CAPABILITIES
    }

    fn accepts_target(&self, input: &SearchInput) -> bool {
        is_valid_bluesky_search_input(input)
    }

    async fn collect_deep(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
    ) -> ConnectorResult<DeepSearchOutcome> {
        validate_deep_connector_query(self, query)?;

        let target = resolve_bluesky_target(&self.metadata.id, &query.target)?;
        self.metrics.record_attempt(ctx.collected_at);
        let target_display = match &target {
            BlueskyTarget::Actor { display_url, .. } | BlueskyTarget::Post { display_url, .. } => {
                display_url.as_str()
            }
        };

        // Branch 1: `ContentRevisionComparison` supports offline supplied snapshot pair OR comparing
        // a supplied `prior_snapshot` against a fresh live Bluesky fetch!
        if query.capability == DeepSearchCapabilityKind::ContentRevisionComparison {
            let prior = query
                .prior_snapshot
                .as_ref()
                .ok_or(ConnectorError::InvalidInput {
                field: "prior_snapshot",
                reason:
                    "Bluesky ContentRevisionComparison requires an earlier captured prior_snapshot",
            })?;
            if prior.case_id != ctx.case_id {
                return Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "prior_snapshot belongs to a different case boundary",
                });
            }

            if let Some(ref supplied_curr) = query.comparison_snapshot {
                let (hist, _revisions, mut cmp_notes) =
                    self.compare_snapshots_for_bluesky(ctx, prior, supplied_curr)?;
                if any_snapshot_incomplete(prior) || any_snapshot_incomplete(supplied_curr) {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.record_success(ctx.collected_at);
                }
                cmp_notes.push(
                    "Completed deterministic revision comparison between supplied Bluesky snapshots without inferring deletions."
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

        // Execute live public Bluesky XRPC collection.
        match self.collect_live_snapshot(ctx, query, &target).await? {
            LiveSnapshotResult::NotFound(missing_target) => {
                // If comparing against `prior_snapshot`, live NOT_FOUND produces NoLongerVisible (NEVER ConfirmedDeleted!).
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
                        "Previously observed Bluesky content now returns not found; unconfirmed absence",
                    )
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "invalid confidence",
                    })?;
                    let no_payload_ev = self.build_no_payload_evidence(
                        "Subsequent Bluesky lookup returned NOT_FOUND; absence does not confirm permanent deletion",
                    )?;
                    let hist = HistoricalActivity {
                        case_id: ctx.case_id.clone(),
                        subject_id: prior.snapshot_id.clone(),
                        platform: "bluesky".to_owned(),
                        account: prior.posts.first().map(|p| p.author.clone()),
                        integrity_state: HistoricalIntegrityState::NoLongerVisible {
                            last_observed_at: prior.collected_at,
                            first_detected_missing_at: Some(ctx.collected_at),
                            explanation: "Bluesky AppView returned NOT_FOUND/#notFoundPost; cannot confirm permanent deletion without an authoritative deletion record".to_owned(),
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
                        evidence: no_payload_ev,
                        confidence: conf.clone(),
                        status: FindingStatus::NotFound,
                    };
                    hist.validate()
                        .map_err(|_| ConnectorError::ProviderUnavailable {
                            connector_id: self.metadata.id.clone(),
                            reason:
                                "constructed NoLongerVisible historical activity failed validation",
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
                            "Recorded NoLongerVisible state cleanly; missing content is never promoted to ConfirmedDeleted.".to_owned(),
                        ],
                    });
                }

                self.not_found_deep_outcome(ctx, query, target_display, missing_target)
            }
            LiveSnapshotResult::Restricted(reason) => {
                self.restricted_deep_outcome(ctx, query, target_display, reason)
            }
            LiveSnapshotResult::Captured(mut data) => {
                let mut results = Vec::new();
                let finding_type = match query.capability {
                    DeepSearchCapabilityKind::PublicCommentCollection => FindingType::Comment,
                    DeepSearchCapabilityKind::HistoricalSnapshots
                    | DeepSearchCapabilityKind::ContentRevisionComparison => {
                        FindingType::HistoricalSnapshot
                    }
                    _ => FindingType::Post,
                };

                let historical_activity = if query.capability
                    == DeepSearchCapabilityKind::ContentRevisionComparison
                {
                    if let Some(ref prior) = query.prior_snapshot {
                        let (hist, revisions, mut cmp_notes) =
                            self.compare_snapshots_for_bluesky(ctx, prior, &data.snapshot)?;
                        data.notes.append(&mut cmp_notes);
                        data.snapshot.revisions = revisions;
                        data.snapshot.historical_records.push(hist.clone());
                        Some(hist)
                    } else {
                        None
                    }
                } else if query.capability == DeepSearchCapabilityKind::HistoricalSnapshots {
                    let (first_obs, integrity_state) = if let Some(ref prior) = query.prior_snapshot
                    {
                        if prior.case_id != ctx.case_id {
                            return Err(ConnectorError::ProviderRestricted {
                                connector_id: self.metadata.id.clone(),
                                reason: "prior_snapshot violates case isolation boundary",
                            });
                        }
                        (
                            Some(prior.collected_at),
                            HistoricalIntegrityState::PreviouslyObserved {
                                first_observed_at: prior.collected_at,
                                last_observed_at: data.snapshot.collected_at,
                            },
                        )
                    } else {
                        (
                            Some(data.snapshot.collected_at),
                            HistoricalIntegrityState::LastSuccessfullyObserved {
                                last_observed_at: data.snapshot.collected_at,
                            },
                        )
                    };
                    let mut snap_ids = query
                        .prior_snapshot
                        .as_ref()
                        .map(|p| vec![p.snapshot_id.clone()])
                        .unwrap_or_default();
                    snap_ids.push(data.snapshot.snapshot_id.clone());

                    let hist = HistoricalActivity {
                        case_id: ctx.case_id.clone(),
                        subject_id: data.snapshot.snapshot_id.clone(),
                        platform: "bluesky".to_owned(),
                        account: data.snapshot.posts.first().map(|p| p.author.clone()),
                        integrity_state,
                        revisions: Vec::new(),
                        snapshot_ids: snap_ids,
                        first_observed_at: first_obs,
                        last_successfully_observed_at: Some(data.snapshot.collected_at),
                        first_detected_missing_at: None,
                        confirmed_deleted_at: None,
                        imported_from_authorized_evidence: false,
                        collected_at: ctx.collected_at,
                        source: data.source.clone(),
                        evidence: data.evidence.clone(),
                        confidence: data.confidence.clone(),
                        status: FindingStatus::Observed,
                    };
                    hist.validate()
                        .map_err(|_| ConnectorError::ProviderUnavailable {
                            connector_id: self.metadata.id.clone(),
                            reason: "Bluesky historical snapshot metadata failed domain validation",
                        })?;
                    data.snapshot.historical_records.push(hist.clone());
                    Some(hist)
                } else {
                    None
                };

                let primary_src_ts = data
                    .snapshot
                    .posts
                    .first()
                    .map(|p| p.published_at.clone())
                    .unwrap_or_else(|| {
                        SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
                    });

                if let Some(ref hist) = historical_activity {
                    if query.capability == DeepSearchCapabilityKind::ContentRevisionComparison {
                        results.push(NormalizedResult {
                            connector_id: self.metadata.id.clone(),
                            finding_type: FindingType::HistoricalSnapshot,
                            status: FindingStatus::Observed,
                            confidence: data.confidence.clone(),
                            severity: SeverityLevel::Informational,
                            source: data.source.clone(),
                            collected_at: ctx.collected_at,
                            source_timestamp: primary_src_ts.clone(),
                            evidence_id: None,
                            evidence_sha256: None,
                            payload: NormalizedPayload::Historical(hist.clone()),
                        });
                    }
                }

                results.push(NormalizedResult {
                    connector_id: self.metadata.id.clone(),
                    finding_type,
                    status: FindingStatus::Observed,
                    confidence: data.confidence.clone(),
                    severity: SeverityLevel::Informational,
                    source: data.source.clone(),
                    collected_at: ctx.collected_at,
                    source_timestamp: primary_src_ts,
                    evidence_id: None,
                    evidence_sha256: None,
                    payload: NormalizedPayload::DeepSnapshot(data.snapshot.clone()),
                });

                if let Some(profile) = data.profile_summary {
                    results.push(NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::Profile,
                        status: FindingStatus::Observed,
                        confidence: data.confidence.clone(),
                        severity: SeverityLevel::Informational,
                        source: data.source.clone(),
                        collected_at: ctx.collected_at,
                        source_timestamp: profile.account_created_at.clone(),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Profile(profile),
                    });
                }

                // Emit honest secondary findings for partial API failures or `#notFoundPost` / `#blockedPost` thread gaps.
                if data.partial_restricted {
                    results.push(restricted_result(
                        &self.metadata.id,
                        FindingType::HistoricalSnapshot,
                        data.source.clone(),
                        ctx.collected_at,
                        "One or more Bluesky engagement/thread sub-queries were restricted by provider",
                    )?);
                }
                if data.partial_unavailable {
                    let unavail_conf = ConfidenceAssessment::new(
                        ConfidenceLevel::Medium,
                        "Partial Bluesky sub-request failed; affected metrics/items remain uncollected",
                    )
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "invalid confidence",
                    })?;
                    results.push(NormalizedResult {
                        connector_id: self.metadata.id.clone(),
                        finding_type: FindingType::HistoricalSnapshot,
                        status: FindingStatus::Unavailable,
                        confidence: unavail_conf,
                        severity: SeverityLevel::Informational,
                        source: data.source.clone(),
                        collected_at: ctx.collected_at,
                        source_timestamp: SourceTimestamp::unavailable(
                            TimestampUnavailableReason::NotExposedBySource,
                        ),
                        evidence_id: None,
                        evidence_sha256: None,
                        payload: NormalizedPayload::Unavailable {
                            reason: "Partial Bluesky API failure occurred while fetching secondary engagement or reply threads".to_owned(),
                        },
                    });
                }
                for gap in data.restricted_or_missing_nodes.into_iter().take(4) {
                    match gap {
                        ThreadNodeGap::NotFound(uri) => {
                            results.push(absent_result(
                                &self.metadata.id,
                                FindingType::Comment,
                                data.source.clone(),
                                ctx.collected_at,
                                uri,
                            )?);
                        }
                        ThreadNodeGap::Blocked(_uri) => {
                            results.push(restricted_result(
                                &self.metadata.id,
                                FindingType::Comment,
                                data.source.clone(),
                                ctx.collected_at,
                                "Bluesky thread node returned blockedPost",
                            )?);
                        }
                    }
                }

                if any_snapshot_incomplete(&data.snapshot)
                    || data.partial_unavailable
                    || data.partial_restricted
                {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.record_success(ctx.collected_at);
                }

                Ok(DeepSearchOutcome {
                    connector_id: self.metadata.id.clone(),
                    connector_status: self.status(),
                    capability: query.capability,
                    status: FindingStatus::Observed,
                    snapshot: Some(data.snapshot),
                    profile_activity: data.profile_activity,
                    historical_activity,
                    normalized_results: results,
                    notes: data.notes,
                })
            }
        }
    }
}

/// Validates whether a [`SearchInput`] is syntactically compatible with Bluesky public AppView lookups.
pub fn is_valid_bluesky_search_input(input: &SearchInput) -> bool {
    let Ok(dummy_id) = SourceId::new(BLUESKY_CONNECTOR_ID) else {
        return false;
    };
    resolve_bluesky_target(&dummy_id, input).is_ok()
}

fn resolve_bluesky_target(id: &SourceId, input: &SearchInput) -> ConnectorResult<BlueskyTarget> {
    match input {
        SearchInput::Username { raw, .. } => {
            let trimmed = raw.trim();
            if !is_valid_atproto_handle(trimmed) {
                return Err(ConnectorError::InvalidInput {
                    field: "username",
                    reason: "Bluesky handle must be a valid domain-style ATProto handle (e.g. alice.bsky.social)",
                });
            }
            let normalized = trimmed.to_ascii_lowercase();
            let display_url = format!("https://bsky.app/profile/{normalized}");
            Ok(BlueskyTarget::Actor {
                actor: normalized,
                display_url,
            })
        }
        SearchInput::ProfileUrl(raw_url) => parse_bluesky_profile_url(id, raw_url),
        SearchInput::PostUrl(raw_url) => parse_bluesky_post_url(id, raw_url),
        _ => Err(ConnectorError::UnsupportedInput {
            connector_id: id.clone(),
            input_kind: input.kind(),
        }),
    }
}

fn parse_bluesky_profile_url(id: &SourceId, raw_url: &str) -> ConnectorResult<BlueskyTarget> {
    let parsed = reqwest::Url::parse(raw_url.trim()).map_err(|_| ConnectorError::InvalidInput {
        field: "profile_url",
        reason: "malformed Bluesky profile URL",
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "Bluesky profile URL must use https:// without embedded credentials",
        });
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host != "bsky.app" && host != "www.bsky.app" {
        return Err(ConnectorError::UnsupportedInput {
            connector_id: id.clone(),
            input_kind: SearchInputKind::ProfileUrl,
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "Bluesky profile URL cannot include query strings or fragments",
        });
    }
    let segs: Vec<&str> = parsed
        .path_segments()
        .ok_or(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "Bluesky profile URL missing path segments",
        })?
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() != 2 || segs[0] != "profile" {
        return Err(ConnectorError::InvalidInput {
            field: "profile_url",
            reason: "Bluesky profile URL path must be /profile/<handle_or_did>",
        });
    }
    let actor = normalize_actor_identifier("profile_url", segs[1])?;
    let display_url = format!("https://bsky.app/profile/{actor}");
    Ok(BlueskyTarget::Actor { actor, display_url })
}

fn parse_bluesky_post_url(id: &SourceId, raw_url: &str) -> ConnectorResult<BlueskyTarget> {
    let parsed = reqwest::Url::parse(raw_url.trim()).map_err(|_| ConnectorError::InvalidInput {
        field: "post_url",
        reason: "malformed Bluesky post URL",
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "Bluesky post URL must use https:// without embedded credentials",
        });
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host != "bsky.app" && host != "www.bsky.app" {
        return Err(ConnectorError::UnsupportedInput {
            connector_id: id.clone(),
            input_kind: SearchInputKind::PostUrl,
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "Bluesky post URL cannot include query strings or fragments",
        });
    }
    let segs: Vec<&str> = parsed
        .path_segments()
        .ok_or(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "Bluesky post URL missing path segments",
        })?
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() != 4 || segs[0] != "profile" || segs[2] != "post" {
        return Err(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "Bluesky post URL path must be /profile/<handle_or_did>/post/<rkey>",
        });
    }
    let actor = normalize_actor_identifier("post_url", segs[1])?;
    let rkey = segs[3].trim();
    if !is_valid_atproto_rkey(rkey) {
        return Err(ConnectorError::InvalidInput {
            field: "post_url",
            reason: "Bluesky post record key (rkey) is invalid",
        });
    }
    let display_url = format!("https://bsky.app/profile/{actor}/post/{rkey}");
    Ok(BlueskyTarget::Post {
        actor,
        rkey: rkey.to_owned(),
        display_url,
    })
}

fn normalize_actor_identifier(field: &'static str, raw: &str) -> ConnectorResult<String> {
    let trimmed = raw.trim();
    if is_valid_atproto_did(trimmed) {
        Ok(trimmed.to_owned())
    } else if is_valid_atproto_handle(trimmed) {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Err(ConnectorError::InvalidInput {
            field,
            reason: "invalid ATProto handle or DID inside Bluesky URL",
        })
    }
}

/// Validates an AT Protocol handle (`alice.bsky.social` or verified custom domain) strictly.
pub fn is_valid_atproto_handle(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for (idx, lbl) in labels.iter().enumerate() {
        if lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-') {
            return false;
        }
        if !lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
        if idx == labels.len() - 1 && lbl.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return false;
        }
    }
    true
}

/// Validates AT Protocol DIDs (`did:plc:...` / `did:web:...`) without accepting whitespace or path separators.
pub fn is_valid_atproto_did(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 10 || trimmed.len() > 256 || !trimmed.starts_with("did:") {
        return false;
    }
    let Some((prefix, id_part)) = trimmed.strip_prefix("did:").and_then(|r| r.split_once(':'))
    else {
        return false;
    };
    if !matches!(prefix, "plc" | "web") || id_part.is_empty() {
        return false;
    }
    id_part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%'))
}

fn is_valid_cursor(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_CURSOR_LEN
        && !raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn is_valid_nsid(raw: &str) -> bool {
    let labels: Vec<&str> = raw.split('.').collect();
    labels.len() >= 3
        && labels.iter().all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_valid_at_uri(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("at://") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 {
        return false;
    }
    let (authority, collection, rkey) = (parts[0], parts[1], parts[2]);
    (is_valid_atproto_did(authority) || is_valid_atproto_handle(authority))
        && is_valid_nsid(collection)
        && is_valid_atproto_rkey(rkey)
}

fn is_valid_atproto_cid(raw: &str) -> bool {
    let trimmed = raw.trim();
    (6..=128).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_cancelled_err(
    err: &ConnectorError,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> bool {
    cancel.is_some_and(|rx| *rx.borrow())
        || matches!(
            err,
            ConnectorError::ProviderUnavailable { reason, .. } if reason.contains("cancelled")
        )
}

fn sort_engagement_records(records: &mut [PublicEngagementRecord]) {
    records.sort_by(|a, b| {
        let act_a = match a.action {
            EngagementActionKind::Like => 0u8,
            EngagementActionKind::Repost => 1,
        };
        let act_b = match b.action {
            EngagementActionKind::Like => 0u8,
            EngagementActionKind::Repost => 1,
        };
        act_a
            .cmp(&act_b)
            .then_with(|| a.actor.account_id().cmp(&b.actor.account_id()))
            .then_with(|| a.actor.handle().cmp(&b.actor.handle()))
    });
}

fn finalize_snapshot_deterministically(snapshot: &mut CollectionSnapshot) {
    snapshot.posts.sort_by(|a, b| a.post_id.cmp(&b.post_id));
    snapshot
        .comments
        .sort_by(|a, b| a.comment_id.cmp(&b.comment_id));

    let mut seen_media = BTreeSet::new();
    snapshot.media_references.retain(|m| {
        let key = (
            m.media_id.clone().unwrap_or_default(),
            m.media_url
                .as_ref()
                .map(|u| u.as_str().to_owned())
                .unwrap_or_default(),
        );
        seen_media.insert(key)
    });
    snapshot.media_references.sort_by(|a, b| {
        let key_a = (
            a.media_id.as_deref().unwrap_or(""),
            a.media_url.as_ref().map(|u| u.as_str()).unwrap_or(""),
        );
        let key_b = (
            b.media_id.as_deref().unwrap_or(""),
            b.media_url.as_ref().map(|u| u.as_str()).unwrap_or(""),
        );
        key_a.cmp(&key_b)
    });
}

fn any_snapshot_incomplete(snapshot: &CollectionSnapshot) -> bool {
    snapshot.completeness.as_ref().is_some_and(|c| !c.completed)
}

fn is_valid_atproto_rkey(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw != "."
        && raw != ".."
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':'))
}

fn validate_production_base_url(id: &SourceId, base: &str) -> ConnectorResult<()> {
    let parsed = reqwest::Url::parse(base).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: id.clone(),
        reason: "invalid Bluesky API base URL",
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "Bluesky production API base URL must use HTTPS without credentials",
        });
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if !BLUESKY_ALLOWED_API_HOSTS.contains(&host.as_str()) {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "Bluesky connector permits only fixed trusted AppView hosts",
        });
    }
    Ok(())
}

fn validate_loopback_mock_url(base: &str) -> ConnectorResult<()> {
    let cid = SourceId::new(BLUESKY_CONNECTOR_ID).map_err(|_| ConnectorError::InvalidInput {
        field: "source_id",
        reason: "invalid bluesky connector id",
    })?;
    let parsed = reqwest::Url::parse(base).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: cid.clone(),
        reason: "invalid loopback mock URL for Bluesky test instance",
    })?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: cid,
            reason: "loopback mock constructor accepts only http://127.0.0.1:<port>",
        });
    }
    Ok(())
}

fn clean_valid_handle(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "handle.invalid" || !is_valid_atproto_handle(&lower) {
        None
    } else {
        Some(lower)
    }
}

fn build_platform_account(
    connector_id: &SourceId,
    actor: &ActorBasicDto,
) -> ConnectorResult<PlatformAccountRef> {
    let handle = clean_valid_handle(&actor.handle);
    let url = format!(
        "https://bsky.app/profile/{}",
        handle.as_deref().unwrap_or(&actor.did)
    );
    build_platform_account_parts(connector_id, &actor.did, handle.as_deref(), Some(&url))
}

fn build_platform_account_parts(
    connector_id: &SourceId,
    did: &str,
    handle: Option<&str>,
    profile_url_str: Option<&str>,
) -> ConnectorResult<PlatformAccountRef> {
    let url = profile_url_str.and_then(|u| SourceLocator::url(u).ok());
    PlatformAccountRef::try_new("bluesky", Some(did), handle, url).map_err(|_| {
        ConnectorError::ProviderUnavailable {
            connector_id: connector_id.clone(),
            reason: "Bluesky actor object lacked valid DID or handle",
        }
    })
}

fn build_post_web_url(at_uri: &str, author: &ActorBasicDto) -> Option<String> {
    let rest = at_uri.strip_prefix("at://")?;
    let mut parts = rest.split('/');
    let authority = parts.next()?;
    let collection = parts.next()?;
    let rkey = parts.next()?;
    if collection != "app.bsky.feed.post" || !is_valid_atproto_rkey(rkey) {
        return None;
    }
    let handle_or_did = clean_valid_handle(&author.handle).unwrap_or_else(|| authority.to_owned());
    Some(format!(
        "https://bsky.app/profile/{handle_or_did}/post/{rkey}"
    ))
}

fn profile_summary_from_dto(dto: &ProfileViewDetailedDto, web_url: &str) -> ProfileSummary {
    let handle = clean_valid_handle(&dto.handle);
    let account_created_at = dto
        .created_at
        .as_deref()
        .map(|s| parse_bluesky_timestamp(Some(s)))
        .unwrap_or_else(|| {
            SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
        });
    let _ = dto.indexed_at.as_deref();
    ProfileSummary {
        display_name: dto.display_name.clone().filter(|s| !s.trim().is_empty()),
        handle,
        profile_url: SourceLocator::url(web_url).ok(),
        account_id: Some(dto.did.clone()),
        bio: dto.description.clone().filter(|s| !s.trim().is_empty()),
        followers_count: dto.followers_count,
        following_count: dto.follows_count,
        public_items_count: dto.posts_count,
        account_created_at,
    }
}

fn extract_profile_media_refs(
    case_id: &CaseId,
    dto: &ProfileViewDetailedDto,
    observed_at: Timestamp,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
) -> Vec<PublicMediaReference> {
    let mut out = Vec::new();
    let ts_unavail = SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    for (kind_label, raw_url) in [
        ("avatar", dto.avatar.as_deref()),
        ("banner", dto.banner.as_deref()),
    ] {
        if let Some(url_str) = raw_url.map(str::trim).filter(|s| s.starts_with("https://")) {
            if let Ok(loc) = SourceLocator::url(url_str) {
                let r = PublicMediaReference {
                    case_id: case_id.clone(),
                    media_id: Some(format!("{}:{kind_label}", dto.did)),
                    media_url: Some(loc),
                    media_type: MediaKind::Image,
                    mime_type: None,
                    download_permitted_by_source: false,
                    downloaded_evidence: None,
                    alt_text: None,
                    observed_at,
                    source_timestamp: ts_unavail.clone(),
                    source: source.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                if r.validate().is_ok() {
                    out.push(r);
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn extract_post_embed_media(
    case_id: &CaseId,
    embed: &serde_json::Value,
    post_uri: &str,
    observed_at: Timestamp,
    post_ts: &SourceTimestamp,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
) -> Vec<PublicMediaReference> {
    let mut out = Vec::new();
    collect_embed_media_recursive(
        case_id,
        embed,
        post_uri,
        observed_at,
        post_ts,
        source,
        confidence,
        &mut out,
        0,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn collect_embed_media_recursive(
    case_id: &CaseId,
    embed: &serde_json::Value,
    post_uri: &str,
    observed_at: Timestamp,
    post_ts: &SourceTimestamp,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
    out: &mut Vec<PublicMediaReference>,
    depth: u8,
) {
    if depth > 2 {
        return;
    }

    if let Some(images) = embed.get("images").and_then(|v| v.as_array()) {
        for (idx, img) in images.iter().enumerate() {
            let url_opt = img
                .get("fullsize")
                .or_else(|| img.get("thumb"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|u| u.starts_with("https://"));
            if let Some(url_str) = url_opt {
                if let Ok(loc) = SourceLocator::url(url_str) {
                    let alt = img
                        .get("alt")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let r = PublicMediaReference {
                        case_id: case_id.clone(),
                        media_id: Some(format!("{post_uri}#img-{idx}")),
                        media_url: Some(loc),
                        media_type: MediaKind::Image,
                        mime_type: None,
                        download_permitted_by_source: false,
                        downloaded_evidence: None,
                        alt_text: alt,
                        observed_at,
                        source_timestamp: post_ts.clone(),
                        source: source.clone(),
                        confidence: confidence.clone(),
                        status: FindingStatus::Observed,
                    };
                    if r.validate().is_ok() {
                        out.push(r);
                    }
                }
            }
        }
    }

    let ty = embed.get("$type").and_then(|v| v.as_str()).unwrap_or("");
    if ty.contains("embed.video") || embed.get("playlist").is_some() {
        let thumb_or_playlist = embed
            .get("playlist")
            .or_else(|| embed.get("thumbnail"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|u| u.starts_with("https://"));
        let cid = embed
            .get("cid")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToOwned::to_owned);
        if let Some(url_str) = thumb_or_playlist {
            if let Ok(loc) = SourceLocator::url(url_str) {
                let alt = embed
                    .get("alt")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let r = PublicMediaReference {
                    case_id: case_id.clone(),
                    media_id: cid.or_else(|| Some(format!("{post_uri}#video"))),
                    media_url: Some(loc),
                    media_type: MediaKind::Video,
                    mime_type: None,
                    download_permitted_by_source: false,
                    downloaded_evidence: None,
                    alt_text: alt,
                    observed_at,
                    source_timestamp: post_ts.clone(),
                    source: source.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                if r.validate().is_ok() {
                    out.push(r);
                }
            }
        }
    }

    if let Some(ext) = embed.get("external") {
        if let Some(thumb) = ext
            .get("thumb")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|u| u.starts_with("https://"))
        {
            if let Ok(loc) = SourceLocator::url(thumb) {
                let title = ext
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let r = PublicMediaReference {
                    case_id: case_id.clone(),
                    media_id: Some(format!("{post_uri}#ext-thumb")),
                    media_url: Some(loc),
                    media_type: MediaKind::Thumbnail,
                    mime_type: None,
                    download_permitted_by_source: false,
                    downloaded_evidence: None,
                    alt_text: title,
                    observed_at,
                    source_timestamp: post_ts.clone(),
                    source: source.clone(),
                    confidence: confidence.clone(),
                    status: FindingStatus::Observed,
                };
                if r.validate().is_ok() {
                    out.push(r);
                }
            }
        }
    }

    if let Some(nested_media) = embed.get("media") {
        collect_embed_media_recursive(
            case_id,
            nested_media,
            post_uri,
            observed_at,
            post_ts,
            source,
            confidence,
            out,
            depth + 1,
        );
    }
}

fn parse_bluesky_timestamp(raw_opt: Option<&str>) -> SourceTimestamp {
    let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    };

    if raw.ends_with('Z') {
        return match Timestamp::parse_utc_rfc3339(raw) {
            Ok(ts) => {
                SourceTimestamp::available(ts, TimezoneInfo::Utc, Some(raw)).unwrap_or_else(|_| {
                    SourceTimestamp::unavailable(
                        TimestampUnavailableReason::UnparseableOriginalFormat,
                    )
                })
            }
            Err(_) => {
                SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
            }
        };
    }

    // Handle explicit RFC3339 `+HH:MM` / `-HH:MM` offsets by converting to UTC while preserving offset.
    if raw.len() > 6 {
        let split_pos = raw.len() - 6;
        if let Some((dt_part, tz_part)) = raw.split_at_checked(split_pos) {
            let sign = match tz_part.as_bytes().first() {
                Some(b'+') => Some(1_i64),
                Some(b'-') => Some(-1_i64),
                _ => None,
            };
            if let (Some(sgn), Some((hh_s, mm_s))) = (sign, tz_part[1..].split_once(':')) {
                if let (Ok(hh), Ok(mm)) = (hh_s.parse::<i64>(), mm_s.parse::<i64>()) {
                    if (0..=23).contains(&hh) && (0..=59).contains(&mm) {
                        if let Ok(local_as_utc) =
                            Timestamp::parse_utc_rfc3339(&format!("{dt_part}Z"))
                        {
                            let offset_mins = sgn * (hh * 60 + mm);
                            if let (Ok(offset_i16), Some(utc_secs)) = (
                                i16::try_from(offset_mins),
                                local_as_utc.unix_secs().checked_sub(offset_mins * 60),
                            ) {
                                if let Ok(utc_ts) =
                                    Timestamp::from_unix(utc_secs, local_as_utc.nanos())
                                {
                                    let tz_info = if offset_i16 == 0 {
                                        TimezoneInfo::Utc
                                    } else {
                                        TimezoneInfo::FixedOffsetMinutes(offset_i16)
                                    };
                                    return SourceTimestamp::available(utc_ts, tz_info, Some(raw))
                                        .unwrap_or_else(|_| {
                                            SourceTimestamp::unavailable(
                                                TimestampUnavailableReason::UnparseableOriginalFormat,
                                            )
                                        });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    SourceTimestamp::unavailable(TimestampUnavailableReason::UnparseableOriginalFormat)
}

fn compute_post_time_window(posts: &[PublicPost]) -> (SourceTimestamp, SourceTimestamp) {
    let mut best_min: Option<(Timestamp, SourceTimestamp)> = None;
    let mut best_max: Option<(Timestamp, SourceTimestamp)> = None;
    for p in posts {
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

fn append_captured_chunk(buf: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    if !buf.is_empty() {
        buf.push(b'\n');
    }
    buf.extend_from_slice(bytes);
}

fn absent_result(
    connector_id: &SourceId,
    finding_type: FindingType,
    source: SourceReference,
    collected_at: Timestamp,
    query_target: String,
) -> ConnectorResult<NormalizedResult> {
    let confidence = ConfidenceAssessment::new(
        ConfidenceLevel::High,
        "Bluesky public AppView returned NOT_FOUND (does not prove absence or permanent deletion)",
    )
    .map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: connector_id.clone(),
        reason: "invalid confidence",
    })?;
    Ok(NormalizedResult {
        connector_id: connector_id.clone(),
        finding_type,
        status: FindingStatus::NotFound,
        confidence,
        severity: SeverityLevel::Informational,
        source,
        collected_at,
        source_timestamp: SourceTimestamp::unavailable(
            TimestampUnavailableReason::NotExposedBySource,
        ),
        evidence_id: None,
        evidence_sha256: None,
        payload: NormalizedPayload::Absent { query_target },
    })
}

fn restricted_result(
    connector_id: &SourceId,
    finding_type: FindingType,
    source: SourceReference,
    collected_at: Timestamp,
    reason: &'static str,
) -> ConnectorResult<NormalizedResult> {
    let confidence = ConfidenceAssessment::new(
        ConfidenceLevel::Medium,
        "Bluesky public AppView returned blocked or restricted state",
    )
    .map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: connector_id.clone(),
        reason: "invalid confidence",
    })?;
    Ok(NormalizedResult {
        connector_id: connector_id.clone(),
        finding_type,
        status: FindingStatus::Restricted,
        confidence,
        severity: SeverityLevel::Informational,
        source,
        collected_at,
        source_timestamp: SourceTimestamp::unavailable(
            TimestampUnavailableReason::RestrictedBySource,
        ),
        evidence_id: None,
        evidence_sha256: None,
        payload: NormalizedPayload::Restricted {
            reason: reason.to_owned(),
            required_authorization: None,
        },
    })
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_non_public_v4(mapped_v4);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] >= 240)
}
