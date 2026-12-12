//! Official Mastodon federated REST API Deep Search connector (`mastodon-public`).
//!
//! Connects exclusively to explicitly configured, validated HTTPS Mastodon instances
//! (plus `127.0.0.1` loopback test servers when constructed via
//! [`MastodonConnector::new_loopback_mock`]). Never crawls unconfigured federated
//! instances automatically, enforces redirects disabled + anti-SSRF host/IP validation,
//! strictly filters out non-public (`private`, `direct`) statuses, and never fabricates
//! missing counts, per-favourite timestamps, or deleted historical records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use anviksha_config::{MastodonConfig, ProxyConfig, SecretString};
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
    HttpOutcomeWithHeaders, HttpRequestConfig, HttpSuccessHeaders, ResilientHttpClient,
};
use crate::result::{
    ConnectorSearchOutcome, NormalizedPayload, NormalizedResult, PostSummary, ProfileSummary,
};
use crate::status::{
    ConnectorCapability, ConnectorDiagnostics, ConnectorMetadata, ConnectorStatus,
    HealthCheckResult,
};
use crate::traits::{Connector, ConnectorExecutionContext};

pub const MASTODON_CONNECTOR_ID: &str = "mastodon-public";

const MAX_STATUS_PAGE_LIMIT: u8 = 40;
const MAX_STATUS_PAGES_CAP: usize = 10;
const MAX_STATUSES_CAP: usize = 500;
const MAX_ENGAGEMENT_PAGE_LIMIT: u8 = 80;
const MAX_ENGAGEMENT_PAGES_CAP: usize = 5;
const MAX_ENGAGEMENT_RECORDS_CAP: usize = 1000;
const MAX_CONTEXT_COMMENTS_CAP: usize = 1000;
const MAX_THREAD_DEPTH_CAP: u16 = 50;
const MAX_PROFILE_CONTEXTS_CAP: usize = 10;
const MAX_LINK_URL_LEN: usize = 1024;

const MASTODON_DEEP_CAPABILITIES: [DeepSearchCapabilityDescriptor; 6] = [
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Discovers public/unlisted Mastodon statuses on explicitly allowlisted instances",
        limitation_note: Some("Targets must belong to configured allowed_instances; private/direct statuses are excluded"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicCommentCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects public thread replies via /api/v1/statuses/:id/context with depth bounds",
        limitation_note: Some("Context depth/completeness may vary per federated instance; private replies remain inaccessible"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicEngagementCollection,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Collects public favourite/boost counts and actor lists when exposed by the instance",
        limitation_note: Some("Mastodon does not expose individual favourite or boost timestamps; timestamps remain Unavailable"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::PublicMediaReferences,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Preserves public avatar, header, and status attachment URL references",
        limitation_note: Some("Reference preservation only; downloading external media bytes is disabled"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::HistoricalSnapshots,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Captures current public Mastodon profile/status state into an immutable SHA-256 CollectionSnapshot",
        limitation_note: Some("Uncaptured deleted statuses cannot be recovered"),
    },
    DeepSearchCapabilityDescriptor {
        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
        supported: true,
        data_origin: DataOrigin::PublicWeb,
        media_download_permitted: false,
        description: "Compares a case-scoped prior_snapshot against comparison_snapshot or a fresh Mastodon capture",
        limitation_note: Some("Missing previously observed statuses record NoLongerVisible, never ConfirmedDeleted"),
    },
];

/// Strict pagination, context recursion, and record bounds for Mastodon collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MastodonCollectionBounds {
    pub status_page_limit: u8,
    pub max_status_pages: usize,
    pub max_statuses: usize,
    pub engagement_page_limit: u8,
    pub max_engagement_pages: usize,
    pub max_engagement_records: usize,
    pub max_thread_depth: u16,
    pub max_context_comments: usize,
    pub max_profile_post_contexts: usize,
}

impl Default for MastodonCollectionBounds {
    fn default() -> Self {
        Self {
            status_page_limit: 20,
            max_status_pages: 2,
            max_statuses: 100,
            engagement_page_limit: 40,
            max_engagement_pages: 2,
            max_engagement_records: 200,
            max_thread_depth: 10,
            max_context_comments: 200,
            max_profile_post_contexts: 3,
        }
    }
}

impl MastodonCollectionBounds {
    pub fn validate(&self, connector_id: &SourceId) -> ConnectorResult<()> {
        if self.status_page_limit == 0 || self.status_page_limit > MAX_STATUS_PAGE_LIMIT {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "status_page_limit must be between 1 and 40",
            });
        }
        if self.max_status_pages == 0 || self.max_status_pages > MAX_STATUS_PAGES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_status_pages must be between 1 and 10",
            });
        }
        if self.max_statuses == 0 || self.max_statuses > MAX_STATUSES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_statuses must be between 1 and 500",
            });
        }
        if self.engagement_page_limit == 0 || self.engagement_page_limit > MAX_ENGAGEMENT_PAGE_LIMIT
        {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "engagement_page_limit must be between 1 and 80",
            });
        }
        if self.max_engagement_pages == 0 || self.max_engagement_pages > MAX_ENGAGEMENT_PAGES_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_engagement_pages must be between 1 and 5",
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
        if self.max_thread_depth == 0 || self.max_thread_depth > MAX_THREAD_DEPTH_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_thread_depth must be between 1 and 50",
            });
        }
        if self.max_context_comments == 0 || self.max_context_comments > MAX_CONTEXT_COMMENTS_CAP {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_context_comments must be between 1 and 1000",
            });
        }
        if self.max_profile_post_contexts == 0
            || self.max_profile_post_contexts > MAX_PROFILE_CONTEXTS_CAP
        {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_profile_post_contexts must be between 1 and 10",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MastodonTarget {
    Account {
        instance_host: String,
        username: String,
        display_url: String,
    },
    Status {
        instance_host: String,
        username: Option<String>,
        status_id: String,
        display_url: String,
    },
}

#[derive(Debug, Deserialize)]
struct MastodonInstanceDto {
    domain: Option<String>,
    uri: Option<String>,
    #[allow(dead_code)]
    version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct MastodonAccountDto {
    id: String,
    username: String,
    acct: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    followers_count: Option<u64>,
    #[serde(default)]
    following_count: Option<u64>,
    #[serde(default)]
    statuses_count: Option<u64>,
    #[serde(default)]
    locked: Option<bool>,
    #[serde(default)]
    bot: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
struct MastodonMediaAttachmentDto {
    id: Option<String>,
    #[serde(rename = "type")]
    media_type: Option<String>,
    url: Option<String>,
    preview_url: Option<String>,
    description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct MastodonStatusDto {
    id: String,
    created_at: Option<String>,
    #[serde(default)]
    in_reply_to_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    in_reply_to_account_id: Option<String>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    uri: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    replies_count: Option<u64>,
    #[serde(default)]
    reblogs_count: Option<u64>,
    #[serde(default)]
    favourites_count: Option<u64>,
    #[serde(default)]
    edited_at: Option<String>,
    #[serde(default)]
    content: Option<String>,
    account: MastodonAccountDto,
    #[serde(default)]
    media_attachments: Vec<MastodonMediaAttachmentDto>,
    #[serde(default)]
    reblog: Option<Box<MastodonStatusDto>>,
}

#[derive(Debug, Deserialize)]
struct MastodonContextDto {
    #[serde(default)]
    ancestors: Vec<MastodonStatusDto>,
    #[serde(default)]
    descendants: Vec<MastodonStatusDto>,
}

#[derive(Debug, Deserialize)]
struct MastodonSearchDto {
    #[serde(default)]
    accounts: Vec<MastodonAccountDto>,
}

enum ApiJsonResult<T> {
    Ok(T, Vec<u8>, HttpSuccessHeaders),
    NotFound,
    Restricted(&'static str),
}

#[derive(Debug, Default)]
struct MastodonMetrics {
    request_success_total: AtomicU64,
    request_failure_total: AtomicU64,
    rate_limit_total: AtomicU64,
    timeout_total: AtomicU64,
    partial_collection_total: AtomicU64,
    last_successful_health_check: Mutex<Option<Timestamp>>,
    last_collection_attempt: Mutex<Option<Timestamp>>,
    last_successful_collection: Mutex<Option<Timestamp>>,
}

impl MastodonMetrics {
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

/// Official Mastodon federated REST API Deep Search connector.
///
/// Production instances created via [`MastodonConnector::new`] enforce explicit instance
/// allowlisting, HTTPS-only outbound endpoints on default port 443, redirects disabled,
/// pre-flight DNS anti-rebinding checks, and visibility isolation (`public` / `unlisted` only).
pub struct MastodonConnector {
    metadata: ConnectorMetadata,
    default_instance: Option<String>,
    allowed_instances: BTreeSet<String>,
    loopback_base_url: Option<String>,
    access_token: Option<SecretString>,
    http: ResilientHttpClient,
    http_timeout: Duration,
    bounds: MastodonCollectionBounds,
    proxy_configured: bool,
    status: RwLock<ConnectorStatus>,
    metrics: MastodonMetrics,
}

impl MastodonConnector {
    /// Creates a production Mastodon connector restricted strictly to configured HTTPS instances.
    ///
    /// If `config` has no configured instances (`None` or empty `allowed_instances`), the
    /// connector registers safely in [`ConnectorStatus::Unavailable`] without permitting
    /// arbitrary URL lookups.
    pub fn new(
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        bounds: MastodonCollectionBounds,
        config: Option<&MastodonConfig>,
        access_token: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        Self::build_internal(http_config, proxy, bounds, config, None, access_token)
    }

    /// Creates a loopback-only test instance accepting exclusively `127.0.0.1:<port>` mock servers.
    ///
    /// `allowed_instances` specifies logical Mastodon hostnames (e.g. `mastodon.example`) accepted
    /// in test `ProfileUrl`/`PostUrl` targets; all network traffic routes exclusively to
    /// `loopback_base_url`. Non-loopback URLs or unallowlisted hosts remain rejected.
    pub fn new_loopback_mock(
        loopback_base_url: impl Into<String>,
        http_config: HttpRequestConfig,
        bounds: MastodonCollectionBounds,
        default_instance: Option<&str>,
        allowed_instances: &[&str],
        access_token: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        let base = loopback_base_url
            .into()
            .trim()
            .trim_end_matches('/')
            .to_owned();
        validate_loopback_mock_url(&base)?;

        let mut list: Vec<String> = allowed_instances.iter().map(|s| (*s).to_owned()).collect();
        if let Some(def) = default_instance {
            let clean = def.trim().to_ascii_lowercase();
            if !list.iter().any(|x| x.eq_ignore_ascii_case(&clean)) {
                list.push(clean);
            }
        }
        let cfg = MastodonConfig {
            default_instance: default_instance.map(ToOwned::to_owned),
            allowed_instances: list,
        };
        Self::build_internal(
            http_config,
            None,
            bounds,
            Some(&cfg),
            Some(base),
            access_token,
        )
    }

    fn build_internal(
        http_config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
        bounds: MastodonCollectionBounds,
        config: Option<&MastodonConfig>,
        loopback_base_url: Option<String>,
        access_token: Option<SecretString>,
    ) -> ConnectorResult<Self> {
        let id =
            SourceId::new(MASTODON_CONNECTOR_ID).map_err(|_| ConnectorError::InvalidInput {
                field: "source_id",
                reason: "failed constructing static mastodon connector id",
            })?;
        bounds.validate(&id)?;
        let timeout = http_config.timeout;
        let http = ResilientHttpClient::new(&id, http_config, proxy)?;

        let mut allowed_set = BTreeSet::new();
        let mut default_inst = None;
        if let Some(cfg) = config {
            for raw_host in &cfg.allowed_instances {
                let norm = validate_federated_instance_host(&id, raw_host)?;
                allowed_set.insert(norm);
            }
            if let Some(ref raw_def) = cfg.default_instance {
                let norm = validate_federated_instance_host(&id, raw_def)?;
                allowed_set.insert(norm.clone());
                default_inst = Some(norm);
            }
        }

        let initial_status = if allowed_set.is_empty() {
            ConnectorStatus::Unavailable
        } else {
            ConnectorStatus::Limited
        };

        let metadata = ConnectorMetadata {
            id,
            name: "Mastodon Federated REST API",
            description: "Queries public/unlisted Mastodon accounts, statuses, and context across explicitly allowlisted HTTPS instances",
            provider_id: "mastodon-activitypub",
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
                    summary: "Public Mastodon account & statuses on configured default instance",
                },
                ConnectorCapability {
                    input_kind: SearchInputKind::ProfileUrl,
                    finding_types: vec![
                        FindingType::Profile,
                        FindingType::Post,
                        FindingType::HistoricalSnapshot,
                    ],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public Mastodon profile & statuses from allowlisted instance profile URL",
                },
                ConnectorCapability {
                    input_kind: SearchInputKind::PostUrl,
                    finding_types: vec![
                        FindingType::Post,
                        FindingType::Comment,
                        FindingType::HistoricalSnapshot,
                    ],
                    data_origin: DataOrigin::PublicWeb,
                    summary: "Public Mastodon status, thread context, engagement, and media refs",
                },
            ],
        };

        let instance = Self {
            metadata,
            default_instance: default_inst,
            allowed_instances: allowed_set,
            loopback_base_url,
            access_token,
            http,
            http_timeout: timeout,
            bounds,
            proxy_configured: proxy.is_some(),
            status: RwLock::new(initial_status),
            metrics: MastodonMetrics::default(),
        };
        instance.validate_config()?;
        Ok(instance)
    }

    /// Returns whether this connector handles `input` according to configured allowlisted instances.
    pub fn accepts_search_input(&self, input: &SearchInput) -> bool {
        if self.allowed_instances.is_empty() {
            return false;
        }
        self.resolve_target(input).is_ok()
    }

    fn resolve_target(&self, input: &SearchInput) -> ConnectorResult<MastodonTarget> {
        match input {
            SearchInput::Username { raw, .. } => {
                let def = self.default_instance.as_deref().ok_or({
                    ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason:
                            "Mastodon bare username lookup requires configured default_instance",
                    }
                })?;
                let user = validate_mastodon_username(raw)?;
                Ok(MastodonTarget::Account {
                    instance_host: def.to_owned(),
                    display_url: format!("https://{def}/@{user}"),
                    username: user,
                })
            }
            SearchInput::ProfileUrl(raw_url) => self.parse_profile_url(raw_url),
            SearchInput::PostUrl(raw_url) => self.parse_post_url(raw_url),
            _ => Err(ConnectorError::UnsupportedInput {
                connector_id: self.metadata.id.clone(),
                input_kind: input.kind(),
            }),
        }
    }

    fn parse_profile_url(&self, raw_url: &str) -> ConnectorResult<MastodonTarget> {
        let parsed = parse_strict_https_target_url(&self.metadata.id, "profile_url", raw_url)?;
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        if !self.allowed_instances.contains(&host) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon profile URL targets an instance not in configured allowlist",
            });
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();

        let username = if segs.len() == 1 && segs[0].starts_with('@') {
            validate_mastodon_username(segs[0].trim_start_matches('@'))?
        } else if segs.len() == 2 && segs[0] == "users" {
            validate_mastodon_username(segs[1])?
        } else {
            return Err(ConnectorError::InvalidInput {
                field: "profile_url",
                reason: "Mastodon profile URL path must be /@<username> or /users/<username>",
            });
        };

        Ok(MastodonTarget::Account {
            display_url: format!("https://{host}/@{username}"),
            instance_host: host,
            username,
        })
    }

    fn parse_post_url(&self, raw_url: &str) -> ConnectorResult<MastodonTarget> {
        let parsed = parse_strict_https_target_url(&self.metadata.id, "post_url", raw_url)?;
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        if !self.allowed_instances.contains(&host) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon status URL targets an instance not in configured allowlist",
            });
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();

        let (username, status_id) = if segs.len() == 2 && segs[0].starts_with('@') {
            let u = validate_mastodon_username(segs[0].trim_start_matches('@'))?;
            let sid = validate_mastodon_status_id(segs[1])?;
            (Some(u), sid)
        } else if segs.len() == 4 && segs[0] == "users" && segs[2] == "statuses" {
            let u = validate_mastodon_username(segs[1])?;
            let sid = validate_mastodon_status_id(segs[3])?;
            (Some(u), sid)
        } else {
            return Err(ConnectorError::InvalidInput {
                field: "post_url",
                reason: "Mastodon status URL path must be /@<username>/<id> or /users/<username>/statuses/<id>",
            });
        };

        let display_url = match &username {
            Some(u) => format!("https://{host}/@{u}/{status_id}"),
            None => format!("https://{host}/statuses/{status_id}"),
        };
        Ok(MastodonTarget::Status {
            instance_host: host,
            username,
            status_id,
            display_url,
        })
    }

    fn base_url_for_instance(&self, instance_host: &str) -> ConnectorResult<String> {
        let norm = validate_federated_instance_host(&self.metadata.id, instance_host)?;
        if !self.allowed_instances.contains(&norm) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "target Mastodon instance is not allowlisted",
            });
        }
        if let Some(ref mock_base) = self.loopback_base_url {
            Ok(mock_base.clone())
        } else {
            Ok(format!("https://{norm}"))
        }
    }

    async fn ensure_safe_destination(&self, instance_host: &str) -> ConnectorResult<()> {
        let norm = validate_federated_instance_host(&self.metadata.id, instance_host)?;
        if !self.allowed_instances.contains(&norm) {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon instance host is outside configured allowlist",
            });
        }
        if let Some(ref mock_base) = self.loopback_base_url {
            return validate_loopback_mock_url(mock_base);
        }
        if self.proxy_configured {
            return Ok(());
        }

        let lookup = tokio::time::timeout(
            self.http_timeout,
            tokio::net::lookup_host((norm.as_str(), 443)),
        )
        .await
        .map_err(|_| {
            self.metrics.timeout_total.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .request_failure_total
                .fetch_add(1, Ordering::Relaxed);
            ConnectorError::Timeout {
                connector_id: self.metadata.id.clone(),
            }
        })?
        .map_err(|_| {
            self.metrics
                .request_failure_total
                .fetch_add(1, Ordering::Relaxed);
            ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "DNS resolution failed for Mastodon instance host",
            }
        })?;

        let addrs: Vec<IpAddr> = lookup.map(|sa| sa.ip()).collect();
        if addrs.is_empty() {
            self.metrics
                .request_failure_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "DNS returned no IP addresses for Mastodon instance host",
            });
        }
        if addrs.iter().copied().any(is_non_public_ip) {
            self.metrics
                .request_failure_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon host resolved to non-public or loopback IP address (blocked by anti-SSRF guard)",
            });
        }
        Ok(())
    }

    async fn masto_get_url<T: for<'de> Deserialize<'de>>(
        &self,
        instance_host: &str,
        full_url: &str,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<ApiJsonResult<T>> {
        if cancel.is_some_and(|rx| *rx.borrow()) {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "connector execution cancelled",
            });
        }
        self.ensure_safe_destination(instance_host).await?;

        let mut hdrs: Vec<(&str, &str)> = vec![("Accept", "application/json")];
        let bearer_holder;
        if let Some(ref tok) = self.access_token {
            bearer_holder = format!("Bearer {}", tok.expose_secret());
            hdrs.push(("Authorization", bearer_holder.as_str()));
        }

        let outcome = match self
            .http
            .get_with_headers(&self.metadata.id, full_url, &hdrs, cancel)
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
            HttpOutcomeWithHeaders::Success { body, headers, .. } => {
                let parsed: T = serde_json::from_slice(&body).map_err(|_| {
                    self.metrics
                        .request_failure_total
                        .fetch_add(1, Ordering::Relaxed);
                    ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "malformed JSON payload returned by Mastodon REST endpoint",
                    }
                })?;
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(ApiJsonResult::Ok(parsed, body, headers))
            }
            HttpOutcomeWithHeaders::NotFound => {
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(ApiJsonResult::NotFound)
            }
            HttpOutcomeWithHeaders::Restricted { reason, .. } => {
                self.metrics
                    .request_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(ApiJsonResult::Restricted(reason))
            }
        }
    }

    async fn masto_get_path<T: for<'de> Deserialize<'de>>(
        &self,
        instance_host: &str,
        api_path: &str,
        params: &[(&str, &str)],
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<ApiJsonResult<T>> {
        let base = self.base_url_for_instance(instance_host)?;
        let mut url = reqwest::Url::parse(&format!("{base}{api_path}")).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "failed constructing Mastodon REST API URL",
            }
        })?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }
        self.masto_get_url(instance_host, url.as_str(), cancel)
            .await
    }

    fn validate_next_link_url(
        &self,
        expected_instance: &str,
        raw_next: &str,
    ) -> ConnectorResult<String> {
        let trimmed = raw_next.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_LINK_URL_LEN
            || trimmed.chars().any(char::is_control)
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link rel=next pagination header is malformed",
            });
        }
        let parsed =
            reqwest::Url::parse(trimmed).map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link rel=next pagination header is not a valid URL",
            })?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link pagination URL contained embedded credentials or fragment",
            });
        }
        if !parsed.path().starts_with("/api/v1/") && !parsed.path().starts_with("/api/v2/") {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link pagination URL points outside /api/v1/ or /api/v2/",
            });
        }

        if let Some(ref mock_base) = self.loopback_base_url {
            let mock_parsed = reqwest::Url::parse(mock_base).map_err(|_| {
                ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid loopback mock base URL",
                }
            })?;
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            let same_mock = parsed.scheme() == mock_parsed.scheme()
                && parsed.host_str() == mock_parsed.host_str()
                && parsed.port() == mock_parsed.port();
            let same_logical_https = parsed.scheme() == "https"
                && host == expected_instance
                && parsed.port().is_none_or(|p| p == 443);
            if same_mock {
                return Ok(parsed.to_string());
            }
            if same_logical_https {
                let mut rewritten = mock_parsed;
                rewritten.set_path(parsed.path());
                rewritten.set_query(parsed.query());
                return Ok(rewritten.to_string());
            }
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link pagination attempted cross-host redirect outside allowlisted target",
            });
        }

        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        if parsed.scheme() != "https"
            || host != expected_instance
            || parsed.port().is_some_and(|p| p != 443)
        {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon Link pagination attempted cross-instance or insecure redirect",
            });
        }
        Ok(parsed.to_string())
    }

    async fn resolve_account(
        &self,
        instance_host: &str,
        username: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<ApiJsonResult<MastodonAccountDto>> {
        match self
            .masto_get_path::<MastodonAccountDto>(
                instance_host,
                "/api/v1/accounts/lookup",
                &[("acct", username)],
                cancel,
            )
            .await?
        {
            ApiJsonResult::Ok(acc, body, hdrs) => {
                append_captured_chunk(raw_log, &body);
                return Ok(ApiJsonResult::Ok(acc, body, hdrs));
            }
            ApiJsonResult::NotFound => return Ok(ApiJsonResult::NotFound),
            ApiJsonResult::Restricted(reason) => {
                // `GET /api/v1/accounts/lookup` may require user auth (`read:accounts`);
                // Mastodon 4.0+ exposes `GET /api/v2/search?type=accounts` publicly when enabled.
                match self
                    .masto_get_path::<MastodonSearchDto>(
                        instance_host,
                        "/api/v2/search",
                        &[
                            ("q", username),
                            ("type", "accounts"),
                            ("resolve", "false"),
                            ("limit", "5"),
                        ],
                        cancel,
                    )
                    .await?
                {
                    ApiJsonResult::Ok(search_dto, s_body, hdrs) => {
                        append_captured_chunk(raw_log, &s_body);
                        if let Some(acc) = search_dto.accounts.into_iter().find(|a| {
                            a.username.eq_ignore_ascii_case(username)
                                || a.acct.eq_ignore_ascii_case(username)
                                || a.acct
                                    .eq_ignore_ascii_case(&format!("{username}@{instance_host}"))
                        }) {
                            return Ok(ApiJsonResult::Ok(acc, s_body, hdrs));
                        }
                        return Ok(ApiJsonResult::NotFound);
                    }
                    ApiJsonResult::NotFound => return Ok(ApiJsonResult::NotFound),
                    ApiJsonResult::Restricted(_) => return Ok(ApiJsonResult::Restricted(reason)),
                }
            }
        }
    }

    async fn fetch_account_statuses_paginated(
        &self,
        instance_host: &str,
        account_id: &str,
        raw_log: &mut Vec<u8>,
        cancel: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> ConnectorResult<(Vec<MastodonStatusDto>, Vec<String>, bool, PaginationMetrics)> {
        let mut collected = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_links = BTreeSet::new();
        let mut notes = Vec::new();
        let mut partial_restricted = false;
        let mut metrics = PaginationMetrics::default();

        let limit_str = self.bounds.status_page_limit.to_string();
        let initial_url = {
            let base = self.base_url_for_instance(instance_host)?;
            let mut u =
                reqwest::Url::parse(&format!("{base}/api/v1/accounts/{account_id}/statuses"))
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "failed building Mastodon statuses endpoint URL",
                    })?;
            u.query_pairs_mut()
                .append_pair("limit", limit_str.as_str())
                .append_pair("exclude_replies", "false");
            u.to_string()
        };

        let mut next_url = Some(initial_url);

        for page_idx in 0..self.bounds.max_status_pages {
            if cancel.is_some_and(|rx| *rx.borrow()) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "connector execution cancelled",
                });
            }
            let Some(ref cur_url) = next_url else {
                break;
            };
            if !seen_links.insert(cur_url.clone()) {
                let msg =
                    "Stopped Mastodon pagination early due to repeated Link next URL".to_owned();
                metrics.set_incomplete(&msg);
                notes.push(msg);
                break;
            }

            metrics.pages_requested += 1;
            match self
                .masto_get_url::<Vec<MastodonStatusDto>>(instance_host, cur_url, cancel)
                .await?
            {
                ApiJsonResult::Ok(page_statuses, body, hdrs) => {
                    append_captured_chunk(raw_log, &body);
                    metrics.pages_collected += 1;
                    let empty_page = page_statuses.is_empty();
                    let mut hit_record_cap = false;

                    for status in page_statuses {
                        metrics.records_received += 1;
                        if !seen_ids.insert(status.id.clone()) {
                            metrics.duplicates_skipped += 1;
                            continue;
                        }
                        if !is_public_or_unlisted_status(&status) {
                            partial_restricted = true;
                            metrics.duplicates_skipped += 1;
                            let msg = "Excluded non-public/restricted Mastodon status(es) per visibility policy";
                            metrics.set_incomplete(msg);
                            if !notes.iter().any(|n| n.contains("Excluded non-public")) {
                                notes.push(msg.to_owned());
                            }
                            continue;
                        }
                        if collected.len() >= self.bounds.max_statuses {
                            hit_record_cap = true;
                            let reason = format!(
                                "Reached configured Mastodon max_statuses cap ({})",
                                self.bounds.max_statuses
                            );
                            metrics.set_incomplete(&reason);
                            notes.push(reason);
                            break;
                        }
                        metrics.records_accepted += 1;
                        collected.push(status);
                    }

                    if hit_record_cap {
                        break;
                    }

                    let Some(ref raw_next) = hdrs.link_next else {
                        break;
                    };
                    if empty_page {
                        let msg = "Stopped Mastodon pagination on empty page carrying a dangling Link next header".to_owned();
                        metrics.set_incomplete(&msg);
                        notes.push(msg);
                        break;
                    }
                    let validated_next = self.validate_next_link_url(instance_host, raw_next)?;
                    if !seen_links.contains(&validated_next)
                        && collected.len() >= self.bounds.max_statuses
                    {
                        let reason = format!(
                            "Reached configured Mastodon max_statuses cap ({})",
                            self.bounds.max_statuses
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    if page_idx + 1 == self.bounds.max_status_pages {
                        let reason = format!(
                            "Reached configured Mastodon pagination cap ({} page(s))",
                            self.bounds.max_status_pages
                        );
                        metrics.set_incomplete(&reason);
                        notes.push(reason);
                        break;
                    }
                    next_url = Some(validated_next);
                }
                ApiJsonResult::NotFound => {
                    metrics.pages_collected += 1;
                    break;
                }
                ApiJsonResult::Restricted(reason) => {
                    partial_restricted = true;
                    let msg = format!(
                        "Mastodon account statuses restricted on page {}: {reason}",
                        page_idx + 1
                    );
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }
            }
        }

        Ok((collected, notes, partial_restricted, metrics))
    }

    async fn fetch_status_engagement(
        &self,
        instance_host: &str,
        status_id: &str,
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
        let mut notes: Vec<String> = Vec::new();
        let mut metrics = PaginationMetrics::default();
        let mut partial_unavailable = false;
        let mut partial_restricted = false;

        let limit_str = self.bounds.engagement_page_limit.to_string();
        for (endpoint_kind, path_suffix, action_kind) in [
            (
                0u8,
                format!("/api/v1/statuses/{status_id}/favourited_by"),
                EngagementActionKind::Like,
            ),
            (
                1u8,
                format!("/api/v1/statuses/{status_id}/reblogged_by"),
                EngagementActionKind::Repost,
            ),
        ] {
            let base = self.base_url_for_instance(instance_host)?;
            let mut init_u =
                reqwest::Url::parse(&format!("{base}{path_suffix}")).map_err(|_| {
                    ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "failed constructing Mastodon engagement URL",
                    }
                })?;
            init_u
                .query_pairs_mut()
                .append_pair("limit", limit_str.as_str());

            let mut next_url = Some(init_u.to_string());
            let mut seen_links = BTreeSet::new();

            for page_idx in 0..self.bounds.max_engagement_pages {
                if cancel.is_some_and(|rx| *rx.borrow()) {
                    return Err(ConnectorError::ProviderUnavailable {
                        connector_id: self.metadata.id.clone(),
                        reason: "connector execution cancelled",
                    });
                }
                if records.len() >= self.bounds.max_engagement_records {
                    let msg = format!(
                        "Reached configured Mastodon max_engagement_records cap ({})",
                        self.bounds.max_engagement_records
                    );
                    metrics.set_incomplete(&msg);
                    if !notes.iter().any(|n| n.contains("max_engagement_records")) {
                        notes.push(msg);
                    }
                    break;
                }
                let Some(ref cur_url) = next_url else {
                    break;
                };
                if !seen_links.insert(cur_url.clone()) {
                    let msg = "Stopped Mastodon engagement pagination due to repeated Link header"
                        .to_owned();
                    metrics.set_incomplete(&msg);
                    notes.push(msg);
                    break;
                }

                metrics.pages_requested += 1;
                match self
                    .masto_get_url::<Vec<MastodonAccountDto>>(instance_host, cur_url, cancel)
                    .await
                {
                    Ok(ApiJsonResult::Ok(actors, body, hdrs)) => {
                        append_captured_chunk(raw_log, &body);
                        metrics.pages_collected += 1;
                        let empty = actors.is_empty();
                        let mut hit_cap = false;

                        for acc in actors {
                            metrics.records_received += 1;
                            if let Ok(plat_acc) =
                                build_platform_account(&self.metadata.id, instance_host, &acc)
                            {
                                let key = (
                                    endpoint_kind,
                                    plat_acc
                                        .account_id()
                                        .or_else(|| plat_acc.handle())
                                        .unwrap_or("")
                                        .to_owned(),
                                );
                                if !seen_actors.insert(key) {
                                    metrics.duplicates_skipped += 1;
                                    continue;
                                }
                                if records.len() >= self.bounds.max_engagement_records {
                                    hit_cap = true;
                                    let msg = format!(
                                        "Reached configured Mastodon max_engagement_records cap ({})",
                                        self.bounds.max_engagement_records
                                    );
                                    metrics.set_incomplete(&msg);
                                    notes.push(msg);
                                    break;
                                }
                                metrics.records_accepted += 1;
                                // Official Mastodon REST API never exposes individual favourite/boost timestamps.
                                records.push(PublicEngagementRecord {
                                    action: action_kind,
                                    actor: plat_acc,
                                    action_timestamp: SourceTimestamp::unavailable(
                                        TimestampUnavailableReason::NotExposedBySource,
                                    ),
                                });
                            }
                        }

                        if hit_cap {
                            break;
                        }

                        let Some(ref raw_next) = hdrs.link_next else {
                            break;
                        };
                        if empty {
                            let msg = "Stopped Mastodon engagement pagination on empty page with dangling Link header".to_owned();
                            metrics.set_incomplete(&msg);
                            notes.push(msg);
                            break;
                        }
                        if page_idx + 1 == self.bounds.max_engagement_pages {
                            let msg = format!(
                                "Reached Mastodon engagement pagination cap ({} page(s))",
                                self.bounds.max_engagement_pages
                            );
                            metrics.set_incomplete(&msg);
                            notes.push(msg);
                            break;
                        }
                        next_url = Some(self.validate_next_link_url(instance_host, raw_next)?);
                    }
                    Ok(ApiJsonResult::NotFound) => {
                        metrics.pages_collected += 1;
                        break;
                    }
                    Ok(ApiJsonResult::Restricted(reason)) => {
                        partial_restricted = true;
                        let msg = format!("Mastodon engagement endpoint restricted: {reason}");
                        metrics.set_incomplete(&msg);
                        notes.push(msg);
                        break;
                    }
                    Err(err) if is_cancelled_err(&err, cancel) => return Err(err),
                    Err(err) => {
                        partial_unavailable = true;
                        let msg = format!("Partial Mastodon engagement failure: {err}");
                        metrics.set_incomplete(&msg);
                        notes.push(msg);
                        break;
                    }
                }
            }
        }

        sort_engagement_records(&mut records);
        Ok((
            records,
            notes,
            partial_unavailable,
            partial_restricted,
            metrics,
        ))
    }

    fn build_source_ref(&self, locator_url: &str) -> ConnectorResult<SourceReference> {
        let locator =
            SourceLocator::url(locator_url).map_err(|_| ConnectorError::InvalidInput {
                field: "source_locator",
                reason: "invalid Mastodon source locator URL",
            })?;
        SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "failed constructing Mastodon source reference",
        })
    }

    fn build_captured_evidence(&self, raw_bytes: &[u8]) -> ConnectorResult<EvidenceReference> {
        let (sha256, byte_len) =
            compute_sha256_streaming(Cursor::new(raw_bytes), None, EmptyPayloadPolicy::Reject)
                .map_err(ConnectorError::EvidenceCaptureFailed)?;
        let ev_id =
            EvidenceId::new(format!("masto-cap-{}", &sha256.as_str()[..16])).map_err(|_| {
                ConnectorError::ProviderUnavailable {
                    connector_id: self.metadata.id.clone(),
                    reason: "failed creating evidence ID for captured Mastodon bytes",
                }
            })?;
        EvidenceReference::captured(ev_id, sha256, byte_len, Some("application/json"), None)
            .map_err(|_| ConnectorError::ProviderUnavailable {
                connector_id: self.metadata.id.clone(),
                reason: "failed creating captured Mastodon evidence reference",
            })
    }

    fn build_no_payload_evidence(&self, reason: &str) -> ConnectorResult<EvidenceReference> {
        let ev_id = EvidenceId::new("masto-nopayload").map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "failed creating non-payload evidence reference",
            }
        })?;
        EvidenceReference::no_payload(ev_id, reason).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "failed constructing non-payload evidence reference",
            }
        })
    }

    fn convert_status_to_post(
        &self,
        ctx: &ConnectorExecutionContext,
        instance_host: &str,
        raw_status: &MastodonStatusDto,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        mut engagement_records: Vec<PublicEngagementRecord>,
    ) -> ConnectorResult<(PublicPost, Vec<PublicMediaReference>)> {
        let status = unwrap_public_reblog(raw_status);
        let validated_id = validate_mastodon_status_id(&status.id)?;
        let author = build_platform_account(&self.metadata.id, instance_host, &status.account)?;

        let canonical_url = clean_optional_https_url(status.url.as_deref()).unwrap_or_else(|| {
            format!(
                "https://{instance_host}/@{}/{}",
                status.account.username.trim(),
                validated_id
            )
        });
        let post_locator = SourceLocator::url(&canonical_url).ok();
        let src_locator = post_locator.clone().unwrap_or_else(|| {
            SourceLocator::identifier(&format!("mastodon:{instance_host}:{validated_id}"))
                .unwrap_or_else(|_| SourceLocator::ArchiveEntry("mastodon:status".to_owned()))
        });
        let source = SourceReference::new(
            self.metadata.id.clone(),
            self.metadata.name,
            src_locator,
            DataOrigin::PublicWeb,
        )
        .map_err(|_| ConnectorError::InvalidConfiguration {
            connector_id: self.metadata.id.clone(),
            reason: "invalid Mastodon post source reference",
        })?;

        let published_at = parse_mastodon_timestamp(status.created_at.as_deref());
        let media_references = extract_status_media_refs(
            &ctx.case_id,
            instance_host,
            &validated_id,
            &status.media_attachments,
            ctx.collected_at,
            &published_at,
            &source,
            confidence,
        );

        sort_engagement_records(&mut engagement_records);
        let vis_label = status.visibility.as_deref().unwrap_or("unknown");
        let mut meta_parts = vec![
            format!("instance={instance_host}"),
            format!("visibility={vis_label}"),
        ];
        if let Some(ref lang) = status
            .language
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta_parts.push(format!("lang={lang}"));
        }
        if status
            .edited_at
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            meta_parts.push("edited=true".to_owned());
        }
        if raw_status.reblog.is_some() {
            meta_parts.push("reblog=true".to_owned());
        }

        let has_engagement_data = status.favourites_count.is_some()
            || status.replies_count.is_some()
            || status.reblogs_count.is_some()
            || !engagement_records.is_empty();

        let engagement = if has_engagement_data {
            Some(PublicEngagement {
                likes_count: status.favourites_count,
                replies_count: status.replies_count,
                shares_count: status.reblogs_count,
                views_count: None,
                bookmarks_count: None,
                // Official Mastodon API never returns per-favourite or per-boost timestamps.
                like_timestamps_status: FindingStatus::Unavailable,
                availability_note: Some(format!(
                    "Mastodon API does not expose individual favourite/boost timestamps ({})",
                    meta_parts.join(", ")
                )),
                engagement_records,
            })
        } else {
            None
        };

        let post = PublicPost {
            case_id: ctx.case_id.clone(),
            post_id: format!("mastodon:{instance_host}:{validated_id}"),
            platform: "mastodon".to_owned(),
            post_url: post_locator,
            author,
            content_text: status
                .content
                .as_deref()
                .map(strip_mastodon_html)
                .filter(|t| !t.is_empty()),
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
                reason: "normalized Mastodon status failed domain validation",
            })?;

        Ok((post, media_references))
    }

    fn extract_context_comments(
        &self,
        ctx: &ConnectorExecutionContext,
        instance_host: &str,
        root_status: &MastodonStatusDto,
        context: &MastodonContextDto,
        evidence: &EvidenceReference,
        confidence: &ConfidenceAssessment,
        max_comments: usize,
    ) -> ConnectorResult<(Vec<PublicComment>, usize, usize, bool, bool)> {
        let mut all_candidates: Vec<&MastodonStatusDto> =
            Vec::with_capacity(context.ancestors.len() + context.descendants.len());
        all_candidates.extend(context.ancestors.iter());
        all_candidates.extend(context.descendants.iter());

        let root_post_id = format!("mastodon:{instance_host}:{}", root_status.id);

        // Build adjacency map for depth-bounded traversal around `root_status.id`.
        let mut children_by_parent: BTreeMap<&str, Vec<&MastodonStatusDto>> = BTreeMap::new();
        for item in &context.descendants {
            let p_id = item
                .in_reply_to_id
                .as_deref()
                .unwrap_or(root_status.id.as_str());
            children_by_parent.entry(p_id).or_default().push(item);
        }

        let mut ordered_descendants: Vec<&MastodonStatusDto> = Vec::new();
        let mut queue: VecDeque<(&str, u16)> = VecDeque::new();
        queue.push_back((root_status.id.as_str(), 0));
        let mut visited = BTreeSet::new();
        visited.insert(root_status.id.as_str());

        while let Some((cur_parent, depth)) = queue.pop_front() {
            if depth >= self.bounds.max_thread_depth {
                continue;
            }
            if let Some(children) = children_by_parent.get(cur_parent) {
                for child in children {
                    if visited.insert(child.id.as_str()) {
                        ordered_descendants.push(child);
                        queue.push_back((child.id.as_str(), depth + 1));
                    }
                }
            }
        }
        // Also capture direct descendants whose parent was omitted by instance partial context.
        for item in &context.descendants {
            if visited.insert(item.id.as_str()) {
                ordered_descendants.push(item);
            }
        }

        let mut comments = Vec::new();
        let mut seen_comment_ids = BTreeSet::new();
        let mut received = 0usize;
        let mut skipped_dupes = 0usize;
        let mut hit_cap = false;
        let mut partial_restricted = false;

        for st in ordered_descendants {
            received += 1;
            if !is_public_or_unlisted_status(st) {
                partial_restricted = true;
                skipped_dupes += 1;
                continue;
            }
            let valid_id = match validate_mastodon_status_id(&st.id) {
                Ok(v) => v,
                Err(_) => {
                    skipped_dupes += 1;
                    continue;
                }
            };
            let full_comment_id = format!("mastodon:{instance_host}:{valid_id}");
            if !seen_comment_ids.insert(full_comment_id.clone()) {
                skipped_dupes += 1;
                continue;
            }
            if comments.len() >= max_comments {
                hit_cap = true;
                break;
            }
            let author = build_platform_account(&self.metadata.id, instance_host, &st.account)?;
            let reply_url = clean_optional_https_url(st.url.as_deref())
                .and_then(|u| SourceLocator::url(u).ok());
            let src_loc = reply_url.clone().unwrap_or_else(|| {
                SourceLocator::identifier(&full_comment_id)
                    .unwrap_or_else(|_| SourceLocator::ArchiveEntry("mastodon:reply".to_owned()))
            });
            let src = SourceReference::new(
                self.metadata.id.clone(),
                self.metadata.name,
                src_loc,
                DataOrigin::PublicWeb,
            )
            .map_err(|_| ConnectorError::InvalidConfiguration {
                connector_id: self.metadata.id.clone(),
                reason: "invalid Mastodon comment source reference",
            })?;
            let published_at = parse_mastodon_timestamp(st.created_at.as_deref());
            let parent_comment_id = st
                .in_reply_to_id
                .as_deref()
                .map(|p| format!("mastodon:{instance_host}:{p}"))
                .or_else(|| Some(root_post_id.clone()));

            let engagement = if st.favourites_count.is_some()
                || st.replies_count.is_some()
                || st.reblogs_count.is_some()
            {
                Some(PublicEngagement {
                    likes_count: st.favourites_count,
                    replies_count: st.replies_count,
                    shares_count: st.reblogs_count,
                    views_count: None,
                    bookmarks_count: None,
                    like_timestamps_status: FindingStatus::Unavailable,
                    availability_note: Some(
                        "Reply engagement actor lists/timestamps not fetched in context view"
                            .to_owned(),
                    ),
                    engagement_records: Vec::new(),
                })
            } else {
                None
            };

            let comment = PublicComment {
                case_id: ctx.case_id.clone(),
                comment_id: full_comment_id,
                post_id: root_post_id.clone(),
                post_url: reply_url,
                parent_comment_id,
                platform: "mastodon".to_owned(),
                author,
                comment_text: st
                    .content
                    .as_deref()
                    .map(strip_mastodon_html)
                    .filter(|s| !s.is_empty()),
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
                    reason: "normalized Mastodon comment failed core domain invariants",
                })?;
            comments.push(comment);
        }

        let _ = all_candidates.len();
        Ok((
            comments,
            received,
            skipped_dupes,
            hit_cap,
            partial_restricted,
        ))
    }

    async fn collect_live_snapshot(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
        target: &MastodonTarget,
    ) -> ConnectorResult<LiveSnapshotResult> {
        let mut raw_log = Vec::new();
        let mut extra_notes = Vec::new();
        let mut partial_unavailable = false;
        let mut partial_restricted = false;

        match target {
            MastodonTarget::Account {
                instance_host,
                username,
                display_url,
            } => {
                let account_dto = match self
                    .resolve_account(instance_host, username, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    ApiJsonResult::Ok(a, _, _) => a,
                    ApiJsonResult::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(format!(
                            "{username}@{instance_host}"
                        )));
                    }
                    ApiJsonResult::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                let canonical_url = clean_optional_https_url(account_dto.url.as_deref())
                    .unwrap_or_else(|| {
                        format!("https://{instance_host}/@{}", account_dto.username)
                    });
                let source = self.build_source_ref(&canonical_url)?;
                let account =
                    build_platform_account(&self.metadata.id, instance_host, &account_dto)?;

                let (statuses, mut feed_notes, feed_restricted, mut snapshot_metrics) = self
                    .fetch_account_statuses_paginated(
                        instance_host,
                        &account_dto.id,
                        &mut raw_log,
                        ctx.cancel.as_ref(),
                    )
                    .await?;
                extra_notes.append(&mut feed_notes);
                if feed_restricted {
                    partial_restricted = true;
                }

                let mut per_post_engagement: BTreeMap<String, Vec<PublicEngagementRecord>> =
                    BTreeMap::new();
                let mut collected_comments = Vec::new();
                let mut seen_comment_ids = BTreeSet::new();

                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicEngagementCollection
                ) {
                    if statuses.len() > self.bounds.max_profile_post_contexts {
                        let msg = format!(
                            "Engagement sub-queries capped at {} Mastodon status(es) out of {}",
                            self.bounds.max_profile_post_contexts,
                            statuses.len()
                        );
                        snapshot_metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    for st in statuses.iter().take(self.bounds.max_profile_post_contexts) {
                        if ctx.cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(ConnectorError::ProviderUnavailable {
                                connector_id: self.metadata.id.clone(),
                                reason: "connector execution cancelled",
                            });
                        }
                        let (eng_recs, mut eng_notes, p_fail, p_rest, eng_metrics) = self
                            .fetch_status_engagement(
                                instance_host,
                                &st.id,
                                &mut raw_log,
                                ctx.cancel.as_ref(),
                            )
                            .await?;
                        snapshot_metrics.absorb(&eng_metrics);
                        extra_notes.append(&mut eng_notes);
                        if p_fail {
                            partial_unavailable = true;
                        }
                        if p_rest {
                            partial_restricted = true;
                        }
                        per_post_engagement.insert(st.id.clone(), eng_recs);
                    }
                }

                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicCommentCollection
                ) {
                    let statuses_with_replies = statuses
                        .iter()
                        .filter(|s| s.replies_count.unwrap_or(0) > 0)
                        .count();
                    if statuses_with_replies > self.bounds.max_profile_post_contexts {
                        let msg = format!(
                            "Reply context sub-queries capped at {} status(es) out of {}",
                            self.bounds.max_profile_post_contexts, statuses_with_replies
                        );
                        snapshot_metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    let mut fetched = 0usize;
                    for st in &statuses {
                        if ctx.cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(ConnectorError::ProviderUnavailable {
                                connector_id: self.metadata.id.clone(),
                                reason: "connector execution cancelled",
                            });
                        }
                        if fetched >= self.bounds.max_profile_post_contexts {
                            break;
                        }
                        if st.replies_count.unwrap_or(0) == 0 {
                            continue;
                        }
                        if collected_comments.len() >= self.bounds.max_context_comments {
                            let msg = format!(
                                "Reached configured Mastodon max_context_comments cap ({})",
                                self.bounds.max_context_comments
                            );
                            snapshot_metrics.set_incomplete(&msg);
                            extra_notes.push(msg);
                            break;
                        }
                        fetched += 1;
                        snapshot_metrics.pages_requested += 1;
                        let ctx_path = format!("/api/v1/statuses/{}/context", st.id);
                        match self
                            .masto_get_path::<MastodonContextDto>(
                                instance_host,
                                &ctx_path,
                                &[],
                                ctx.cancel.as_ref(),
                            )
                            .await
                        {
                            Ok(ApiJsonResult::Ok(context_dto, body, _)) => {
                                append_captured_chunk(&mut raw_log, &body);
                                snapshot_metrics.pages_collected += 1;
                                let temp_ev = self.build_captured_evidence(&raw_log)?;
                                let conf = ConfidenceAssessment::new(
                                    ConfidenceLevel::High,
                                    "Observed via official Mastodon status context endpoint",
                                )
                                .map_err(|_| {
                                    ConnectorError::InvalidConfiguration {
                                        connector_id: self.metadata.id.clone(),
                                        reason: "invalid confidence",
                                    }
                                })?;
                                let rem = self
                                    .bounds
                                    .max_context_comments
                                    .saturating_sub(collected_comments.len());
                                let (cmts, rec_cnt, dup_cnt, hit_cap, c_rest) = self
                                    .extract_context_comments(
                                        ctx,
                                        instance_host,
                                        st,
                                        &context_dto,
                                        &temp_ev,
                                        &conf,
                                        rem,
                                    )?;
                                snapshot_metrics.records_received += rec_cnt;
                                snapshot_metrics.duplicates_skipped += dup_cnt;
                                for c in cmts {
                                    if seen_comment_ids.insert(c.comment_id.clone()) {
                                        snapshot_metrics.records_accepted += 1;
                                        collected_comments.push(c);
                                    } else {
                                        snapshot_metrics.duplicates_skipped += 1;
                                    }
                                }
                                if c_rest {
                                    partial_restricted = true;
                                    snapshot_metrics.set_incomplete(
                                        "Excluded private/direct replies in Mastodon context",
                                    );
                                }
                                if hit_cap {
                                    let msg = format!(
                                        "Reached configured Mastodon max_context_comments cap ({})",
                                        self.bounds.max_context_comments
                                    );
                                    snapshot_metrics.set_incomplete(&msg);
                                    extra_notes.push(msg);
                                }
                            }
                            Ok(ApiJsonResult::NotFound) => {
                                snapshot_metrics.pages_collected += 1;
                            }
                            Ok(ApiJsonResult::Restricted(reason)) => {
                                partial_restricted = true;
                                let msg = format!("Mastodon status context restricted: {reason}");
                                snapshot_metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                            Err(err) if is_cancelled_err(&err, ctx.cancel.as_ref()) => {
                                return Err(err)
                            }
                            Err(err) => {
                                partial_unavailable = true;
                                let msg = format!("Partial Mastodon context failure: {err}");
                                snapshot_metrics.set_incomplete(&msg);
                                extra_notes.push(msg);
                            }
                        }
                    }
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Observed directly from official Mastodon REST API endpoints",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let mut posts = Vec::with_capacity(statuses.len());
                let mut media_references = extract_profile_media_refs(
                    &ctx.case_id,
                    instance_host,
                    &account_dto,
                    ctx.collected_at,
                    &source,
                    &confidence,
                );
                for st in &statuses {
                    let eng_recs = per_post_engagement.remove(&st.id).unwrap_or_default();
                    let (post, mut post_media) = self.convert_status_to_post(
                        ctx,
                        instance_host,
                        st,
                        &evidence,
                        &confidence,
                        eng_recs,
                    )?;
                    media_references.append(&mut post_media);
                    posts.push(post);
                }

                let inv_id = InvestigationId::new(format!(
                    "masto-{}",
                    &evidence
                        .sha256()
                        .map(|s| &s.as_str()[..12])
                        .unwrap_or("snapshot")
                ))
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid Mastodon snapshot investigation id",
                })?;
                let snapshot_id = format!(
                    "masto-snap-{}",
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
                        reason: "constructed Mastodon snapshot failed domain validation",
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
                        reason: "Mastodon profile activity failed domain invariants",
                    })?;

                let profile_summary =
                    profile_summary_from_dto(instance_host, &account_dto, &canonical_url);

                Ok(LiveSnapshotResult::Captured(CapturedLiveData {
                    snapshot,
                    profile_summary: Some(profile_summary),
                    profile_activity: Some(profile_activity),
                    source,
                    confidence,
                    evidence,
                    partial_unavailable,
                    partial_restricted,
                    notes: extra_notes,
                }))
            }
            MastodonTarget::Status {
                instance_host,
                status_id,
                display_url,
                ..
            } => {
                let status_path = format!("/api/v1/statuses/{status_id}");
                let status_dto = match self
                    .masto_get_path::<MastodonStatusDto>(
                        instance_host,
                        &status_path,
                        &[],
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    ApiJsonResult::Ok(st, body, _) => {
                        append_captured_chunk(&mut raw_log, &body);
                        st
                    }
                    ApiJsonResult::NotFound => {
                        return Ok(LiveSnapshotResult::NotFound(format!(
                            "{status_id}@{instance_host}"
                        )));
                    }
                    ApiJsonResult::Restricted(reason) => {
                        return Ok(LiveSnapshotResult::Restricted(reason));
                    }
                };

                if !is_public_or_unlisted_status(&status_dto) {
                    return Ok(LiveSnapshotResult::Restricted(
                        "Mastodon status visibility is private, direct, or restricted",
                    ));
                }

                let mut snapshot_metrics = PaginationMetrics {
                    pages_requested: 1,
                    pages_collected: 1,
                    records_received: 1,
                    records_accepted: 1,
                    ..PaginationMetrics::default()
                };

                let mut eng_recs = Vec::new();
                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicEngagementCollection
                ) {
                    let (recs, mut eng_notes, p_fail, p_rest, eng_metrics) = self
                        .fetch_status_engagement(
                            instance_host,
                            status_id,
                            &mut raw_log,
                            ctx.cancel.as_ref(),
                        )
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

                let mut context_opt: Option<MastodonContextDto> = None;
                if matches!(
                    query.capability,
                    DeepSearchCapabilityKind::PublicCommentCollection
                ) {
                    snapshot_metrics.pages_requested += 1;
                    let ctx_path = format!("/api/v1/statuses/{status_id}/context");
                    match self
                        .masto_get_path::<MastodonContextDto>(
                            instance_host,
                            &ctx_path,
                            &[],
                            ctx.cancel.as_ref(),
                        )
                        .await
                    {
                        Ok(ApiJsonResult::Ok(c, body, _)) => {
                            append_captured_chunk(&mut raw_log, &body);
                            snapshot_metrics.pages_collected += 1;
                            context_opt = Some(c);
                        }
                        Ok(ApiJsonResult::NotFound) => {
                            snapshot_metrics.pages_collected += 1;
                        }
                        Ok(ApiJsonResult::Restricted(reason)) => {
                            partial_restricted = true;
                            let msg = format!("Mastodon status context restricted: {reason}");
                            snapshot_metrics.set_incomplete(&msg);
                            extra_notes.push(msg);
                        }
                        Err(err) if is_cancelled_err(&err, ctx.cancel.as_ref()) => return Err(err),
                        Err(err) => {
                            partial_unavailable = true;
                            let msg = format!("Partial Mastodon context failure: {err}");
                            snapshot_metrics.set_incomplete(&msg);
                            extra_notes.push(msg);
                        }
                    }
                }

                let evidence = self.build_captured_evidence(&raw_log)?;
                let confidence = ConfidenceAssessment::new(
                    ConfidenceLevel::High,
                    "Observed directly from official Mastodon REST API endpoints",
                )
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid confidence assessment",
                })?;

                let (root_post, mut media_refs) = self.convert_status_to_post(
                    ctx,
                    instance_host,
                    &status_dto,
                    &evidence,
                    &confidence,
                    eng_recs,
                )?;
                let source = root_post.source.clone();

                let mut posts = vec![root_post];
                let mut comments = Vec::new();
                if let Some(ref c_dto) = context_opt {
                    let (cmts, rec_c, dup_c, hit_cap, c_rest) = self.extract_context_comments(
                        ctx,
                        instance_host,
                        &status_dto,
                        c_dto,
                        &evidence,
                        &confidence,
                        self.bounds.max_context_comments,
                    )?;
                    snapshot_metrics.records_received += rec_c;
                    snapshot_metrics.records_accepted += cmts.len();
                    snapshot_metrics.duplicates_skipped += dup_c;
                    if c_rest {
                        partial_restricted = true;
                        snapshot_metrics
                            .set_incomplete("Excluded private/direct replies in Mastodon context");
                        extra_notes.push(
                            "Excluded non-public/restricted replies from Mastodon context"
                                .to_owned(),
                        );
                    }
                    if hit_cap {
                        let msg = format!(
                            "Reached configured Mastodon max_context_comments cap ({})",
                            self.bounds.max_context_comments
                        );
                        snapshot_metrics.set_incomplete(&msg);
                        extra_notes.push(msg);
                    }
                    comments = cmts;

                    // Preserve public ancestor posts safely for root chain provenance.
                    for anc in &c_dto.ancestors {
                        if is_public_or_unlisted_status(anc) && anc.id != status_dto.id {
                            if let Ok((anc_post, mut anc_media)) = self.convert_status_to_post(
                                ctx,
                                instance_host,
                                anc,
                                &evidence,
                                &confidence,
                                Vec::new(),
                            ) {
                                media_refs.append(&mut anc_media);
                                posts.push(anc_post);
                            }
                        }
                    }
                }

                let inv_id = InvestigationId::new(format!(
                    "masto-{}",
                    &evidence
                        .sha256()
                        .map(|s| &s.as_str()[..12])
                        .unwrap_or("snapshot")
                ))
                .map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: self.metadata.id.clone(),
                    reason: "invalid Mastodon snapshot investigation id",
                })?;
                let snapshot_id = format!(
                    "masto-snap-{}",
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
                    comments,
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
                        reason: "constructed Mastodon status snapshot failed validation",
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
                    notes: extra_notes,
                }))
            }
        }
    }

    fn compare_snapshots_for_mastodon(
        &self,
        ctx: &ConnectorExecutionContext,
        prior: &CollectionSnapshot,
        current: &CollectionSnapshot,
    ) -> ConnectorResult<(HistoricalActivity, Vec<ContentRevision>, Vec<String>)> {
        if prior.case_id != ctx.case_id || current.case_id != ctx.case_id {
            return Err(ConnectorError::ProviderRestricted {
                connector_id: self.metadata.id.clone(),
                reason: "Mastodon historical snapshot comparison violates case isolation boundary",
            });
        }
        if prior.collector_source.source_id() != &self.metadata.id
            || current.collector_source.source_id() != &self.metadata.id
        {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare Mastodon snapshots collected by a different connector",
            });
        }
        if prior.target_locator != current.target_locator {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "cannot compare snapshots collected for incompatible Mastodon targets",
            });
        }
        if current.collected_at < prior.collected_at {
            return Err(ConnectorError::InvalidInput {
                field: "comparison_snapshot",
                reason: "current snapshot collected_at precedes prior snapshot",
            });
        }

        let mut comparison_notes = Vec::new();
        if any_snapshot_incomplete(prior) || any_snapshot_incomplete(current) {
            comparison_notes.push(
                "One or both compared snapshots are incomplete/capped; absence does not indicate removal"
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
                let rev_id = format!("masto-rev-{}-{idx}", prior_post.post_id.len());
                match compare_post_revisions(prior_post, curr_post, rev_id, ctx.collected_at, true)
                    .map_err(|_| ConnectorError::InvalidInput {
                        field: "comparison_snapshot",
                        reason: "Mastodon comparison posts failed domain invariants",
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
                "Detected {newly_observed_count} newly observed Mastodon status(es)"
            ));
        }
        if !revisions.is_empty() {
            comparison_notes.push(format!(
                "Detected {} modified Mastodon status(es)",
                revisions.len()
            ));
        }
        if !missing_from_current.is_empty() {
            comparison_notes.push(format!(
                "{} previously observed Mastodon status(es) are no longer visible",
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
                        "{} previously captured Mastodon item(s) not visible in latest observation; absence does not prove permanent deletion",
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
            platform: "mastodon".to_owned(),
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
                reason: "Mastodon historical comparison failed domain validation",
            })?;

        Ok((hist, revisions, comparison_notes))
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
            "Mastodon instance API returned not found (does not prove non-existence or deletion)",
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
                "Mastodon public API returned NOT_FOUND; non-existence or deletion is NOT inferred."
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
            "Mastodon instance reported restricted, auth-required, private, or direct resource",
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
                    "Instance public preview may be disabled or status is non-public".to_owned(),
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
            notes: vec![format!("Mastodon access restricted: {reason}")],
        })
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
    notes: Vec<String>,
}

#[async_trait]
impl Connector for MastodonConnector {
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
        let api_reachability = if self.allowed_instances.is_empty() {
            "No Mastodon instance allowlist configured"
        } else {
            match status {
                ConnectorStatus::Active => {
                    "Configured Mastodon instance metadata endpoint reachable on last health check"
                }
                ConnectorStatus::Limited => {
                    "Configured Mastodon instance unverified, auth-gated, or rate-limited"
                }
                _ => "Configured Mastodon instance unreachable or unavailable",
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
                "Health check probes /api/v2/instance (or v1) on the primary allowlisted instance; federated endpoints vary in anonymous search/engagement availability",
        }
    }

    fn validate_config(&self) -> ConnectorResult<()> {
        self.bounds.validate(&self.metadata.id)?;
        for host in &self.allowed_instances {
            let _ = validate_federated_instance_host(&self.metadata.id, host)?;
        }
        if let Some(ref mock) = self.loopback_base_url {
            validate_loopback_mock_url(mock)?;
        }
        Ok(())
    }

    async fn health_check(&self) -> ConnectorResult<HealthCheckResult> {
        let checked_at = Timestamp::now_utc().map_err(|_| ConnectorError::ProviderUnavailable {
            connector_id: self.metadata.id.clone(),
            reason: "system clock unavailable",
        })?;

        let Some(probe_host) = self
            .default_instance
            .as_deref()
            .or_else(|| self.allowed_instances.iter().next().map(String::as_str))
        else {
            if let Ok(mut guard) = self.status.write() {
                *guard = ConnectorStatus::Unavailable;
            }
            return Ok(HealthCheckResult {
                connector_id: self.metadata.id.clone(),
                status: ConnectorStatus::Unavailable,
                detail: "No Mastodon instance allowlist configured (ANVIKSHA_MASTODON_ALLOWED_INSTANCES)".to_owned(),
                checked_at,
            });
        };

        let res_v2 = self
            .masto_get_path::<MastodonInstanceDto>(probe_host, "/api/v2/instance", &[], None)
            .await;
        let final_res = match res_v2 {
            Ok(ApiJsonResult::NotFound) => {
                self.masto_get_path::<MastodonInstanceDto>(
                    probe_host,
                    "/api/v1/instance",
                    &[],
                    None,
                )
                .await
            }
            other => other,
        };

        let (new_status, detail) = match final_res {
            Ok(ApiJsonResult::Ok(meta, _, _)) => {
                self.metrics.record_health_ok(checked_at);
                let _ = (meta.domain, meta.uri);
                (
                    ConnectorStatus::Active,
                    format!("Mastodon instance `{probe_host}` REST metadata reachable"),
                )
            }
            Ok(ApiJsonResult::Restricted(reason)) => (
                ConnectorStatus::Limited,
                format!("Mastodon instance `{probe_host}` restricted metadata: {reason}"),
            ),
            Ok(ApiJsonResult::NotFound) => (
                ConnectorStatus::Limited,
                format!("Mastodon instance `{probe_host}` did not expose /api/v2|v1/instance"),
            ),
            Err(ConnectorError::RateLimited { .. }) => (
                ConnectorStatus::Limited,
                format!("Mastodon instance `{probe_host}` rate-limited (HTTP 429)"),
            ),
            Err(_) => (
                ConnectorStatus::Unavailable,
                format!("Mastodon instance `{probe_host}` unreachable or blocked by policy"),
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
                reason: "Mastodon connector is currently unavailable",
            });
        }

        let target = self.resolve_target(input)?;
        self.metrics.record_attempt(ctx.collected_at);
        let mut raw_log = Vec::new();

        let (result, note) = match &target {
            MastodonTarget::Account {
                instance_host,
                username,
                display_url,
            } => {
                let source = self.build_source_ref(display_url)?;
                match self
                    .resolve_account(instance_host, username, &mut raw_log, ctx.cancel.as_ref())
                    .await?
                {
                    ApiJsonResult::NotFound => (
                        absent_result(
                            &self.metadata.id,
                            FindingType::Profile,
                            source,
                            ctx.collected_at,
                            format!("{username}@{instance_host}"),
                        )?,
                        "Mastodon account lookup returned NOT_FOUND.".to_owned(),
                    ),
                    ApiJsonResult::Restricted(reason) => (
                        restricted_result(
                            &self.metadata.id,
                            FindingType::Profile,
                            source,
                            ctx.collected_at,
                            reason,
                        )?,
                        format!("Mastodon account lookup restricted: {reason}"),
                    ),
                    ApiJsonResult::Ok(acc, _, _) => {
                        let canonical_url = clean_optional_https_url(acc.url.as_deref())
                            .unwrap_or_else(|| {
                                format!("https://{instance_host}/@{}", acc.username.trim())
                            });
                        let src = self.build_source_ref(&canonical_url)?;
                        let summary = profile_summary_from_dto(instance_host, &acc, &canonical_url);
                        let conf = ConfidenceAssessment::new(
                            ConfidenceLevel::High,
                            "Observed from official Mastodon REST API account endpoint",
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
                            format!("Queried allowlisted Mastodon instance `{instance_host}`."),
                        )
                    }
                }
            }
            MastodonTarget::Status {
                instance_host,
                status_id,
                display_url,
                ..
            } => {
                let source = self.build_source_ref(display_url)?;
                let st_path = format!("/api/v1/statuses/{status_id}");
                match self
                    .masto_get_path::<MastodonStatusDto>(
                        instance_host,
                        &st_path,
                        &[],
                        ctx.cancel.as_ref(),
                    )
                    .await?
                {
                    ApiJsonResult::NotFound => (
                        absent_result(
                            &self.metadata.id,
                            FindingType::Post,
                            source,
                            ctx.collected_at,
                            format!("{status_id}@{instance_host}"),
                        )?,
                        "Mastodon status lookup returned NOT_FOUND.".to_owned(),
                    ),
                    ApiJsonResult::Restricted(reason) => (
                        restricted_result(
                            &self.metadata.id,
                            FindingType::Post,
                            source,
                            ctx.collected_at,
                            reason,
                        )?,
                        format!("Mastodon status lookup restricted: {reason}"),
                    ),
                    ApiJsonResult::Ok(st_dto, body, _) => {
                        if !is_public_or_unlisted_status(&st_dto) {
                            (
                                restricted_result(
                                    &self.metadata.id,
                                    FindingType::Post,
                                    source,
                                    ctx.collected_at,
                                    "Mastodon status visibility is private or direct",
                                )?,
                                "Excluded private/direct Mastodon status.".to_owned(),
                            )
                        } else {
                            append_captured_chunk(&mut raw_log, &body);
                            let evidence = self.build_captured_evidence(&raw_log)?;
                            let conf = ConfidenceAssessment::new(
                                ConfidenceLevel::High,
                                "Observed from official Mastodon /api/v1/statuses/:id",
                            )
                            .map_err(|_| {
                                ConnectorError::InvalidConfiguration {
                                    connector_id: self.metadata.id.clone(),
                                    reason: "invalid confidence",
                                }
                            })?;
                            let (post, _) = self.convert_status_to_post(
                                ctx,
                                instance_host,
                                &st_dto,
                                &evidence,
                                &conf,
                                Vec::new(),
                            )?;
                            let summary = PostSummary {
                                post_url: post.post_url.clone(),
                                author_handle: post.author.handle().map(ToOwned::to_owned),
                                published_at: post.published_at.clone(),
                                content_excerpt: post.content_text.clone(),
                                likes_count: post.engagement.as_ref().and_then(|e| e.likes_count),
                                comments_count: post
                                    .engagement
                                    .as_ref()
                                    .and_then(|e| e.replies_count),
                                comments: Vec::new(),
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
                                format!("Queried public Mastodon status on `{instance_host}`."),
                            )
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
impl DeepSearchConnector for MastodonConnector {
    fn deep_capabilities(&self) -> &[DeepSearchCapabilityDescriptor] {
        &MASTODON_DEEP_CAPABILITIES
    }

    fn accepts_target(&self, input: &SearchInput) -> bool {
        self.accepts_search_input(input)
    }

    async fn collect_deep(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
    ) -> ConnectorResult<DeepSearchOutcome> {
        validate_deep_connector_query(self, query)?;

        let target = self.resolve_target(&query.target)?;
        self.metrics.record_attempt(ctx.collected_at);
        let target_display = match &target {
            MastodonTarget::Account { display_url, .. }
            | MastodonTarget::Status { display_url, .. } => display_url.as_str(),
        };

        if query.capability == DeepSearchCapabilityKind::ContentRevisionComparison {
            let prior = query
                .prior_snapshot
                .as_ref()
                .ok_or(ConnectorError::InvalidInput {
                    field: "prior_snapshot",
                    reason: "Mastodon ContentRevisionComparison requires an earlier captured prior_snapshot",
                })?;
            if prior.case_id != ctx.case_id {
                return Err(ConnectorError::ProviderRestricted {
                    connector_id: self.metadata.id.clone(),
                    reason: "prior_snapshot belongs to a different case boundary",
                });
            }
            if let Some(ref supplied_curr) = query.comparison_snapshot {
                let (hist, _revs, mut cmp_notes) =
                    self.compare_snapshots_for_mastodon(ctx, prior, supplied_curr)?;
                if any_snapshot_incomplete(prior) || any_snapshot_incomplete(supplied_curr) {
                    self.metrics
                        .partial_collection_total
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.record_success(ctx.collected_at);
                }
                cmp_notes.push(
                    "Completed deterministic revision comparison between Mastodon snapshots without inferring deletion."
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
                        "Previously observed Mastodon content returned not found; unconfirmed absence",
                    )
                    .map_err(|_| ConnectorError::InvalidConfiguration {
                        connector_id: self.metadata.id.clone(),
                        reason: "invalid confidence",
                    })?;
                    let no_payload_ev = self.build_no_payload_evidence(
                        "Subsequent Mastodon lookup returned NOT_FOUND; absence does not confirm deletion",
                    )?;
                    let hist = HistoricalActivity {
                        case_id: ctx.case_id.clone(),
                        subject_id: prior.snapshot_id.clone(),
                        platform: "mastodon".to_owned(),
                        account: prior.posts.first().map(|p| p.author.clone()),
                        integrity_state: HistoricalIntegrityState::NoLongerVisible {
                            last_observed_at: prior.collected_at,
                            first_detected_missing_at: Some(ctx.collected_at),
                            explanation: "Mastodon REST API returned NOT_FOUND; cannot confirm permanent deletion without an authoritative record".to_owned(),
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
                            reason: "NoLongerVisible historical activity failed validation",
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
                            "Recorded NoLongerVisible cleanly; missing content is never promoted to ConfirmedDeleted.".to_owned(),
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

                let historical_activity =
                    if query.capability == DeepSearchCapabilityKind::ContentRevisionComparison {
                        if let Some(ref prior) = query.prior_snapshot {
                            let (hist, revisions, mut cmp_notes) =
                                self.compare_snapshots_for_mastodon(ctx, prior, &data.snapshot)?;
                            data.notes.append(&mut cmp_notes);
                            data.snapshot.revisions = revisions;
                            data.snapshot.historical_records.push(hist.clone());
                            Some(hist)
                        } else {
                            None
                        }
                    } else if query.capability == DeepSearchCapabilityKind::HistoricalSnapshots {
                        let (first_obs, integrity_state) =
                            if let Some(ref prior) = query.prior_snapshot {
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
                            platform: "mastodon".to_owned(),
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
                                reason: "Mastodon historical snapshot metadata failed validation",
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

                if data.partial_restricted {
                    results.push(restricted_result(
                        &self.metadata.id,
                        FindingType::HistoricalSnapshot,
                        data.source.clone(),
                        ctx.collected_at,
                        "One or more Mastodon sub-queries or items were restricted/non-public",
                    )?);
                }
                if data.partial_unavailable {
                    let unavail_conf = ConfidenceAssessment::new(
                        ConfidenceLevel::Medium,
                        "Partial Mastodon sub-request failed; affected metrics/items remain uncollected",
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
                            reason: "Partial Mastodon REST failure occurred while fetching engagement or thread context".to_owned(),
                        },
                    });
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

/// Validates syntactic compatibility of a [`SearchInput`] with Mastodon profile/status URLs or bare local handles.
///
/// Rejects arbitrary IP literals, insecure schemes, embedded credentials, internal `.local`/`.internal`
/// suffixes, and non-Mastodon paths. Runtime execution additionally checks instance allowlisting.
pub fn is_valid_mastodon_search_input(input: &SearchInput) -> bool {
    let Ok(cid) = SourceId::new(MASTODON_CONNECTOR_ID) else {
        return false;
    };
    match input {
        SearchInput::Username { raw, .. } => validate_mastodon_username(raw).is_ok(),
        SearchInput::ProfileUrl(raw_url) => {
            let Ok(parsed) = parse_strict_https_target_url(&cid, "profile_url", raw_url) else {
                return false;
            };
            let host = parsed.host_str().unwrap_or_default();
            if host == "bsky.app" || host == "www.bsky.app" || host == "github.com" {
                return false;
            }
            let segs: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|p| !p.is_empty()).collect())
                .unwrap_or_default();
            if segs.len() == 1 && segs[0].starts_with('@') {
                validate_mastodon_username(segs[0].trim_start_matches('@')).is_ok()
            } else if segs.len() == 2 && segs[0] == "users" {
                validate_mastodon_username(segs[1]).is_ok()
            } else {
                false
            }
        }
        SearchInput::PostUrl(raw_url) => {
            let Ok(parsed) = parse_strict_https_target_url(&cid, "post_url", raw_url) else {
                return false;
            };
            let host = parsed.host_str().unwrap_or_default();
            if host == "bsky.app" || host == "www.bsky.app" || host == "github.com" {
                return false;
            }
            let segs: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|p| !p.is_empty()).collect())
                .unwrap_or_default();
            if segs.len() == 2 && segs[0].starts_with('@') {
                validate_mastodon_username(segs[0].trim_start_matches('@')).is_ok()
                    && validate_mastodon_status_id(segs[1]).is_ok()
            } else if segs.len() == 4 && segs[0] == "users" && segs[2] == "statuses" {
                validate_mastodon_username(segs[1]).is_ok()
                    && validate_mastodon_status_id(segs[3]).is_ok()
            } else {
                false
            }
        }
        _ => false,
    }
}

fn validate_federated_instance_host(id: &SourceId, raw: &str) -> ConnectorResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.ends_with('.')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason:
                "Mastodon instance host must be a clean DNS domain without scheme, port, or path",
        });
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "Mastodon instance cannot be a raw IP address literal",
        });
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".arpa")
    {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "Mastodon instance cannot target loopback, internal, or reserved domains",
        });
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2
        || !labels.iter().all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: id.clone(),
            reason: "Mastodon instance host contains invalid DNS labels",
        });
    }
    Ok(trimmed)
}

fn parse_strict_https_target_url(
    id: &SourceId,
    field: &'static str,
    raw_url: &str,
) -> ConnectorResult<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw_url.trim()).map_err(|_| ConnectorError::InvalidInput {
        field,
        reason: "Mastodon target URL is malformed",
    })?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::InvalidInput {
            field,
            reason: "Mastodon target URL must use https:// without embedded credentials",
        });
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return Err(ConnectorError::InvalidInput {
            field,
            reason: "Mastodon target URL must not use non-standard ports",
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::InvalidInput {
            field,
            reason: "Mastodon target URL must not include query parameters or fragments",
        });
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let _ = validate_federated_instance_host(id, &host)?;
    Ok(parsed)
}

fn validate_loopback_mock_url(base: &str) -> ConnectorResult<()> {
    let cid = SourceId::new(MASTODON_CONNECTOR_ID).map_err(|_| ConnectorError::InvalidInput {
        field: "source_id",
        reason: "invalid mastodon connector id",
    })?;
    let parsed = reqwest::Url::parse(base).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: cid.clone(),
        reason: "invalid loopback mock URL for Mastodon test instance",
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

fn validate_mastodon_username(raw: &str) -> ConnectorResult<String> {
    let trimmed = raw.trim().trim_start_matches('@');
    if trimmed.is_empty()
        || trimmed.len() > 30
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ConnectorError::InvalidInput {
            field: "username",
            reason: "Mastodon account username must be 1..=30 alphanumeric or '_' characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_mastodon_status_id(raw: &str) -> ConnectorResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ConnectorError::InvalidInput {
            field: "status_id",
            reason: "Mastodon status ID must be 1..=64 safe alphanumeric characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn is_public_or_unlisted_status(st: &MastodonStatusDto) -> bool {
    let cur = unwrap_public_reblog_check(st);
    matches!(
        cur.visibility.as_deref().map(str::trim),
        Some("public" | "unlisted")
    )
}

fn unwrap_public_reblog(st: &MastodonStatusDto) -> &MastodonStatusDto {
    match st.reblog {
        Some(ref inner) => inner,
        None => st,
    }
}

fn unwrap_public_reblog_check(st: &MastodonStatusDto) -> &MastodonStatusDto {
    if !matches!(
        st.visibility.as_deref().map(str::trim),
        Some("public" | "unlisted")
    ) {
        return st;
    }
    match st.reblog {
        Some(ref inner) => inner,
        None => st,
    }
}

fn build_platform_account(
    connector_id: &SourceId,
    instance_host: &str,
    acc: &MastodonAccountDto,
) -> ConnectorResult<PlatformAccountRef> {
    let clean_id = acc.id.trim();
    if clean_id.is_empty() || clean_id.len() > 64 {
        return Err(ConnectorError::ProviderUnavailable {
            connector_id: connector_id.clone(),
            reason: "Mastodon account object lacked valid ID",
        });
    }
    let clean_acct = if acc.acct.trim().contains('@') {
        acc.acct.trim().to_ascii_lowercase()
    } else {
        format!("{}@{instance_host}", acc.username.trim())
    };
    let profile_url = clean_optional_https_url(acc.url.as_deref())
        .or_else(|| Some(format!("https://{instance_host}/@{}", acc.username.trim())))
        .and_then(|u| SourceLocator::url(u).ok());
    PlatformAccountRef::try_new("mastodon", Some(clean_id), Some(&clean_acct), profile_url).map_err(
        |_| ConnectorError::ProviderUnavailable {
            connector_id: connector_id.clone(),
            reason: "Mastodon actor failed PlatformAccountRef invariants",
        },
    )
}

fn profile_summary_from_dto(
    instance_host: &str,
    acc: &MastodonAccountDto,
    canonical_url: &str,
) -> ProfileSummary {
    let handle = if acc.acct.trim().contains('@') {
        acc.acct.trim().to_ascii_lowercase()
    } else {
        format!("{}@{instance_host}", acc.username.trim())
    };
    let mut bio_parts = Vec::new();
    if let Some(ref raw_note) = acc.note {
        let stripped = strip_mastodon_html(raw_note);
        if !stripped.is_empty() {
            bio_parts.push(stripped);
        }
    }
    let _ = (acc.locked, acc.bot);
    ProfileSummary {
        display_name: acc
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        handle: Some(handle),
        profile_url: SourceLocator::url(canonical_url).ok(),
        account_id: Some(acc.id.trim().to_owned()),
        bio: (!bio_parts.is_empty()).then(|| bio_parts.join(" ")),
        followers_count: acc.followers_count,
        following_count: acc.following_count,
        public_items_count: acc.statuses_count,
        account_created_at: parse_mastodon_timestamp(acc.created_at.as_deref()),
    }
}

fn extract_profile_media_refs(
    case_id: &CaseId,
    instance_host: &str,
    acc: &MastodonAccountDto,
    observed_at: Timestamp,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
) -> Vec<PublicMediaReference> {
    let mut out = Vec::new();
    let ts_unavail = SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource);
    for (kind, raw_url) in [
        ("avatar", acc.avatar.as_deref()),
        ("header", acc.header.as_deref()),
    ] {
        if let Some(url_str) = clean_optional_https_url(raw_url) {
            // Skip default Mastodon missing-avatar placeholders only cleanly if valid HTTPS URL; preserve all real HTTPS refs.
            if let Ok(loc) = SourceLocator::url(&url_str) {
                let r = PublicMediaReference {
                    case_id: case_id.clone(),
                    media_id: Some(format!("mastodon:{instance_host}:{}:{kind}", acc.id.trim())),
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
fn extract_status_media_refs(
    case_id: &CaseId,
    instance_host: &str,
    status_id: &str,
    attachments: &[MastodonMediaAttachmentDto],
    observed_at: Timestamp,
    post_ts: &SourceTimestamp,
    source: &SourceReference,
    confidence: &ConfidenceAssessment,
) -> Vec<PublicMediaReference> {
    let mut out = Vec::new();
    for (idx, att) in attachments.iter().enumerate() {
        let Some(url_str) =
            clean_optional_https_url(att.url.as_deref().or(att.preview_url.as_deref()))
        else {
            continue;
        };
        let Ok(loc) = SourceLocator::url(&url_str) else {
            continue;
        };
        let media_type = match att.media_type.as_deref().map(str::trim) {
            Some("video" | "gifv") => MediaKind::Video,
            Some("audio") => MediaKind::Audio,
            _ => MediaKind::Image,
        };
        let media_id = att
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| format!("mastodon:{instance_host}:{status_id}:att:{id}"))
            .unwrap_or_else(|| format!("mastodon:{instance_host}:{status_id}:att:{idx}"));
        let alt_text = att
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let r = PublicMediaReference {
            case_id: case_id.clone(),
            media_id: Some(media_id),
            media_url: Some(loc),
            media_type,
            mime_type: None,
            download_permitted_by_source: false,
            downloaded_evidence: None,
            alt_text,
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
    out
}

/// Decodes basic HTML paragraphs/breaks into normalized plain text without executing scripts.
fn strip_mastodon_html(raw: &str) -> String {
    let mut spaced = raw
        .replace("<br>", "\n")
        .replace("<br/>", "\n")
        .replace("<br />", "\n")
        .replace("</p><p>", "\n\n");
    if let Some(stripped) = spaced.strip_prefix("<p>") {
        spaced = stripped.to_owned();
    }
    if let Some(stripped) = spaced.strip_suffix("</p>") {
        spaced = stripped.to_owned();
    }
    let mut out = String::with_capacity(spaced.len());
    let mut in_tag = false;
    for ch in spaced.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .trim()
        .to_owned()
}

fn clean_optional_https_url(raw: Option<&str>) -> Option<String> {
    let s = raw.map(str::trim).filter(|u| !u.is_empty())?;
    let parsed = reqwest::Url::parse(s).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed.to_string())
}

fn parse_mastodon_timestamp(raw_opt: Option<&str>) -> SourceTimestamp {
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

fn absent_result(
    connector_id: &SourceId,
    finding_type: FindingType,
    source: SourceReference,
    collected_at: Timestamp,
    query_target: String,
) -> ConnectorResult<NormalizedResult> {
    let confidence = ConfidenceAssessment::new(
        ConfidenceLevel::High,
        "Mastodon instance API returned NOT_FOUND (does not prove absence or permanent deletion)",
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
        "Mastodon instance reported restricted, auth-required, private, or direct status",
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
