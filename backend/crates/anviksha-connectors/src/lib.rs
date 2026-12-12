//! # `anviksha-connectors` — Modular OSINT & Authorized Source Connector Framework
//!
//! Provides a unified, provenance-preserving, rate-limited connector interface for
//! **ANVIKSHA (अन्वीक्षा)**:
//!
//! - **Connector Abstraction ([`traits`]) & Status ([`status`]):** `ACTIVE`, `LIMITED`,
//!   `API_REQUIRED`, `EVIDENCE_IMPORT`, `UNAVAILABLE`.
//! - **Validated Inputs ([`input`]):** `Username`, `Email`, `PhoneNumber`, `ProfileUrl`,
//!   `PostUrl`, `Domain`, `IpAddress`, `EvidenceReference`, and `CveId` with PII redaction
//!   in `Debug`.
//! - **Normalized Results ([`result`]):** Preserves original timestamps, timezones,
//!   `PublicOsint` vs. `AuthorizedPrivate` classification, and `NOT_FOUND` / `RESTRICTED` /
//!   `UNAVAILABLE` distinctions without inventing missing fields.
//! - **Reliability ([`reliability`]):** Shared timeouts, per-connector pacing, bounded
//!   retries on idempotent GETs, `429` handling, and cancellation.
//! - **Initial Connectors ([`providers`]):** `EvidenceImportConnector`, `GitHubConnector`,
//!   `NvdConnector`, and `PublicJsonApiConnector`.

pub mod deep_search;
pub mod error;
pub mod input;
pub mod providers;
pub mod registry;
pub mod reliability;
pub mod result;
pub mod status;
pub mod traits;

pub use deep_search::{
    validate_deep_connector_query, DeepCollectionQuery, DeepSearchCapabilityDescriptor,
    DeepSearchCapabilityKind, DeepSearchConnector, DeepSearchOutcome, ALL_DEEP_SEARCH_CAPABILITIES,
};
pub use error::{ConnectorError, ConnectorResult};
pub use input::{SearchInput, SearchInputKind};
pub use providers::{
    is_valid_atproto_did, is_valid_atproto_handle, is_valid_bluesky_search_input,
    is_valid_mastodon_search_input, is_valid_reddit_search_input, BlueskyCollectionBounds,
    BlueskyConnector, EvidenceImportConnector, GitHubConnector, MastodonCollectionBounds,
    MastodonConnector, NvdConnector, PublicApiConfig, PublicJsonApiConnector,
    RedditCollectionBounds, RedditConnector, BLUESKY_ALLOWED_API_HOSTS, BLUESKY_CONNECTOR_ID,
    DEFAULT_BLUESKY_PUBLIC_API_BASE, DEFAULT_GITHUB_API_BASE, DEFAULT_NVD_API_BASE,
    DEFAULT_REDDIT_API_BASE, DEFAULT_REDDIT_AUTH_URL, MASTODON_CONNECTOR_ID, REDDIT_CONNECTOR_ID,
};
pub use registry::{ConnectorListing, ConnectorRegistry, DeepConnectorListing};
pub use reliability::{
    ExtendedHttpOutcome, HttpOutcome, HttpOutcomeWithHeaders, HttpRequestConfig,
    HttpSuccessHeaders, RateLimitPolicy, ResilientHttpClient, RetryPolicy,
};
pub use result::{
    CommentSummary, ConnectorSearchOutcome, InfrastructureSummary, NormalizedPayload,
    NormalizedResult, PostSummary, ProfileSummary,
};
pub use status::{
    ConnectorCapability, ConnectorDiagnostics, ConnectorMetadata, ConnectorStatus,
    HealthCheckResult,
};
pub use traits::{
    authorize_connector_configuration, authorize_connector_execution, Connector,
    ConnectorExecutionContext,
};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-connectors`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_evidence::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-connectors",
        purpose:
            "Modular OSINT connector trait, registry, rate/retry engine, and initial providers",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use anviksha_config::{
        AppEnvironment, DatabaseBackend, DatabaseConfig, EvidenceStorageConfig, SecretString,
    };
    use anviksha_core::{
        CaseId, CaseIdentity, CaseStatus, DataOrigin, EvidenceId, FindingStatus, InvestigatorId,
        InvestigatorIdentity, InvestigatorRole, SeverityLevel, SourceId, SourceLocator,
        SourceTimestamp, Timestamp, TimezoneInfo,
    };
    use anviksha_evidence::{
        CollectionMethod, CustodyEventId, CustodyLedger, EmptyPayloadPolicy, EvidenceIngestionSpec,
        EvidenceSourceOrigin, EvidenceVault, OriginalFilename,
    };
    use anviksha_security::{
        AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
    };
    use anviksha_storage::{
        CaseRepository, DatabasePool, InvestigatorRepository, StoragePoolConfig,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    static NEXT_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct MockResponse {
        status_line: &'static str,
        extra_headers: Vec<(&'static str, &'static str)>,
        body: String,
        delay: Duration,
    }

    async fn spawn_mock_http<F>(handler: F) -> (String, Arc<AtomicUsize>)
    where
        F: Fn(usize, String) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let count = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let resp = h(count, req);
                    if !resp.delay.is_zero() {
                        tokio::time::sleep(resp.delay).await;
                    }
                    let mut headers_txt = String::new();
                    for (k, v) in &resp.extra_headers {
                        headers_txt.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let raw = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}",
                        resp.status_line,
                        resp.body.len(),
                        headers_txt,
                        resp.body
                    );
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (format!("http://{addr}"), hits)
    }

    fn fast_http_config(timeout_ms: u64, max_retries: u32) -> HttpRequestConfig {
        HttpRequestConfig {
            timeout: Duration::from_millis(timeout_ms),
            retry: RetryPolicy {
                max_retries,
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(100),
                respect_retry_after: true,
            },
            rate_limit: RateLimitPolicy {
                min_interval: Duration::ZERO,
            },
            max_response_bytes: 1024 * 1024,
            user_agent: "anviksha-test/0.1".to_owned(),
        }
    }

    fn ts(iso: &str) -> Timestamp {
        Timestamp::parse_utc_rfc3339(iso).expect("valid timestamp")
    }

    fn exec_ctx(case_id: &str) -> ConnectorExecutionContext {
        ConnectorExecutionContext {
            case_id: CaseId::new(case_id).expect("case id"),
            investigator_id: InvestigatorId::new("inv-1").expect("inv id"),
            collected_at: ts("2026-12-11T12:00:00Z"),
            request_origin: RequestOrigin::Cli,
            cancel: None,
        }
    }

    struct TempDirGuard {
        root: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = NEXT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "anviksha_conn_test_{}_{}_{}",
                std::process::id(),
                seq,
                label
            ));
            fs::create_dir_all(&root).expect("create temp dir");
            Self { root }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fn unlock(dir: &std::path::Path) {
                    if let Ok(rd) = fs::read_dir(dir) {
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                                unlock(&p);
                            } else {
                                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
                            }
                        }
                    }
                }
                unlock(&self.root);
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[tokio::test]
    async fn connector_registration_succeeds_and_rejects_duplicates() {
        let gh = Arc::new(
            GitHubConnector::new(
                DEFAULT_GITHUB_API_BASE,
                fast_http_config(1000, 0),
                None,
                None,
            )
            .expect("github connector"),
        );
        let nvd = Arc::new(
            NvdConnector::new(
                DEFAULT_NVD_API_BASE,
                fast_http_config(1000, 0),
                None,
                None,
                false,
            )
            .expect("nvd connector"),
        );

        let mut registry = ConnectorRegistry::new();
        registry.register(gh.clone()).expect("register github");
        registry.register(nvd).expect("register nvd");
        assert_eq!(registry.list().len(), 2);

        let dup_err = registry
            .register(gh)
            .expect_err("duplicate registration must fail");
        assert!(matches!(dup_err, ConnectorError::DuplicateConnector { .. }));
    }

    #[tokio::test]
    async fn capability_matching_and_unsupported_input_rejection() {
        let gh = Arc::new(
            GitHubConnector::new(
                DEFAULT_GITHUB_API_BASE,
                fast_http_config(1000, 0),
                None,
                None,
            )
            .expect("github"),
        );
        let nvd = Arc::new(
            NvdConnector::new(
                DEFAULT_NVD_API_BASE,
                fast_http_config(1000, 0),
                None,
                None,
                false,
            )
            .expect("nvd"),
        );

        let mut registry = ConnectorRegistry::new();
        registry.register(gh.clone()).expect("reg gh");
        registry.register(nvd.clone()).expect("reg nvd");

        let user_input = SearchInput::username("octocat").expect("username");
        let matched_user = registry.compatible_for(&user_input);
        assert_eq!(matched_user.len(), 1);
        assert_eq!(matched_user[0].metadata().id.as_str(), "github-public");

        let cve_input = SearchInput::cve_id("CVE-2024-3094").expect("cve");
        let matched_cve = registry.compatible_for(&cve_input);
        assert_eq!(matched_cve.len(), 1);
        assert_eq!(matched_cve[0].metadata().id.as_str(), "nvd-cve");

        // Direct execution with wrong input type is rejected
        let ctx = exec_ctx("case-1");
        assert!(matches!(
            gh.search(&ctx, &cve_input).await,
            Err(ConnectorError::UnsupportedInput {
                input_kind: SearchInputKind::CveId,
                ..
            })
        ));
        assert!(matches!(
            nvd.search(&ctx, &user_input).await,
            Err(ConnectorError::UnsupportedInput {
                input_kind: SearchInputKind::Username,
                ..
            })
        ));

        // Cross-type input confusion prevented by SearchInput validation
        assert!(SearchInput::username("alice@example.com").is_err());
        assert!(SearchInput::username("https://github.com/alice").is_err());
        assert!(SearchInput::domain("127.0.0.1").is_err());
    }

    #[tokio::test]
    async fn missing_api_credentials_produce_api_required_status() {
        let nvd = NvdConnector::new(
            DEFAULT_NVD_API_BASE,
            fast_http_config(1000, 0),
            None,
            None,
            true,
        )
        .expect("nvd");
        assert_eq!(nvd.status(), ConnectorStatus::ApiRequired);
        assert!(matches!(
            nvd.validate_config(),
            Err(ConnectorError::MissingCredential { .. })
        ));

        let ctx = exec_ctx("case-1");
        let err = nvd
            .search(&ctx, &SearchInput::cve_id("CVE-2024-3094").expect("cve"))
            .await
            .expect_err("API_REQUIRED connector must refuse search");
        assert!(matches!(err, ConnectorError::MissingCredential { .. }));

        // Generic PublicJsonApiConnector with required key also produces API_REQUIRED
        let generic = PublicJsonApiConnector::new(
            PublicApiConfig {
                id: SourceId::new("shodan-custom").expect("id"),
                name: "Key-Gated API",
                description: "Test key-gated endpoint",
                provider_id: "shodan",
                base_url: "https://api.example.org".to_owned(),
                query_path_prefix: "host/".to_owned(),
                supported_input: SearchInputKind::IpAddress,
                data_origin: DataOrigin::AuthorizedApi,
                api_key_header: Some("X-API-Key"),
                requires_api_key: true,
            },
            fast_http_config(1000, 0),
            None,
            None,
        )
        .expect("generic");
        assert_eq!(generic.status(), ConnectorStatus::ApiRequired);
    }

    #[tokio::test]
    async fn invalid_credentials_are_handled_safely_without_leaking_tokens() {
        let secret_token = "ghp_ultra_secret_invalid_token_8899";
        let (base_url, _) = spawn_mock_http(|_, _| MockResponse {
            status_line: "401 Unauthorized",
            extra_headers: Vec::new(),
            body: r#"{"message":"Bad credentials"}"#.to_owned(),
            delay: Duration::ZERO,
        })
        .await;

        let gh = GitHubConnector::new(
            &base_url,
            fast_http_config(1000, 0),
            None,
            Some(SecretString::new(secret_token).expect("secret")),
        )
        .expect("gh");

        // Before health check, status is never prematurely ACTIVE
        assert_eq!(gh.status(), ConnectorStatus::Limited);

        let outcome = gh
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("octocat").expect("u"),
            )
            .await
            .expect("401 produces structured Restricted result");
        assert_eq!(outcome.results[0].status, FindingStatus::Restricted);

        let health = gh.health_check().await.expect("health check completes");
        assert_eq!(health.status, ConnectorStatus::Unavailable);

        let serialized = format!("{outcome:?} | {health:?}");
        assert!(!serialized.contains(secret_token));
    }

    #[tokio::test]
    async fn mock_github_responses_normalize_and_preserve_missing_fields() {
        let (base_url, _) = spawn_mock_http(|_, req| {
            if req.starts_with("GET /rate_limit ") {
                MockResponse {
                    status_line: "200 OK",
                    extra_headers: Vec::new(),
                    body: r#"{"resources":{}}"#.to_owned(),
                    delay: Duration::ZERO,
                }
            } else if req.starts_with("GET /users/octocat ") {
                MockResponse {
                    status_line: "200 OK",
                    extra_headers: Vec::new(),
                    body: r#"{
                        "login": "octocat",
                        "id": 583231,
                        "name": "The Octocat",
                        "html_url": "https://github.com/octocat",
                        "bio": null,
                        "followers": 1000,
                        "following": 9,
                        "public_repos": 8,
                        "created_at": "2011-01-25T18:44:36Z"
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                }
            } else if req.starts_with("GET /users/sparse ") {
                MockResponse {
                    status_line: "200 OK",
                    extra_headers: Vec::new(),
                    body: r#"{"login": "sparse"}"#.to_owned(),
                    delay: Duration::ZERO,
                }
            } else {
                MockResponse {
                    status_line: "404 Not Found",
                    extra_headers: Vec::new(),
                    body: r#"{"message":"Not Found"}"#.to_owned(),
                    delay: Duration::ZERO,
                }
            }
        })
        .await;

        let gh = GitHubConnector::new(
            &base_url,
            fast_http_config(1000, 0),
            None,
            Some(SecretString::new("ghp_test_token").expect("tok")),
        )
        .expect("gh");

        let health = gh.health_check().await.expect("health ok");
        assert_eq!(health.status, ConnectorStatus::Active);

        // Full profile via ProfileUrl
        let res = gh
            .search(
                &exec_ctx("case-1"),
                &SearchInput::profile_url("https://github.com/octocat").expect("url"),
            )
            .await
            .expect("search ok");
        assert_eq!(res.results[0].status, FindingStatus::Observed);
        match &res.results[0].payload {
            NormalizedPayload::Profile(p) => {
                assert_eq!(p.handle.as_deref(), Some("octocat"));
                assert_eq!(p.display_name.as_deref(), Some("The Octocat"));
                assert_eq!(p.followers_count, Some(1000));
                assert_eq!(p.bio, None);
                assert!(matches!(
                    p.account_created_at,
                    SourceTimestamp::Available {
                        timezone: TimezoneInfo::Utc,
                        ..
                    }
                ));
            }
            other => panic!("expected Profile payload, got {other:?}"),
        }

        // Sparse response must NOT fabricate missing counts or timestamps
        let sparse = gh
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("sparse").expect("u"),
            )
            .await
            .expect("sparse ok");
        match &sparse.results[0].payload {
            NormalizedPayload::Profile(p) => {
                assert_eq!(p.followers_count, None);
                assert_eq!(p.public_items_count, None);
                assert!(matches!(
                    p.account_created_at,
                    SourceTimestamp::Unavailable { .. }
                ));
            }
            other => panic!("expected Profile payload, got {other:?}"),
        }

        // 404 maps cleanly to NOT_FOUND
        let absent = gh
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("missinguser").expect("u"),
            )
            .await
            .expect("404 ok");
        assert_eq!(absent.results[0].status, FindingStatus::NotFound);
        assert!(!absent.results[0].status.proves_non_existence());
    }

    #[tokio::test]
    async fn mock_nvd_responses_normalize_and_preserve_missing_cvss() {
        let (base_url, _) = spawn_mock_http(|_, req| {
            if req.contains("CVE-2024-3094") {
                MockResponse {
                    status_line: "200 OK",
                    extra_headers: Vec::new(),
                    body: r#"{
                        "vulnerabilities": [{
                            "cve": {
                                "id": "CVE-2024-3094",
                                "published": "2024-03-29T17:15:22.123",
                                "lastModified": "2024-04-03T11:20:00.000Z",
                                "descriptions": [{"lang": "en", "value": "Malicious code in xz-utils."}],
                                "metrics": {
                                    "cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]
                                },
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"}]
                            }
                        }]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                }
            } else {
                MockResponse {
                    status_line: "200 OK",
                    extra_headers: Vec::new(),
                    body: r#"{
                        "vulnerabilities": [{
                            "cve": {
                                "id": "CVE-2026-0001",
                                "descriptions": [{"lang": "en", "value": "Awaiting CVSS scoring."}]
                            }
                        }]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                }
            }
        })
        .await;

        let nvd = NvdConnector::new(&base_url, fast_http_config(1000, 0), None, None, false)
            .expect("nvd");

        let out = nvd
            .search(
                &exec_ctx("case-1"),
                &SearchInput::cve_id("CVE-2024-3094").expect("cve"),
            )
            .await
            .expect("nvd search ok");
        assert_eq!(out.results[0].status, FindingStatus::Verified);
        assert_eq!(out.results[0].severity, SeverityLevel::Critical);
        match &out.results[0].payload {
            NormalizedPayload::Infrastructure(infra) => {
                assert_eq!(infra.cve_id.as_deref(), Some("CVE-2024-3094"));
                assert_eq!(infra.cvss_base_score_tenths, Some(100));
                assert!(matches!(
                    infra.published_at,
                    SourceTimestamp::Available {
                        timezone: TimezoneInfo::Utc,
                        ..
                    }
                ));
            }
            other => panic!("expected Infrastructure, got {other:?}"),
        }

        // Missing CVSS and timestamps remain Unknown/None/Unavailable
        let partial = nvd
            .search(
                &exec_ctx("case-1"),
                &SearchInput::cve_id("CVE-2026-0001").expect("cve"),
            )
            .await
            .expect("partial nvd search ok");
        assert_eq!(partial.results[0].severity, SeverityLevel::Unknown);
        match &partial.results[0].payload {
            NormalizedPayload::Infrastructure(infra) => {
                assert_eq!(infra.cvss_base_score_tenths, None);
                assert!(matches!(
                    infra.published_at,
                    SourceTimestamp::Unavailable { .. }
                ));
            }
            other => panic!("expected Infrastructure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn provider_rate_limits_and_retry_limits_are_respected() {
        // 429 with Retry-After exceeding max_backoff -> immediate RateLimited without bypassing
        let (rl_url, rl_hits) = spawn_mock_http(|_, _| MockResponse {
            status_line: "429 Too Many Requests",
            extra_headers: vec![("Retry-After", "60")],
            body: r#"{"message":"rate limit"}"#.to_owned(),
            delay: Duration::ZERO,
        })
        .await;

        let gh_rl =
            GitHubConnector::new(&rl_url, fast_http_config(1000, 2), None, None).expect("gh");
        let rl_err = gh_rl
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("octocat").expect("u"),
            )
            .await
            .expect_err("429 must return RateLimited");
        assert!(matches!(
            rl_err,
            ConnectorError::RateLimited {
                retry_after_secs: Some(60),
                ..
            }
        ));
        assert_eq!(rl_hits.load(Ordering::SeqCst), 1);

        // 503 retries up to max_retries (2 retries = 3 total attempts)
        let (err_url, err_hits) = spawn_mock_http(|_, _| MockResponse {
            status_line: "503 Service Unavailable",
            extra_headers: Vec::new(),
            body: r#"{"error":"down"}"#.to_owned(),
            delay: Duration::ZERO,
        })
        .await;

        let gh_retry =
            GitHubConnector::new(&err_url, fast_http_config(1000, 2), None, None).expect("gh");
        let retry_err = gh_retry
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("octocat").expect("u"),
            )
            .await
            .expect_err("503 after retries must fail");
        assert!(matches!(
            retry_err,
            ConnectorError::ProviderUnavailable { .. }
        ));
        assert_eq!(err_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn timeouts_are_handled_safely() {
        let (slow_url, _) = spawn_mock_http(|_, _| MockResponse {
            status_line: "200 OK",
            extra_headers: Vec::new(),
            body: r#"{"login":"slow"}"#.to_owned(),
            delay: Duration::from_millis(350),
        })
        .await;

        let gh = GitHubConnector::new(&slow_url, fast_http_config(40, 0), None, None).expect("gh");
        let err = gh
            .search(
                &exec_ctx("case-1"),
                &SearchInput::username("slow").expect("u"),
            )
            .await
            .expect_err("slow endpoint must time out");
        assert!(matches!(err, ConnectorError::Timeout { .. }));
    }

    #[tokio::test]
    async fn connector_errors_and_debug_do_not_expose_credentials() {
        let secret_key = "nvd_secret_api_key_554433";
        let (err_url, _) = spawn_mock_http(|_, _| MockResponse {
            status_line: "500 Internal Server Error",
            extra_headers: Vec::new(),
            body: r#"{"secret":"internal"}"#.to_owned(),
            delay: Duration::ZERO,
        })
        .await;

        let nvd = NvdConnector::new(
            &err_url,
            fast_http_config(500, 0),
            None,
            Some(SecretString::new(secret_key).expect("key")),
            true,
        )
        .expect("nvd");

        let err = nvd
            .search(
                &exec_ctx("case-1"),
                &SearchInput::cve_id("CVE-2024-3094").expect("cve"),
            )
            .await
            .expect_err("500 must error");
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains(secret_key));

        let input_dbg = format!(
            "{:?}",
            SearchInput::email("sensitive.person@example.org").expect("email")
        );
        assert!(!input_dbg.contains("sensitive.person"));
    }

    #[tokio::test]
    async fn investigator_evidence_import_preserves_provenance_and_case_isolation() {
        let tmp = TempDirGuard::new("ev_import");
        let vault_cfg =
            EvidenceStorageConfig::new(tmp.root.join("vault").to_string_lossy(), 1024 * 1024)
                .expect("cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");

        let db_url = format!("sqlite://{}", tmp.root.join("test.db").display());
        let db_cfg = DatabaseConfig::from_url(&db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("connect");
        pool.migrate().await.expect("migrate");

        let inv = InvestigatorIdentity::new(
            InvestigatorId::new("inv-1").expect("id"),
            "analyst_1",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv");
        InvestigatorRepository::create(&pool, &inv, ts("2026-12-11T08:00:00Z"))
            .await
            .expect("insert inv");

        let case_a = CaseIdentity::new(
            CaseId::new("case-a").expect("id"),
            "ANV_A",
            "Case A",
            inv.id().clone(),
            CaseStatus::Active,
            ts("2026-12-11T09:00:00Z"),
        )
        .expect("case");
        CaseRepository::create(&pool, &case_a)
            .await
            .expect("insert case");

        let mut ledger = CustodyLedger::new();
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                EvidenceIngestionSpec {
                    evidence_id: EvidenceId::new("ev-owner-1").expect("id"),
                    case_id: case_a.id().clone(),
                    original_filename: OriginalFilename::new("account_export.json").expect("fn"),
                    media_type: Some("application/json".to_owned()),
                    source_locator: Some(
                        SourceLocator::archive_entry("export/profile.json").expect("loc"),
                    ),
                    collected_at: ts("2026-12-11T10:00:00Z"),
                    source_timestamp: SourceTimestamp::available(
                        ts("2026-12-10T10:00:00Z"),
                        TimezoneInfo::Utc,
                        None,
                    )
                    .expect("ts"),
                    collector_id: inv.id().clone(),
                    collection_method: CollectionMethod::OwnerExportImport,
                    origin: EvidenceSourceOrigin::AccountOwnerExport,
                    parent_evidence_id: None,
                    notes: None,
                },
                Cursor::new(br#"{"user":"authorized_owner"}"#),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("cust-imp-1").expect("cid"),
            )
            .await
            .expect("ingest ok");

        let connector = EvidenceImportConnector::new(pool).expect("connector");
        assert_eq!(connector.status(), ConnectorStatus::EvidenceImport);

        let ok = connector
            .search(
                &exec_ctx("case-a"),
                &SearchInput::evidence_reference(prov.evidence_id.clone(), None),
            )
            .await
            .expect("evidence import succeeds");
        assert_eq!(ok.results[0].status, FindingStatus::Verified);
        assert_eq!(ok.results[0].evidence_sha256, Some(prov.sha256));
        assert!(ok.results[0].source.data_origin().is_authorized_private());

        // Cross-case access attempt must be restricted
        let cross_case = connector
            .search(
                &exec_ctx("case-b"),
                &SearchInput::evidence_reference(prov.evidence_id, None),
            )
            .await
            .expect_err("cross-case evidence access must be denied");
        assert!(matches!(
            cross_case,
            ConnectorError::ProviderRestricted { .. }
        ));
    }

    #[tokio::test]
    async fn unavailable_connectors_and_security_boundaries_behave_honestly() {
        let gh = Arc::new(
            GitHubConnector::new(
                DEFAULT_GITHUB_API_BASE,
                fast_http_config(1000, 0),
                None,
                None,
            )
            .expect("gh"),
        );
        gh.set_unavailable();
        assert_eq!(gh.status(), ConnectorStatus::Unavailable);

        let mut registry = ConnectorRegistry::new();
        registry.register(gh.clone()).expect("reg");
        let input = SearchInput::username("octocat").expect("u");
        assert!(registry.compatible_for(&input).is_empty());

        let err = gh
            .search(&exec_ctx("case-1"), &input)
            .await
            .expect_err("unavailable connector must never return fake success");
        assert!(matches!(err, ConnectorError::ProviderUnavailable { .. }));

        // Verify anviksha-security authorization helpers enforce RBAC & case boundaries
        let policy = PolicyEngine::new(AppEnvironment::Production);
        let case_a = CaseId::new("case-a").expect("a");
        let case_b = CaseId::new("case-b").expect("b");
        let analyst = AccessContext::new(
            AuthenticatedActor::from_identity(
                InvestigatorIdentity::new(
                    InvestigatorId::new("inv-a").expect("id"),
                    "analyst_a",
                    None,
                    InvestigatorRole::Analyst,
                    true,
                )
                .expect("inv"),
            ),
            AuthenticationOutcome::Authenticated,
            [case_a.clone()],
            RequestOrigin::Api,
            ts("2026-12-11T12:00:00Z"),
        );

        assert!(authorize_connector_execution(&policy, Some(&analyst), &case_a).is_ok());
        assert!(authorize_connector_execution(&policy, Some(&analyst), &case_b).is_err());
        assert!(authorize_connector_configuration(&policy, Some(&analyst)).is_err());
    }

    #[tokio::test]
    async fn deep_search_connector_capabilities_revision_comparison_and_case_isolation() {
        let env = TempDirGuard::new("deep_import");
        let db_url = format!("sqlite://{}", env.root.join("test.db").display());
        let db_cfg = DatabaseConfig::from_url(&db_url, None).expect("db cfg");
        let pool = DatabasePool::connect(
            &db_cfg,
            false,
            StoragePoolConfig::for_backend(DatabaseBackend::Sqlite),
        )
        .await
        .expect("pool");
        pool.migrate().await.expect("migrate");

        let inv_id = InvestigatorId::new("inv-deep-conn").expect("inv id");
        let inv = InvestigatorIdentity::new(
            inv_id.clone(),
            "deep_conn_analyst",
            None,
            InvestigatorRole::Analyst,
            true,
        )
        .expect("inv");
        let created_ts = ts("2026-12-12T08:00:00Z");
        InvestigatorRepository::create(&pool, &inv, created_ts)
            .await
            .expect("ins inv");
        for cid in ["case-deep-a", "case-deep-b"] {
            let c = CaseIdentity::new(
                CaseId::new(cid).expect("cid"),
                format!("CODE-{cid}"),
                "Synthetic Deep Case",
                inv_id.clone(),
                CaseStatus::Open,
                created_ts,
            )
            .expect("c");
            CaseRepository::create(&pool, &c).await.expect("ins case");
        }

        let vault_cfg = EvidenceStorageConfig::new(
            env.root.join("vault").to_string_lossy().as_ref(),
            1024 * 1024,
        )
        .expect("vault cfg");
        let vault = EvidenceVault::new(&vault_cfg).expect("vault");
        let mut ledger = CustodyLedger::new();
        let prov = vault
            .ingest_stream(
                &pool,
                &mut ledger,
                EvidenceIngestionSpec {
                    evidence_id: EvidenceId::new("ev-deep-hist-1").expect("eid"),
                    case_id: CaseId::new("case-deep-a").expect("cid"),
                    original_filename: OriginalFilename::new("synthetic_archive.json").expect("fn"),
                    media_type: Some("application/json".to_owned()),
                    source_locator: Some(
                        SourceLocator::archive_entry("export/history.json").expect("loc"),
                    ),
                    collected_at: created_ts,
                    source_timestamp: SourceTimestamp::available(
                        ts("2026-12-11T10:00:00Z"),
                        TimezoneInfo::Utc,
                        None,
                    )
                    .expect("src ts"),
                    collector_id: inv_id,
                    collection_method: CollectionMethod::OwnerExportImport,
                    origin: EvidenceSourceOrigin::AccountOwnerExport,
                    parent_evidence_id: None,
                    notes: Some("Synthetic deep archive fixture".to_owned()),
                },
                std::io::Cursor::new(br#"{"synthetic":true}"#),
                EmptyPayloadPolicy::Reject,
                RequestOrigin::Cli,
                CustodyEventId::new("cust-deep-1").expect("cid"),
            )
            .await
            .expect("ingest ok");

        let deep_conn = Arc::new(EvidenceImportConnector::new(pool).expect("conn"));
        let mut reg = ConnectorRegistry::new();
        reg.register_deep(deep_conn.clone()).expect("reg deep");

        // 1. Honest capability declarations: historical & comparison supported; live social post discovery unsupported.
        assert!(deep_conn.supports_deep_capability(DeepSearchCapabilityKind::HistoricalSnapshots));
        assert!(
            deep_conn.supports_deep_capability(DeepSearchCapabilityKind::ContentRevisionComparison)
        );
        assert!(!deep_conn.supports_deep_capability(DeepSearchCapabilityKind::PublicPostDiscovery));
        assert!(reg
            .compatible_for_deep(
                DeepSearchCapabilityKind::PublicPostDiscovery,
                &SearchInput::evidence_reference(prov.evidence_id.clone(), None)
            )
            .is_empty());

        // 2. Unsupported capability & media download attempts are rejected cleanly without downgrading.
        let unsupported_err = deep_conn
            .collect_deep(
                &exec_ctx("case-deep-a"),
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::evidence_reference(prov.evidence_id.clone(), None),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect_err("must reject unsupported capability");
        assert!(matches!(
            unsupported_err,
            ConnectorError::ProviderRestricted { .. }
        ));

        let media_dl_err = deep_conn
            .collect_deep(
                &exec_ctx("case-deep-a"),
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::HistoricalSnapshots,
                    target: SearchInput::evidence_reference(prov.evidence_id.clone(), None),
                    allow_media_download: true,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect_err("must refuse prohibited media download");
        assert!(matches!(
            media_dl_err,
            ConnectorError::ProviderRestricted { .. }
        ));

        // 3. Authorized HistoricalSnapshots collection preserves SHA-256 & AuthorizedPrivate origin.
        let hist_out = deep_conn
            .collect_deep(
                &exec_ctx("case-deep-a"),
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::HistoricalSnapshots,
                    target: SearchInput::evidence_reference(prov.evidence_id.clone(), None),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("historical import ok");
        assert_eq!(hist_out.status, FindingStatus::Verified);
        assert_eq!(
            hist_out.normalized_results[0].evidence_sha256,
            Some(prov.sha256.clone())
        );

        // 4. Cross-case query rejected.
        let cross_err = deep_conn
            .collect_deep(
                &exec_ctx("case-deep-b"),
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::HistoricalSnapshots,
                    target: SearchInput::evidence_reference(prov.evidence_id.clone(), None),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect_err("cross-case historical query must deny");
        assert!(matches!(
            cross_err,
            ConnectorError::ProviderRestricted { .. }
        ));

        // 5. ContentRevisionComparison compares two synthetic case-scoped CollectionSnapshots deterministically.
        let src_snap = anviksha_core::SourceReference::new(
            SourceId::new("evidence-import").expect("sid"),
            "Synthetic Export Snapshot",
            SourceLocator::archive_entry("export/snap.json").expect("loc"),
            DataOrigin::AccountOwnerExport,
        )
        .expect("src");
        let ev_snap = anviksha_core::EvidenceReference::captured(
            prov.evidence_id.clone(),
            prov.sha256.clone(),
            128,
            Some("application/json"),
            None,
        )
        .expect("ev");
        let conf = anviksha_core::ConfidenceAssessment::new(
            anviksha_core::ConfidenceLevel::High,
            "Synthetic fixture",
        )
        .expect("conf");
        let pub_ts =
            SourceTimestamp::available(ts("2026-12-10T09:00:00Z"), TimezoneInfo::Utc, None)
                .expect("ts");
        let post_before = anviksha_core::PublicPost {
            case_id: CaseId::new("case-deep-a").expect("c"),
            post_id: "post-rev-1".to_owned(),
            platform: "synthetic-export".to_owned(),
            post_url: None,
            author: anviksha_core::PlatformAccountRef::try_new(
                "synthetic-export",
                Some("u1"),
                None,
                None,
            )
            .expect("a"),
            content_text: Some("Original synthetic caption".to_owned()),
            published_at: pub_ts.clone(),
            collected_at: ts("2026-12-11T09:00:00Z"),
            engagement: None,
            media_references: Vec::new(),
            source: src_snap.clone(),
            evidence: ev_snap.clone(),
            confidence: conf.clone(),
            status: FindingStatus::Verified,
            historical_state: None,
        };
        let mut post_after = post_before.clone();
        post_after.collected_at = created_ts;
        post_after.content_text = Some("Edited synthetic caption".to_owned());

        let snap1 = anviksha_core::CollectionSnapshot {
            snapshot_id: "snap-cmp-1".to_owned(),
            case_id: CaseId::new("case-deep-a").expect("c"),
            investigation_id: anviksha_core::InvestigationId::new("inv-cmp-1").expect("i"),
            collected_at: ts("2026-12-11T09:00:00Z"),
            collector_source: src_snap.clone(),
            target_locator: SourceLocator::archive_entry("export/snap1.json").expect("l"),
            status: FindingStatus::Verified,
            confidence: conf.clone(),
            evidence: ev_snap.clone(),
            posts: vec![post_before],
            comments: Vec::new(),
            revisions: Vec::new(),
            media_references: Vec::new(),
            historical_records: Vec::new(),
            completeness: None,
        };
        let mut snap2 = snap1.clone();
        snap2.snapshot_id = "snap-cmp-2".to_owned();
        snap2.collected_at = created_ts;
        snap2.posts = vec![post_after];

        let cmp_out = deep_conn
            .collect_deep(
                &exec_ctx("case-deep-a"),
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::evidence_reference(prov.evidence_id, None),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1),
                    comparison_snapshot: Some(snap2),
                },
            )
            .await
            .expect("revision comparison ok");
        let hist = cmp_out.historical_activity.expect("historical activity");
        assert_eq!(hist.revisions.len(), 1);
        assert!(matches!(
            hist.integrity_state,
            anviksha_core::HistoricalIntegrityState::EditedWithConfirmedRevisions {
                revision_count: 1,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn bluesky_profile_posts_pagination_media_refs_and_missing_fields() {
        let (mock_url, hits) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "did": "did:plc:alice1234567",
                        "handle": "alice.bsky.social",
                        "displayName": "Alice Synthetic",
                        "description": "Public OSINT test profile",
                        "avatar": "https://cdn.bsky.app/img/avatar/plain/did:plc:alice1234567/bafkreia@jpeg",
                        "followersCount": 142,
                        "followsCount": 19,
                        "postsCount": 2,
                        "indexedAt": "2026-12-10T10:00:00Z"
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") && !line.contains("cursor=") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "cursor": "page-2-cur",
                        "feed": [{
                            "post": {
                                "uri": "at://did:plc:alice1234567/app.bsky.feed.post/3k2p1",
                                "cid": "bafyreipost1",
                                "author": { "did": "did:plc:alice1234567", "handle": "alice.bsky.social" },
                                "record": { "text": "First synthetic post", "createdAt": "2026-12-10T09:00:00+05:30" },
                                "likeCount": 10,
                                "repostCount": 3,
                                "quoteCount": 1,
                                "embed": {
                                    "$type": "app.bsky.embed.images#view",
                                    "images": [{ "fullsize": "https://cdn.bsky.app/img/feed_fullsize/1.jpg", "alt": "Chart image" }]
                                }
                            }
                        }]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") && line.contains("cursor=page-2-cur") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "cursor": "page-2-cur",
                        "feed": [{
                            "post": {
                                "uri": "at://did:plc:alice1234567/app.bsky.feed.post/3k2p2",
                                "author": { "did": "did:plc:alice1234567", "handle": "handle.invalid" },
                                "record": { "text": "Second synthetic post without replyCount or timestamp" }
                            }
                        }]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 1),
            BlueskyCollectionBounds {
                feed_page_limit: 1,
                max_feed_pages: 4,
                ..BlueskyCollectionBounds::default()
            },
        )
        .expect("bluesky mock connector");

        // Starts LIMITED until health check verifies live endpoint.
        assert_eq!(bsky.status(), ConnectorStatus::Limited);
        let hc = bsky.health_check().await.expect("health check");
        assert_eq!(hc.status, ConnectorStatus::Active);

        let ctx = exec_ctx("case-bsky-1");
        let query = DeepCollectionQuery {
            capability: DeepSearchCapabilityKind::PublicPostDiscovery,
            target: SearchInput::profile_url("https://bsky.app/profile/Alice.Bsky.Social")
                .expect("profile url"),
            allow_media_download: false,
            prior_snapshot: None,
            comparison_snapshot: None,
        };

        let out = bsky.collect_deep(&ctx, &query).await.expect("collect deep");
        let snap = out.snapshot.expect("snapshot");
        assert_eq!(snap.posts.len(), 2);
        // Repeated cursor cleanly terminated pagination instead of looping forever.
        assert!(out.notes.iter().any(|n| n.contains("repeated cursor")));
        assert!(hits.load(Ordering::SeqCst) >= 4);

        // First post preserves timezone offset, CID note, and media ref without downloading bytes.
        let p1 = &snap.posts[0];
        assert_eq!(
            p1.post_url.as_ref().map(|u| u.as_str()),
            Some("https://bsky.app/profile/alice.bsky.social/post/3k2p1")
        );
        assert!(matches!(
            p1.published_at,
            SourceTimestamp::Available {
                timezone: TimezoneInfo::FixedOffsetMinutes(330),
                ..
            }
        ));
        let eng1 = p1.engagement.as_ref().expect("engagement");
        assert_eq!(eng1.likes_count, Some(10));
        assert_eq!(eng1.replies_count, None);
        assert_eq!(eng1.views_count, None);
        assert_eq!(snap.media_references.len(), 2); // avatar + embed image
        assert!(snap
            .media_references
            .iter()
            .all(|m| !m.download_permitted_by_source && m.downloaded_evidence.is_none()));

        // Second post handles `handle.invalid` + missing createdAt without inventing values.
        let p2 = &snap.posts[1];
        assert_eq!(p2.author.handle(), None);
        assert_eq!(p2.author.account_id(), Some("did:plc:alice1234567"));
        assert!(matches!(
            p2.published_at,
            SourceTimestamp::Unavailable {
                reason: anviksha_core::TimestampUnavailableReason::NotExposedBySource
            }
        ));

        // Normal Search profile lookup explicitly preserves unavailable createdAt (never confuses indexedAt).
        let norm_out = bsky
            .search(
                &ctx,
                &SearchInput::username("alice.bsky.social").expect("handle"),
            )
            .await
            .expect("normal search profile");
        match &norm_out.results[0].payload {
            NormalizedPayload::Profile(prof) => {
                assert_eq!(prof.followers_count, Some(142));
                assert!(matches!(
                    prof.account_created_at,
                    SourceTimestamp::Unavailable { .. }
                ));
            }
            other => panic!("expected profile payload, got {other:?}"),
        }

        // Requesting media download refuses cleanly.
        let mut dl_query = query.clone();
        dl_query.allow_media_download = true;
        assert!(matches!(
            bsky.collect_deep(&ctx, &dl_query).await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));
    }

    #[tokio::test]
    async fn bluesky_post_thread_comments_and_engagement_normalization() {
        let (mock_url, _) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/com.atproto.identity.resolveHandle") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"did": "did:plc:author99"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getPostThread") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "thread": {
                            "$type": "app.bsky.feed.defs#threadViewPost",
                            "post": {
                                "uri": "at://did:plc:author99/app.bsky.feed.post/3k2root",
                                "author": { "did": "did:plc:author99", "handle": "author.bsky.social" },
                                "record": { "text": "Root thread statement", "createdAt": "2026-12-11T08:00:00Z" },
                                "replyCount": 3,
                                "repostCount": 1,
                                "likeCount": 2,
                                "embed": {
                                    "$type": "app.bsky.embed.video#view",
                                    "cid": "bafyreivid1",
                                    "thumbnail": "https://video.bsky.app/thumb/1.jpg",
                                    "alt": "Clip description"
                                }
                            },
                            "replies": [
                                {
                                    "$type": "app.bsky.feed.defs#threadViewPost",
                                    "post": {
                                        "uri": "at://did:plc:reply1/app.bsky.feed.post/3k2rep1",
                                        "author": { "did": "did:plc:reply1", "handle": "commenter.bsky.social" },
                                        "record": { "text": "Exact public reply text", "createdAt": "2026-12-11T08:05:00Z" },
                                        "likeCount": 1
                                    },
                                    "replies": []
                                },
                                {
                                    "$type": "app.bsky.feed.defs#notFoundPost",
                                    "uri": "at://did:plc:gone/app.bsky.feed.post/3k2gone",
                                    "notFound": true
                                },
                                {
                                    "$type": "app.bsky.feed.defs#blockedPost",
                                    "uri": "at://did:plc:blk/app.bsky.feed.post/3k2blk",
                                    "blocked": true
                                }
                            ]
                        }
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getLikes") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "uri": "at://did:plc:author99/app.bsky.feed.post/3k2root",
                        "likes": [
                            {
                                "createdAt": "2026-12-11T08:02:00Z",
                                "actor": { "did": "did:plc:liker1", "handle": "liker1.bsky.social" }
                            }
                        ]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getRepostedBy") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "uri": "at://did:plc:author99/app.bsky.feed.post/3k2root",
                        "repostedBy": [
                            { "did": "did:plc:rep1", "handle": "reposter.bsky.social" }
                        ]
                    }"#
                    .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 1),
            BlueskyCollectionBounds::default(),
        )
        .expect("bluesky mock");
        let ctx = exec_ctx("case-bsky-thread");

        let thread_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicCommentCollection,
                    target: SearchInput::post_url(
                        "https://bsky.app/profile/author.bsky.social/post/3k2root",
                    )
                    .expect("post url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("comment collection");

        let snap = thread_out.snapshot.expect("thread snapshot");
        assert_eq!(snap.posts.len(), 1);
        assert_eq!(snap.comments.len(), 1);
        assert_eq!(
            snap.comments[0].comment_text.as_deref(),
            Some("Exact public reply text")
        );
        assert_eq!(
            snap.comments[0].post_id,
            "at://did:plc:author99/app.bsky.feed.post/3k2root"
        );
        // Thread gaps (`#notFoundPost` & `#blockedPost`) surface honestly as NotFound & Restricted findings.
        assert!(thread_out
            .normalized_results
            .iter()
            .any(|r| r.status == FindingStatus::NotFound));
        assert!(thread_out
            .normalized_results
            .iter()
            .any(|r| r.status == FindingStatus::Restricted));

        // Engagement collection extracts likes (with real timestamp) + reposters (without fake timestamp).
        let eng_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicEngagementCollection,
                    target: SearchInput::post_url(
                        "https://bsky.app/profile/did:plc:author99/post/3k2root",
                    )
                    .expect("did post url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("engagement collection");

        let eng_snap = eng_out.snapshot.expect("eng snapshot");
        let eng = eng_snap.posts[0].engagement.as_ref().expect("engagement");
        assert_eq!(eng.like_timestamps_status, FindingStatus::Observed);
        assert_eq!(eng.engagement_records.len(), 2);
        assert!(eng.engagement_records.iter().any(|r| {
            r.action == anviksha_core::EngagementActionKind::Like
                && r.actor.handle() == Some("liker1.bsky.social")
                && matches!(r.action_timestamp, SourceTimestamp::Available { .. })
        }));
        assert!(eng.engagement_records.iter().any(|r| {
            r.action == anviksha_core::EngagementActionKind::Repost
                && r.actor.handle() == Some("reposter.bsky.social")
                && matches!(r.action_timestamp, SourceTimestamp::Unavailable { .. })
        }));
    }

    #[tokio::test]
    async fn bluesky_security_rate_limit_timeout_oversize_redirect_and_invalid_inputs() {
        // 1. Production constructor works with fixed host; loopback helper strictly blocks non-127.0.0.1 hosts.
        assert!(BlueskyConnector::new(
            fast_http_config(1000, 0),
            None,
            BlueskyCollectionBounds::default()
        )
        .is_ok());
        assert!(BlueskyConnector::new_loopback_mock(
            "http://169.254.169.254:80",
            fast_http_config(500, 0),
            BlueskyCollectionBounds::default()
        )
        .is_err());
        assert!(BlueskyConnector::new_loopback_mock(
            "http://localhost:8080",
            fast_http_config(500, 0),
            BlueskyCollectionBounds::default()
        )
        .is_err());

        // 2. Reject invalid handles, unsupported URLs, cross-type URLs, and unsupported input kinds.
        let (mock_url, _) = spawn_mock_http(|_c, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("actor=ratelimit.bsky.social") {
                return MockResponse {
                    status_line: "429 Too Many Requests",
                    extra_headers: vec![("Retry-After", "99")],
                    body: r#"{"error":"RateLimitExceeded"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("actor=redirect.bsky.social") {
                return MockResponse {
                    status_line: "302 Found",
                    extra_headers: vec![("Location", "http://169.254.169.254/latest")],
                    body: String::new(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("actor=slow.bsky.social") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: "{}".to_owned(),
                    delay: Duration::from_millis(350),
                };
            }
            if line.contains("actor=huge.bsky.social") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: format!(r#"{{"did":"did:plc:x","handle":"{}"}}"#, "a".repeat(2048)),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("actor=malformed.bsky.social") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: "{not_json".to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("actor=missing.bsky.social") {
                return MockResponse {
                    status_line: "400 Bad Request",
                    extra_headers: vec![],
                    body: r#"{"error":"InvalidRequest","message":"Profile not found"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let mut cfg = fast_http_config(80, 0);
        cfg.max_response_bytes = 512;
        let bsky =
            BlueskyConnector::new_loopback_mock(&mock_url, cfg, BlueskyCollectionBounds::default())
                .expect("bsky mock");
        let ctx = exec_ctx("case-bsky-sec");

        // Bare word without domain label rejected cleanly rather than guessed as `.bsky.social`.
        assert!(matches!(
            bsky.search(&ctx, &SearchInput::username("alice").expect("u"))
                .await,
            Err(ConnectorError::InvalidInput {
                field: "username",
                ..
            })
        ));
        assert!(matches!(
            bsky.search(
                &ctx,
                &SearchInput::profile_url("https://example.org/profile/alice.bsky.social")
                    .expect("url")
            )
            .await,
            Err(ConnectorError::UnsupportedInput {
                input_kind: SearchInputKind::ProfileUrl,
                ..
            })
        ));
        assert!(matches!(
            bsky.search(
                &ctx,
                &SearchInput::post_url("https://bsky.app/profile/alice.bsky.social").expect("u")
            )
            .await,
            Err(ConnectorError::InvalidInput {
                field: "post_url",
                ..
            })
        ));
        assert!(matches!(
            bsky.search(&ctx, &SearchInput::email("a@example.org").expect("em"))
                .await,
            Err(ConnectorError::UnsupportedInput { .. })
        ));

        // 429 rate-limit, 302 redirect, timeout, oversized body, malformed JSON, and XRPC 400 Not Found.
        assert!(matches!(
            bsky.search(
                &ctx,
                &SearchInput::username("ratelimit.bsky.social").expect("u")
            )
            .await,
            Err(ConnectorError::RateLimited {
                retry_after_secs: Some(99),
                ..
            })
        ));
        assert!(matches!(
            bsky.search(
                &ctx,
                &SearchInput::username("redirect.bsky.social").expect("u")
            )
            .await,
            Err(ConnectorError::HttpTransport { .. })
        ));
        assert!(matches!(
            bsky.search(&ctx, &SearchInput::username("slow.bsky.social").expect("u"))
                .await,
            Err(ConnectorError::Timeout { .. })
        ));
        assert!(matches!(
            bsky.search(&ctx, &SearchInput::username("huge.bsky.social").expect("u"))
                .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));
        assert!(matches!(
            bsky.search(
                &ctx,
                &SearchInput::username("malformed.bsky.social").expect("u")
            )
            .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));

        let nf = bsky
            .search(
                &ctx,
                &SearchInput::username("missing.bsky.social").expect("u"),
            )
            .await
            .expect("XRPC 400 Profile not found maps to honest NotFound");
        assert_eq!(nf.results[0].status, FindingStatus::NotFound);
    }

    #[tokio::test]
    async fn bluesky_historical_snapshots_and_missing_vs_confirmed_deleted() {
        let step = Arc::new(AtomicUsize::new(1));
        let step_ref = Arc::clone(&step);

        let (mock_url, _) = spawn_mock_http(move |_c, req| {
            let phase = step_ref.load(Ordering::SeqCst);
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"did":"did:plc:hist1","handle":"hist.bsky.social"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") {
                if phase == 1 {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{
                            "feed": [
                                {
                                    "post": {
                                        "uri": "at://did:plc:hist1/app.bsky.feed.post/p1",
                                        "author": { "did": "did:plc:hist1", "handle": "hist.bsky.social" },
                                        "record": { "text": "Captured statement v1", "createdAt": "2026-12-10T10:00:00Z" }
                                    }
                                },
                                {
                                    "post": {
                                        "uri": "at://did:plc:hist1/app.bsky.feed.post/p2",
                                        "author": { "did": "did:plc:hist1", "handle": "hist.bsky.social" },
                                        "record": { "text": "Post that vanishes later", "createdAt": "2026-12-10T10:01:00Z" }
                                    }
                                }
                            ]
                        }"#
                        .to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if phase == 2 {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{
                            "feed": [
                                {
                                    "post": {
                                        "uri": "at://did:plc:hist1/app.bsky.feed.post/p1",
                                        "author": { "did": "did:plc:hist1", "handle": "hist.bsky.social" },
                                        "record": { "text": "Captured statement v2", "createdAt": "2026-12-10T10:00:00Z" }
                                    }
                                }
                            ]
                        }"#
                        .to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"feed":[]}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 0),
            BlueskyCollectionBounds::default(),
        )
        .expect("bsky mock");

        let mut ctx = exec_ctx("case-hist-bsky");
        ctx.collected_at = ts("2026-12-11T10:00:00Z");

        // T1: capture historical baseline snapshot.
        let t1 = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::HistoricalSnapshots,
                    target: SearchInput::username("hist.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("t1 capture");
        let snap_t1 = t1.snapshot.expect("t1 snap");
        assert_eq!(snap_t1.posts.len(), 2);

        // T2: compare against updated feed where p1 edited and p2 disappeared -> records revision + never infers deletion.
        step.store(2, Ordering::SeqCst);
        ctx.collected_at = ts("2026-12-11T11:00:00Z");
        let t2 = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("hist.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap_t1.clone()),
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("t2 comparison");
        let hist2 = t2.historical_activity.expect("hist2");
        assert_eq!(hist2.revisions.len(), 1);
        assert!(!hist2.integrity_state.is_confirmed_deleted());

        // T3: snapshot where prior posts disappeared without edit -> NoLongerVisible, confirmed_deleted_at = None.
        let mut snap_only_p2 = snap_t1.clone();
        snap_only_p2.posts.retain(|p| p.post_id.ends_with("/p2"));
        step.store(3, Ordering::SeqCst);
        ctx.collected_at = ts("2026-12-11T12:00:00Z");
        let t3 = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("hist.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap_only_p2.clone()),
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("t3 missing check");
        let hist3 = t3.historical_activity.expect("hist3");
        assert!(matches!(
            hist3.integrity_state,
            anviksha_core::HistoricalIntegrityState::NoLongerVisible { .. }
        ));
        assert!(!hist3.integrity_state.is_confirmed_deleted());
        assert_eq!(hist3.confirmed_deleted_at, None);

        // Cross-case prior_snapshot is strictly rejected.
        let cross_ctx = exec_ctx("case-other-bsky");
        assert!(matches!(
            bsky.collect_deep(
                &cross_ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("hist.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap_only_p2),
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));
    }

    #[tokio::test]
    async fn bluesky_hardened_pagination_empty_dangling_malformed_cursor_dedup_and_caps() {
        let (mock_url, _) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                let actor = if line.contains("empty-clean.bsky.social") {
                    ("did:plc:emptyclean", "empty-clean.bsky.social")
                } else if line.contains("empty-dangling.bsky.social") {
                    ("did:plc:emptydangle", "empty-dangling.bsky.social")
                } else if line.contains("bad-cursor.bsky.social") {
                    ("did:plc:badcur", "bad-cursor.bsky.social")
                } else if line.contains("capped-dupes.bsky.social") {
                    ("did:plc:capped", "capped-dupes.bsky.social")
                } else {
                    ("did:plc:cmtdupes", "comment-dupes.bsky.social")
                };
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: format!(r#"{{"did":"{}","handle":"{}"}}"#, actor.0, actor.1),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") {
                if line.contains("did%3Aplc%3Aemptyclean") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"feed":[]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("did%3Aplc%3Aemptydangle") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"cursor":"dangling-cur","feed":[]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("did%3Aplc%3Abadcur") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"cursor":"bad\ncursor","feed":[{"post":{"uri":"at://did:plc:badcur/app.bsky.feed.post/3k2bc1","author":{"did":"did:plc:badcur","handle":"bad-cursor.bsky.social"},"record":{"text":"ok","createdAt":"2026-12-10T01:00:00Z"}}}]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("did%3Aplc%3Acapped") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{
                            "cursor":"cur-more",
                            "feed":[
                                {"post":{"uri":"at://did:plc:capped/app.bsky.feed.post/3k2a1","cid":"bafyrei111111","author":{"did":"did:plc:capped","handle":"capped-dupes.bsky.social"},"record":{"text":"post A","createdAt":"2026-12-10T01:00:00Z"}}},
                                {"post":{"uri":"at://did:plc:capped/app.bsky.feed.post/3k2a1","cid":"bafyrei111111","author":{"did":"did:plc:capped","handle":"capped-dupes.bsky.social"},"record":{"text":"post A dup","createdAt":"2026-12-10T01:00:00Z"}}},
                                {"post":{"uri":"at://did:plc:capped/app.bsky.feed.post/3k2a2","cid":"bafyrei222222","author":{"did":"did:plc:capped","handle":"capped-dupes.bsky.social"},"record":{"text":"post B","createdAt":"2026-12-10T02:00:00Z"}}},
                                {"post":{"uri":"at://did:plc:capped/app.bsky.feed.post/3k2a3","cid":"bafyrei333333","author":{"did":"did:plc:capped","handle":"capped-dupes.bsky.social"},"record":{"text":"post C over limit","createdAt":"2026-12-10T03:00:00Z"}}}
                            ]
                        }"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
            }
            if line.contains("/xrpc/com.atproto.identity.resolveHandle") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"did":"did:plc:cmtdupes"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getPostThread") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "thread":{
                            "$type":"app.bsky.feed.defs#threadViewPost",
                            "post":{
                                "uri":"at://did:plc:cmtdupes/app.bsky.feed.post/3k2root",
                                "cid":"bafyreiroot01",
                                "author":{"did":"did:plc:cmtdupes","handle":"comment-dupes.bsky.social"},
                                "record":{"text":"Root","createdAt":"2026-12-11T08:00:00Z"}
                            },
                            "replies":[
                                {
                                    "$type":"app.bsky.feed.defs#threadViewPost",
                                    "post":{
                                        "uri":"at://did:plc:rep1/app.bsky.feed.post/3k2r1",
                                        "author":{"did":"did:plc:rep1","handle":"r1.bsky.social"},
                                        "record":{"text":"Reply 1","createdAt":"2026-12-11T08:01:00Z"}
                                    },
                                    "replies":[
                                        {
                                            "$type":"app.bsky.feed.defs#threadViewPost",
                                            "post":{
                                                "uri":"at://did:plc:rep2/app.bsky.feed.post/3k2r2",
                                                "author":{"did":"did:plc:rep2","handle":"r2.bsky.social"},
                                                "record":{"text":"Nested reply","createdAt":"2026-12-11T08:02:00Z"}
                                            }
                                        }
                                    ]
                                },
                                {
                                    "$type":"app.bsky.feed.defs#threadViewPost",
                                    "post":{
                                        "uri":"at://did:plc:rep1/app.bsky.feed.post/3k2r1",
                                        "author":{"did":"did:plc:rep1","handle":"r1.bsky.social"},
                                        "record":{"text":"Duplicate URI reply","createdAt":"2026-12-11T08:01:00Z"}
                                    }
                                },
                                {
                                    "$type":"app.bsky.feed.defs#threadViewPost",
                                    "post":{
                                        "uri":"at://did:plc:rep3/app.bsky.feed.post/3k2r3",
                                        "author":{"did":"did:plc:rep3","handle":"r3.bsky.social"},
                                        "record":{"text":"Reply 3 over cap","createdAt":"2026-12-11T08:03:00Z"}
                                    }
                                }
                            ]
                        }
                    }"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 0),
            BlueskyCollectionBounds {
                feed_page_limit: 10,
                max_feed_pages: 4,
                max_feed_records: 2,
                max_comment_records: 2,
                ..BlueskyCollectionBounds::default()
            },
        )
        .expect("bsky mock");

        let ctx = exec_ctx("case-bsky-h1");

        // 1. Clean empty feed completes with 0 posts and completed=true.
        let clean_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("empty-clean.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("empty clean ok");
        let clean_comp = clean_out
            .snapshot
            .expect("snap")
            .completeness
            .expect("completeness");
        assert!(clean_comp.completed);
        assert_eq!(clean_comp.records_accepted, 0);

        // 2. Empty feed carrying dangling cursor is never marked complete.
        let dangle_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("empty-dangling.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("empty dangling outcome");
        let dangle_comp = dangle_out
            .snapshot
            .expect("snap")
            .completeness
            .expect("completeness");
        assert!(!dangle_comp.completed);
        assert!(dangle_comp
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("dangling cursor")));

        // 3. Malformed cursor fails explicitly without silently treating partial feed as complete.
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("bad-cursor.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));

        // 4. Duplicate posts & max_feed_records enforced and accurately reported in CollectionCompleteness.
        let capped_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("capped-dupes.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("capped feed");
        let capped_snap = capped_out.snapshot.expect("snap");
        assert_eq!(capped_snap.posts.len(), 2);
        let cap_comp = capped_snap.completeness.expect("completeness");
        assert!(!cap_comp.completed);
        assert_eq!(cap_comp.pages_requested, 1);
        assert_eq!(cap_comp.pages_collected, 1);
        assert_eq!(cap_comp.records_accepted, 2);
        assert_eq!(cap_comp.duplicates_skipped, 1);
        assert!(cap_comp
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("max_feed_records")));

        // 5. Thread comment deduplication + max_comment_records + parent comment relationship preservation.
        let cmt_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicCommentCollection,
                    target: SearchInput::post_url(
                        "https://bsky.app/profile/comment-dupes.bsky.social/post/3k2root",
                    )
                    .expect("url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("thread comments");
        let cmt_snap = cmt_out.snapshot.expect("snap");
        assert_eq!(cmt_snap.comments.len(), 2);
        assert!(cmt_snap.comments.iter().any(|c| {
            c.comment_id.ends_with("/3k2r2")
                && c.parent_comment_id
                    .as_deref()
                    .is_some_and(|p| p.ends_with("/3k2r1"))
        }));
        let cmt_comp = cmt_snap.completeness.expect("completeness");
        assert!(!cmt_comp.completed);
        assert_eq!(cmt_comp.duplicates_skipped, 1);
        assert!(cmt_comp
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("max_comment_records")));
    }

    #[tokio::test]
    async fn bluesky_hardened_rate_limit_retry_after_timeout_permanent_4xx_and_cancellation() {
        let retry_zero_calls = Arc::new(AtomicUsize::new(0));
        let retry_bad_calls = Arc::new(AtomicUsize::new(0));
        let rz_clone = Arc::clone(&retry_zero_calls);
        let rb_clone = Arc::clone(&retry_bad_calls);

        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let cancel_tx_page = cancel_tx.clone();
        let (mock_url, hits) = spawn_mock_http(move |_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                if line.contains("perm-404.bsky.social") {
                    return MockResponse {
                        status_line: "404 Not Found",
                        extra_headers: vec![],
                        body: "{}".to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("exhaust-429.bsky.social") {
                    return MockResponse {
                        status_line: "429 Too Many Requests",
                        extra_headers: vec![("Retry-After", "60")],
                        body: "{}".to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("slow-timeout.bsky.social") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"did":"did:plc:slow","handle":"slow-timeout.bsky.social"}"#
                            .to_owned(),
                        delay: Duration::from_millis(350),
                    };
                }
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"did":"did:plc:rt1","handle":"retry.bsky.social"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") {
                if line.contains("cancel_page") {
                    if line.contains("cursor=next-2") {
                        return MockResponse {
                            status_line: "200 OK",
                            extra_headers: vec![],
                            body: r#"{"feed":[]}"#.to_owned(),
                            delay: Duration::ZERO,
                        };
                    }
                    let _ = cancel_tx_page.send(true);
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"cursor":"next-2","feed":[]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if req.contains("X-Case-Mode") || rz_clone.load(Ordering::SeqCst) < 2 {
                    let n = rz_clone.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return MockResponse {
                            status_line: "429 Too Many Requests",
                            extra_headers: vec![("Retry-After", "0")],
                            body: "{}".to_owned(),
                            delay: Duration::ZERO,
                        };
                    }
                    if n == 1 {
                        return MockResponse {
                            status_line: "200 OK",
                            extra_headers: vec![],
                            body: r#"{"feed":[]}"#.to_owned(),
                            delay: Duration::ZERO,
                        };
                    }
                }
                let m = rb_clone.fetch_add(1, Ordering::SeqCst);
                if m == 0 {
                    return MockResponse {
                        status_line: "429 Too Many Requests",
                        extra_headers: vec![("Retry-After", "invalid-retry-header")],
                        body: "{}".to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"feed":[]}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let retry_cfg = HttpRequestConfig {
            timeout: Duration::from_millis(120),
            retry: RetryPolicy {
                max_retries: 2,
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(200),
                respect_retry_after: true,
            },
            rate_limit: RateLimitPolicy {
                min_interval: Duration::ZERO,
            },
            max_response_bytes: 1024 * 1024,
            user_agent: "anviksha-h-test/0.1".to_owned(),
        };
        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            retry_cfg,
            BlueskyCollectionBounds::default(),
        )
        .expect("bsky mock");
        let ctx = exec_ctx("case-bsky-h2");

        // 1. Valid `Retry-After: 0` succeeds on retry.
        let r1 = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("r0.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("retry after 0 succeeds");
        assert!(r1.snapshot.expect("s").completeness.expect("c").completed);

        // 2. Malformed `Retry-After` falls back cleanly to bounded backoff and succeeds.
        let r2 = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("rbad.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("malformed retry-after backoff fallback succeeds");
        assert!(r2.snapshot.expect("s").completeness.expect("c").completed);

        // 3. `Retry-After > max_backoff` fails cleanly with RateLimited and updates diagnostics.
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("exhaust-429.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::RateLimited {
                retry_after_secs: Some(60),
                ..
            })
        ));

        // 4. Permanent 404 performs zero retries (`hits` advances by exactly 1).
        let before_404 = hits.load(Ordering::SeqCst);
        let nf = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("perm-404.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("404 not found");
        assert_eq!(nf.status, FindingStatus::NotFound);
        assert_eq!(hits.load(Ordering::SeqCst) - before_404, 1);

        // 5. Timeout triggers ConnectorError::Timeout and increments diagnostics timeout_total.
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("slow-timeout.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::Timeout { .. })
        ));
        let diag = bsky.diagnostics();
        assert!(diag.rate_limit_total >= 1);
        assert!(diag.timeout_total >= 1);
        assert!(diag.request_failure_total >= 2);
        assert!(diag.request_success_total >= 2);

        // 6. Cancellation during retry sleep aborts promptly without waiting full Retry-After.
        let (wait_cancel_tx, wait_cancel_rx) = tokio::sync::watch::channel(false);
        let (wait_url, _) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"did":"did:plc:waitcancel","handle":"waitcancel.bsky.social"}"#
                        .to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "429 Too Many Requests",
                extra_headers: vec![("Retry-After", "4")],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;
        let cancel_bsky = BlueskyConnector::new_loopback_mock(
            &wait_url,
            HttpRequestConfig {
                timeout: Duration::from_secs(2),
                retry: RetryPolicy {
                    max_retries: 2,
                    base_backoff: Duration::from_millis(50),
                    max_backoff: Duration::from_secs(5),
                    respect_retry_after: true,
                },
                rate_limit: RateLimitPolicy {
                    min_interval: Duration::ZERO,
                },
                max_response_bytes: 1024 * 1024,
                user_agent: "anviksha-cancel/0.1".to_owned(),
            },
            BlueskyCollectionBounds::default(),
        )
        .expect("cancel bsky");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = wait_cancel_tx.send(true);
        });
        let started = std::time::Instant::now();
        let mut cancel_ctx = ctx.clone();
        cancel_ctx.cancel = Some(wait_cancel_rx);
        let cancel_res = cancel_bsky
            .collect_deep(
                &cancel_ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("waitcancel.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await;
        assert!(cancel_res.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));

        // 7. Also cancel cleanly mid-pagination using watch channel (`cancel_rx`).
        let mut page_cancel_ctx = ctx;
        page_cancel_ctx.cancel = Some(cancel_rx);
        let page_cancel_res = bsky
            .collect_deep(
                &page_cancel_ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("retry.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await;
        assert!(
            page_cancel_res.is_ok()
                || matches!(
                    page_cancel_res,
                    Err(ConnectorError::ProviderUnavailable { .. })
                )
        );
    }

    #[tokio::test]
    async fn bluesky_hardened_normalization_invalid_fields_deterministic_order_and_snapshot_compat()
    {
        let (mock_url, _) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/xrpc/app.bsky.actor.getProfile") {
                let did = if line.contains("baduri.bsky.social") {
                    ("did:plc:baduri", "baduri.bsky.social")
                } else if line.contains("badcid.bsky.social") {
                    ("did:plc:badcid", "badcid.bsky.social")
                } else {
                    ("did:plc:det123", "det-secret-actor.bsky.social")
                };
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: format!(r#"{{"did":"{}","handle":"{}"}}"#, did.0, did.1),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/xrpc/app.bsky.feed.getAuthorFeed") {
                if line.contains("did%3Aplc%3Abaduri") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"feed":[{"post":{"uri":"https://evil.example/not-at-uri","author":{"did":"did:plc:baduri","handle":"baduri.bsky.social"}}}]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                if line.contains("did%3Aplc%3Abadcid") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{"feed":[{"post":{"uri":"at://did:plc:badcid/app.bsky.feed.post/3k2badc","cid":"invalid/cid space","author":{"did":"did:plc:badcid","handle":"badcid.bsky.social"}}}]}"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                // Deliberately emit unsorted URIs + malformed timestamp + unknown extra JSON fields.
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "unknownTopField": 123,
                        "feed": [
                            {"post":{"uri":"at://did:plc:det123/app.bsky.feed.post/3k2z9","cid":"bafyreiz999","author":{"did":"did:plc:det123","handle":"det-secret-actor.bsky.social"},"record":{"text":"Post Z","createdAt":"not-a-timestamp","extraRecField":true}}},
                            {"post":{"uri":"at://did:plc:det123/app.bsky.feed.post/3k2a1","cid":"bafyreia111","author":{"did":"did:plc:det123","handle":"det-secret-actor.bsky.social"},"record":{"text":"Post A","createdAt":"2026-12-10T01:00:00Z"}}}
                        ]
                    }"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let bsky = BlueskyConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 0),
            BlueskyCollectionBounds::default(),
        )
        .expect("bsky");
        let ctx = exec_ctx("case-bsky-h3");

        // 1. Rejects invalid AT-URI and invalid CID explicitly.
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("baduri.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("badcid.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));

        // 2. Unknown fields tolerated, malformed timestamp marked Unavailable (never replaced with collected_at),
        //    and posts are deterministically sorted (`3k2a1` before `3k2z9`).
        let out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("det-secret-actor.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("normalized out");
        let snap1 = out.snapshot.expect("snap");
        assert_eq!(snap1.posts.len(), 2);
        assert!(snap1.posts[0].post_id.ends_with("/3k2a1"));
        assert!(snap1.posts[1].post_id.ends_with("/3k2z9"));
        assert!(matches!(
            snap1.posts[1].published_at,
            SourceTimestamp::Unavailable {
                reason: anviksha_core::TimestampUnavailableReason::UnparseableOriginalFormat
            }
        ));

        // 3. Incompatible snapshot comparison rejected (different target locator & reversed collected_at).
        let mut diff_target = snap1.clone();
        diff_target.target_locator =
            SourceLocator::url("https://bsky.app/profile/other.bsky.social").expect("loc");
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("det-secret-actor.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1.clone()),
                    comparison_snapshot: Some(diff_target),
                },
            )
            .await,
            Err(ConnectorError::InvalidInput { .. })
        ));

        let mut earlier_snap = snap1.clone();
        earlier_snap.collected_at = ts("2026-12-10T00:00:00Z");
        assert!(matches!(
            bsky.collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("det-secret-actor.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1.clone()),
                    comparison_snapshot: Some(earlier_snap),
                },
            )
            .await,
            Err(ConnectorError::InvalidInput { .. })
        ));

        // Compatible later snapshot with a new post detects newly observed item without confirming deletion.
        let mut later_snap = snap1.clone();
        later_snap.snapshot_id = "bsky-snap-later".to_owned();
        later_snap.collected_at = ts("2026-12-12T12:00:00Z");
        let mut new_post = later_snap.posts[0].clone();
        new_post.post_id = "at://did:plc:det123/app.bsky.feed.post/3k2new1".to_owned();
        later_snap.posts.push(new_post);
        let cmp_out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("det-secret-actor.bsky.social").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1),
                    comparison_snapshot: Some(later_snap),
                },
            )
            .await
            .expect("compatible comparison succeeds");
        assert!(cmp_out.notes.iter().any(|n| n.contains("newly observed")));

        // 4. Registry diagnostics never leak raw search targets or credentials.
        let mut reg = ConnectorRegistry::new();
        reg.register_deep(Arc::new(bsky)).expect("reg");
        let diags = reg.list_diagnostics();
        assert_eq!(diags.len(), 1);
        let diag_dbg = format!("{diags:?}");
        assert!(!diag_dbg.contains("det-secret-actor.bsky.social"));
        assert!(!diag_dbg.contains("baduri.bsky.social"));
    }

    #[tokio::test]
    #[ignore = "opt-in live public.api.bsky.app smoke check (requires external internet access)"]
    async fn bluesky_live_public_appview_smoke_test() {
        let bsky = BlueskyConnector::new(
            HttpRequestConfig::default(),
            None,
            BlueskyCollectionBounds {
                feed_page_limit: 5,
                max_feed_pages: 1,
                ..BlueskyCollectionBounds::default()
            },
        )
        .expect("live bluesky connector");

        let hc = bsky.health_check().await.expect("health");
        assert!(matches!(
            hc.status,
            ConnectorStatus::Active | ConnectorStatus::Limited
        ));

        let ctx = exec_ctx("case-live-smoke");
        let out = bsky
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("bsky.app").expect("bsky.app handle"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("live bsky.app post discovery");
        let snap = out.snapshot.expect("live snapshot");
        assert!(!snap.posts.is_empty());
    }

    #[tokio::test]
    async fn mastodon_profile_status_link_pagination_visibility_and_engagement() {
        let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
        let base_clone = Arc::clone(&base_holder);
        let fallback_v1 = Arc::new(AtomicUsize::new(0));
        let fv1_clone = Arc::clone(&fallback_v1);

        let (mock_url, _) = spawn_mock_http(move |_count, req| {
            let line = req.lines().next().unwrap_or("");
            let base = base_clone.lock().map(|g| g.clone()).unwrap_or_default();
            if line.contains("/api/v2/instance") {
                if fv1_clone.fetch_add(1, Ordering::SeqCst) == 0 {
                    return MockResponse {
                        status_line: "404 Not Found",
                        extra_headers: vec![],
                        body: "{}".to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"domain":"mastodon.example","version":"4.2.0"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/instance") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"uri":"mastodon.example","version":"3.5.0"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            // Simulate lookup needing v2/search fallback when unauthenticated (`401`).
            if line.contains("/api/v1/accounts/lookup") {
                if req.contains("Bearer masto-tok-test") {
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![],
                        body: r#"{
                            "id":"101",
                            "username":"alice",
                            "acct":"alice",
                            "display_name":"Alice Masto",
                            "note":"<p>Public bio line &amp; <b>research</b></p>",
                            "url":"https://mastodon.example/@alice",
                            "avatar":"https://cdn.mastodon.example/avatar.png",
                            "header":"https://cdn.mastodon.example/header.png",
                            "created_at":"2023-05-01T00:00:00.000Z",
                            "followers_count":51,
                            "following_count":12,
                            "statuses_count":3,
                            "unknownExtraField":"ignored"
                        }"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                return MockResponse {
                    status_line: "401 Unauthorized",
                    extra_headers: vec![],
                    body: r#"{"error":"The access token is invalid"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v2/search") && line.contains("q=alice") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"accounts":[{
                        "id":"101",
                        "username":"alice",
                        "acct":"alice",
                        "display_name":"Alice Masto",
                        "note":"<p>Public bio line &amp; <b>research</b></p>",
                        "url":"https://mastodon.example/@alice",
                        "avatar":"https://cdn.mastodon.example/avatar.png",
                        "header":"https://cdn.mastodon.example/header.png",
                        "created_at":"2023-05-01T00:00:00.000Z",
                        "followers_count":51,
                        "following_count":12,
                        "statuses_count":3
                    }]}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/accounts/101/statuses") {
                if line.contains("max_id=p2") {
                    let link_val: &'static str = Box::leak(
                        format!("<{base}/api/v1/accounts/101/statuses?max_id=p2>; rel=\"next\"")
                            .into_boxed_str(),
                    );
                    // Includes duplicate ID "501" + private/direct statuses that MUST be dropped!
                    return MockResponse {
                        status_line: "200 OK",
                        extra_headers: vec![("Link", link_val)],
                        body: r#"[
                            {
                                "id":"501",
                                "created_at":"2026-12-10T10:00:00Z",
                                "visibility":"public",
                                "content":"<p>Duplicate should skip</p>",
                                "account":{"id":"101","username":"alice","acct":"alice"}
                            },
                            {
                                "id":"502",
                                "created_at":"2026-12-10T09:00:00+02:00",
                                "visibility":"unlisted",
                                "language":"en",
                                "url":"https://mastodon.example/@alice/502",
                                "replies_count":1,
                                "reblogs_count":2,
                                "favourites_count":4,
                                "content":"<p>Unlisted status two</p>",
                                "account":{"id":"101","username":"alice","acct":"alice"},
                                "media_attachments":[{"id":"att2","type":"video","url":"https://cdn.mastodon.example/clip.mp4","description":"Clip"}]
                            },
                            {
                                "id":"503",
                                "created_at":"2026-12-10T08:00:00Z",
                                "visibility":"private",
                                "content":"<p>SECRET FOLLOWERS ONLY</p>",
                                "account":{"id":"101","username":"alice","acct":"alice"}
                            },
                            {
                                "id":"504",
                                "created_at":"2026-12-10T07:00:00Z",
                                "visibility":"direct",
                                "content":"<p>SECRET DM CONTENT</p>",
                                "account":{"id":"101","username":"alice","acct":"alice"}
                            }
                        ]"#.to_owned(),
                        delay: Duration::ZERO,
                    };
                }
                let link_val: &'static str = Box::leak(
                    format!("<{base}/api/v1/accounts/101/statuses?max_id=p2>; rel=\"next\"")
                        .into_boxed_str(),
                );
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![
                        ("Link", link_val),
                        ("X-RateLimit-Remaining", "299"),
                    ],
                    body: r#"[
                        {
                            "id":"501",
                            "created_at":"2026-12-10T10:00:00Z",
                            "visibility":"public",
                            "language":"en",
                            "url":"https://mastodon.example/@alice/501",
                            "replies_count":2,
                            "reblogs_count":5,
                            "favourites_count":9,
                            "content":"<p>First public Mastodon post<br/>line 2</p>",
                            "account":{"id":"101","username":"alice","acct":"alice"},
                            "media_attachments":[{"id":"att1","type":"image","url":"https://cdn.mastodon.example/img1.jpg","description":"Diagram"}]
                        }
                    ]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/statuses/501/context") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "ancestors":[],
                        "descendants":[
                            {
                                "id":"601",
                                "created_at":"2026-12-10T10:05:00Z",
                                "in_reply_to_id":"501",
                                "visibility":"public",
                                "url":"https://mastodon.example/@bob/601",
                                "content":"<p>Public reply 1</p>",
                                "account":{"id":"202","username":"bob","acct":"bob@other.example"}
                            },
                            {
                                "id":"602",
                                "created_at":"2026-12-10T10:06:00Z",
                                "in_reply_to_id":"601",
                                "visibility":"public",
                                "url":"https://mastodon.example/@carol/602",
                                "content":"<p>Nested reply 2</p>",
                                "account":{"id":"203","username":"carol","acct":"carol"}
                            },
                            {
                                "id":"603",
                                "created_at":"2026-12-10T10:07:00Z",
                                "in_reply_to_id":"501",
                                "visibility":"private",
                                "content":"<p>PRIVATE REPLY MUST NOT LEAK</p>",
                                "account":{"id":"204","username":"priv","acct":"priv"}
                            }
                        ]
                    }"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/statuses/501/favourited_by") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"[{"id":"301","username":"liker","acct":"liker"}]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/statuses/501/reblogged_by") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"[{"id":"302","username":"booster","acct":"booster"}]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/statuses/501") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "id":"501",
                        "created_at":"2026-12-10T10:00:00Z",
                        "visibility":"public",
                        "language":"en",
                        "url":"https://mastodon.example/@alice/501",
                        "replies_count":2,
                        "reblogs_count":5,
                        "favourites_count":9,
                        "content":"<p>First public Mastodon post</p>",
                        "account":{"id":"101","username":"alice","acct":"alice"}
                    }"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/statuses/999") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{
                        "id":"999",
                        "created_at":"2026-12-10T11:00:00Z",
                        "visibility":"private",
                        "content":"<p>PRIVATE ROOT MUST BLOCK</p>",
                        "account":{"id":"101","username":"alice","acct":"alice"}
                    }"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;
        *base_holder.lock().expect("lock") = mock_url.clone();

        let masto = MastodonConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(1000, 1),
            MastodonCollectionBounds {
                status_page_limit: 5,
                max_status_pages: 4,
                ..MastodonCollectionBounds::default()
            },
            Some("mastodon.example"),
            &["mastodon.example"],
            None,
        )
        .expect("mastodon mock");

        assert_eq!(masto.status(), ConnectorStatus::Limited);
        let hc = masto.health_check().await.expect("health v1 fallback");
        assert_eq!(hc.status, ConnectorStatus::Active);

        let ctx = exec_ctx("case-masto-1");

        // 1. Account lookup falls back cleanly on 401 -> /api/v2/search, paginates Link headers,
        //    eliminates duplicates, stops on repeated Link, excludes private/direct statuses.
        let out = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::profile_url("https://mastodon.example/@alice")
                        .expect("url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("mastodon profile collect");
        let snap = out.snapshot.expect("snap");
        assert_eq!(snap.posts.len(), 2);
        let snap_dbg = format!("{snap:?}");
        assert!(!snap_dbg.contains("SECRET FOLLOWERS ONLY"));
        assert!(!snap_dbg.contains("SECRET DM CONTENT"));
        let comp = snap.completeness.expect("completeness");
        assert!(!comp.completed);
        assert!(comp.duplicates_skipped >= 1);
        assert!(comp
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("repeated Link") || r.contains("non-public")));

        // Media references stay reference-only (download disabled) and HTML bio is decoded cleanly.
        assert!(snap
            .media_references
            .iter()
            .all(|m| !m.download_permitted_by_source && m.downloaded_evidence.is_none()));
        assert!(snap.posts[0]
            .content_text
            .as_deref()
            .is_some_and(|t| t.contains("First public Mastodon post\nline 2")));

        // 2. Context collection preserves parent/root relationships and drops private reply `603`.
        let thread_out = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicCommentCollection,
                    target: SearchInput::post_url("https://mastodon.example/@alice/501")
                        .expect("post url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("mastodon thread");
        let t_snap = thread_out.snapshot.expect("thread snap");
        assert_eq!(t_snap.comments.len(), 2);
        assert!(t_snap.comments.iter().any(|c| {
            c.comment_id == "mastodon:mastodon.example:602"
                && c.parent_comment_id.as_deref() == Some("mastodon:mastodon.example:601")
                && c.post_id == "mastodon:mastodon.example:501"
        }));
        assert!(!format!("{t_snap:?}").contains("PRIVATE REPLY MUST NOT LEAK"));

        // 3. Engagement collection preserves counts & actors WITHOUT fabricating actor timestamps.
        let eng_out = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicEngagementCollection,
                    target: SearchInput::post_url(
                        "https://mastodon.example/users/alice/statuses/501",
                    )
                    .expect("users status url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("mastodon engagement");
        let e_snap = eng_out.snapshot.expect("eng snap");
        let eng = e_snap.posts[0].engagement.as_ref().expect("engagement");
        assert_eq!(eng.likes_count, Some(9));
        assert_eq!(eng.shares_count, Some(5));
        assert_eq!(eng.like_timestamps_status, FindingStatus::Unavailable);
        assert_eq!(eng.engagement_records.len(), 2);
        assert!(eng.engagement_records.iter().all(|r| matches!(
            r.action_timestamp,
            SourceTimestamp::Unavailable {
                reason: anviksha_core::TimestampUnavailableReason::NotExposedBySource
            }
        )));

        // 4. Direct query for private root status returns Restricted cleanly without content leakage.
        let priv_out = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::post_url("https://mastodon.example/@alice/999")
                        .expect("priv post"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("private outcome");
        assert_eq!(priv_out.status, FindingStatus::Restricted);
        assert!(priv_out.snapshot.is_none());
        assert!(!format!("{priv_out:?}").contains("PRIVATE ROOT MUST BLOCK"));
    }

    #[tokio::test]
    async fn mastodon_security_ssrf_redirects_rate_limits_cancellation_timestamps_and_snapshots() {
        // 1. Rejects invalid federated instance hostnames, loopback, IPs, ports, creds.
        for bad_host in [
            "localhost",
            "127.0.0.1",
            "169.254.169.254",
            "foo.internal",
            "m.social:8443",
        ] {
            let bad_cfg = anviksha_config::MastodonConfig {
                default_instance: None,
                allowed_instances: vec![bad_host.to_owned()],
            };
            assert!(MastodonConnector::new(
                fast_http_config(500, 0),
                None,
                MastodonCollectionBounds::default(),
                Some(&bad_cfg),
                None,
            )
            .is_err());
        }
        assert!(MastodonConnector::new_loopback_mock(
            "http://169.254.169.254:80",
            fast_http_config(500, 0),
            MastodonCollectionBounds::default(),
            None,
            &["mastodon.example"],
            None,
        )
        .is_err());

        let (mock_url, _) = spawn_mock_http(|_count, req| {
            let line = req.lines().next().unwrap_or("");
            if line.contains("/api/v2/instance") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"domain":"mastodon.example"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("acct=redir") {
                return MockResponse {
                    status_line: "302 Found",
                    extra_headers: vec![("Location", "http://169.254.169.254/latest")],
                    body: String::new(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("acct=rate") {
                return MockResponse {
                    status_line: "429 Too Many Requests",
                    extra_headers: vec![("Retry-After", "60")],
                    body: "{}".to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("acct=badlink") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"id":"77","username":"badlink","acct":"badlink"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/accounts/77/statuses") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![("Link", "<https://attacker.other/api/v1/steal>; rel=\"next\"")],
                    body: r#"[{"id":"771","created_at":"not-a-ts","visibility":"public","content":"<p>Ok</p>","account":{"id":"77","username":"badlink","acct":"badlink"}}]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("acct=good") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"id":"88","username":"good","acct":"good","created_at":"invalid-ts"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/api/v1/accounts/88/statuses") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"[
                        {"id":"882","created_at":"bad-timestamp","visibility":"public","content":"<p>B</p>","account":{"id":"88","username":"good","acct":"good"}},
                        {"id":"881","created_at":"2026-12-10T01:00:00Z","visibility":"public","content":"<p>A</p>","account":{"id":"88","username":"good","acct":"good"}}
                    ]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let secret_tok = SecretString::new("masto-super-secret-token-xyz").expect("tok");
        let masto = MastodonConnector::new_loopback_mock(
            &mock_url,
            fast_http_config(500, 1),
            MastodonCollectionBounds::default(),
            Some("mastodon.example"),
            &["mastodon.example"],
            Some(secret_tok),
        )
        .expect("masto mock");
        let _ = masto.health_check().await.expect("hc");
        let ctx = exec_ctx("case-masto-sec");

        // Unallowlisted federated instance rejected cleanly without outbound request.
        assert!(matches!(
            masto
                .collect_deep(
                    &ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::profile_url("https://unconfigured.social/@alice")
                            .expect("url"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));

        // HTTP 302 redirect rejected safely.
        assert!(matches!(
            masto
                .collect_deep(
                    &ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("redir").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::HttpTransport { .. })
        ));

        // HTTP 429 Retry-After > max_backoff returns RateLimited & increments metrics.
        assert!(matches!(
            masto
                .collect_deep(
                    &ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("rate").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::RateLimited {
                retry_after_secs: Some(60),
                ..
            })
        ));

        // Cross-host Link rel="next" header rejected strictly.
        assert!(matches!(
            masto
                .collect_deep(
                    &ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("badlink").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));

        // Pre-cancelled context aborts cleanly before sending HTTP calls.
        let (c_tx, c_rx) = tokio::sync::watch::channel(true);
        let _ = &c_tx;
        let mut cancel_ctx = ctx.clone();
        cancel_ctx.cancel = Some(c_rx);
        assert!(matches!(
            masto
                .collect_deep(
                    &cancel_ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("good").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));

        // Valid collect preserves malformed timestamp as Unavailable and deterministically sorts `881` < `882`.
        let out = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("good").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("good out");
        let snap1 = out.snapshot.expect("snap1");
        assert_eq!(snap1.posts.len(), 2);
        assert!(snap1.posts[0].post_id.ends_with(":881"));
        assert!(snap1.posts[1].post_id.ends_with(":882"));
        assert!(matches!(
            snap1.posts[1].published_at,
            SourceTimestamp::Unavailable {
                reason: anviksha_core::TimestampUnavailableReason::UnparseableOriginalFormat
            }
        ));

        // Snapshot comparison rejects cross-case / reversed chronology and never claims ConfirmedDeleted.
        let cross_ctx = exec_ctx("case-masto-other");
        assert!(matches!(
            masto
                .collect_deep(
                    &cross_ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                        target: SearchInput::username("good").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: Some(snap1.clone()),
                        comparison_snapshot: Some(snap1.clone()),
                    },
                )
                .await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));

        let mut snap_later = snap1.clone();
        snap_later.snapshot_id = "masto-snap-later".to_owned();
        snap_later.collected_at = ts("2026-12-12T12:00:00Z");
        snap_later.posts.pop(); // `882` missing in later snapshot
        let cmp = masto
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("good").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1),
                    comparison_snapshot: Some(snap_later),
                },
            )
            .await
            .expect("cmp ok");
        let hist = cmp.historical_activity.expect("hist");
        assert!(matches!(
            hist.integrity_state,
            anviksha_core::HistoricalIntegrityState::NoLongerVisible { .. }
        ));
        assert!(!hist.integrity_state.is_confirmed_deleted());

        // Diagnostics redact secrets & targets.
        let diag = masto.diagnostics();
        let diag_dbg = format!("{diag:?}");
        assert!(diag.rate_limit_total >= 1);
        assert!(!diag_dbg.contains("masto-super-secret-token-xyz"));
        assert!(!diag_dbg.contains("badlink"));
    }

    #[tokio::test]
    #[ignore = "opt-in live mastodon.social public endpoint smoke check (requires internet access)"]
    async fn mastodon_live_public_instance_smoke_test() {
        let cfg = anviksha_config::MastodonConfig {
            default_instance: Some("mastodon.social".to_owned()),
            allowed_instances: vec!["mastodon.social".to_owned()],
        };
        let masto = MastodonConnector::new(
            HttpRequestConfig::default(),
            None,
            MastodonCollectionBounds {
                status_page_limit: 5,
                max_status_pages: 1,
                ..MastodonCollectionBounds::default()
            },
            Some(&cfg),
            None,
        )
        .expect("live masto");
        let hc = masto.health_check().await.expect("hc");
        assert!(matches!(
            hc.status,
            ConnectorStatus::Active | ConnectorStatus::Limited
        ));
    }

    #[tokio::test]
    async fn reddit_oauth_profile_post_comment_tree_subreddit_and_redaction() {
        let token_calls = Arc::new(AtomicUsize::new(0));
        let token_calls_srv = Arc::clone(&token_calls);

        let (base_url, _) = spawn_mock_http(move |_n, req| {
            let line = req.lines().next().unwrap_or("");
            if line.starts_with("POST /api/v1/access_token") {
                assert!(req.contains("Authorization: Basic ") || req.contains("authorization: Basic "));
                assert!(req.contains("grant_type=client_credentials"));
                let call_idx = token_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: format!(
                        r#"{{"access_token":"secret-bearer-token-{call_idx}","token_type":"bearer","expires_in":3600,"scope":"*"}}"#
                    ),
                    delay: Duration::ZERO,
                };
            }
            assert!(
                req.contains("Authorization: Bearer secret-bearer-token-")
                    || req.contains("authorization: Bearer secret-bearer-token-")
            );
            if line.contains("/user/alice_dev/about") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![
                        ("x-ratelimit-remaining", "98.0"),
                        ("x-ratelimit-reset", "42"),
                    ],
                    body: r#"{"kind":"t2","data":{"id":"u123","name":"alice_dev","created_utc":1600000000.0,"link_karma":510,"comment_karma":890,"total_karma":1400,"verified":true,"is_suspended":false,"icon_img":"https://styles.redditmedia.com/avatar.png","subreddit":{"title":"Alice Dev","public_description":"Rust & OSINT","subscribers":12}}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/alice_dev/submitted") && !line.contains("after=") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"Listing","data":{"after":"t3_p1","children":[{"kind":"t3","data":{"id":"p1","author":"alice_dev","author_fullname":"t2_u123","subreddit_name_prefixed":"r/rust","title":"Public Rust Post","selftext":"Hello from page 1","permalink":"/r/rust/comments/p1/public_rust_post/","url":"https://i.redd.it/example.png","thumbnail":"https://b.thumbs.redditmedia.com/t1.jpg","is_video":false,"created_utc":1700000100.0,"score":42,"upvote_ratio":0.95,"num_comments":2,"locked":false,"over_18":false,"removed_by_category":null}}]}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/alice_dev/submitted") && line.contains("after=t3_p1") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"p2","author":"[deleted]","subreddit_name_prefixed":"r/rust","title":"Old Thread","selftext":"[deleted]","permalink":"/r/rust/comments/p2/old_thread/","created_utc":1700000200.0,"score":5,"upvote_ratio":0.8,"num_comments":0,"locked":true,"removed_by_category":"deleted"}}]}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/alice_dev/comments") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"Listing","data":{"after":null,"children":[{"kind":"t1","data":{"id":"c1","link_id":"t3_p1","parent_id":"t3_p1","author":"alice_dev","body":"Top-level comment text","permalink":"/r/rust/comments/p1/public_rust_post/c1/","created_utc":1700000300.0,"score":9}}]}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/comments/p1") {
                // Comment tree with nested child + duplicate id + 'more' truncation marker
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"[
                        {"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"p1","author":"alice_dev","subreddit_name_prefixed":"r/rust","title":"Thread Root","selftext":"Post body","permalink":"/r/rust/comments/p1/thread_root/","created_utc":1700000100.0,"score":42,"upvote_ratio":0.95,"num_comments":4}}]}},
                        {"kind":"Listing","data":{"after":null,"children":[
                            {"kind":"t1","data":{"id":"c1","link_id":"t3_p1","parent_id":"t3_p1","author":"bob","body":"Parent reply","permalink":"/r/rust/comments/p1/thread_root/c1/","created_utc":1700000400.0,"score":7,"replies":{"kind":"Listing","data":{"after":null,"children":[
                                {"kind":"t1","data":{"id":"c2","link_id":"t3_p1","parent_id":"t1_c1","author":"carol","body":"Nested reply","permalink":"/r/rust/comments/p1/thread_root/c2/","created_utc":1700000500.0,"score":3,"replies":""}},
                                {"kind":"t1","data":{"id":"c1","link_id":"t3_p1","parent_id":"t3_p1","author":"bob","body":"Duplicate","permalink":"/r/rust/comments/p1/thread_root/c1/","created_utc":1700000400.0,"score":7}},
                                {"kind":"t1","data":{"id":"c3","link_id":"t3_p1","parent_id":"t1_c1","author":"dave","body":"[removed]","removed_by_category":"moderator","permalink":"/r/rust/comments/p1/thread_root/c3/","created_utc":1700000600.0,"score":1}}
                            ]}}}},
                            {"kind":"more","data":{"children":["c4","c5"]}}
                        ]}}
                    ]"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/r/rust/about") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"t5","data":{"id":"2qh3l","display_name":"rust","display_name_prefixed":"r/rust","title":"The Rust Programming Language","public_description":"A place for all things related to Rust","subscribers":250000,"active_user_count":420,"created_utc":1359000000.0,"over18":false,"quarantine":false,"subreddit_type":"public","icon_img":"https://styles.redditmedia.com/rust_icon.png"}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/r/rust/new") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"p99","author":"rustacean","subreddit_name_prefixed":"r/rust","title":"Subreddit Post","selftext":"Subreddit selftext","permalink":"/r/rust/comments/p99/sub_post/","created_utc":1700000700.0,"score":15,"num_comments":0}}]}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/r/privatesub/about") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"t5","data":{"id":"2priv","display_name":"privatesub","subreddit_type":"private"}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: r#"{"message":"Not Found","error":404}"#.to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let unconfigured = RedditConnector::new_loopback_mock(
            format!("{base_url}/api/v1/access_token"),
            &base_url,
            fast_http_config(1500, 0),
            RedditCollectionBounds::default(),
            true,
            None,
            None,
            Some("linux:anviksha-test:0.1 (by /u/test)"),
        )
        .expect("api required connector");
        assert_eq!(unconfigured.status(), ConnectorStatus::ApiRequired);

        let cid = SecretString::new("reddit-client-id-secret-xyz").expect("cid");
        let csec = SecretString::new("reddit-client-secret-999").expect("csec");
        let reddit = RedditConnector::new_loopback_mock(
            format!("{base_url}/api/v1/access_token"),
            &base_url,
            fast_http_config(2000, 0),
            RedditCollectionBounds::default(),
            true,
            Some(cid),
            Some(csec),
            Some("linux:anviksha-test:0.1 (by /u/test)"),
        )
        .expect("reddit mock");
        assert_eq!(reddit.status(), ConnectorStatus::Limited);

        let ctx = exec_ctx("case-reddit-1");

        // 1. User profile + paginated submissions + comments + deleted author preservation.
        let prof_out = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicCommentCollection,
                    target: SearchInput::profile_url("https://www.reddit.com/user/alice_dev")
                        .expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("user profile ok");
        assert_eq!(reddit.status(), ConnectorStatus::Active);
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        let snap = prof_out.snapshot.expect("snap");
        assert_eq!(snap.posts.len(), 2);
        assert_eq!(snap.comments.len(), 1);
        assert!(snap.posts[0]
            .engagement
            .as_ref()
            .expect("eng")
            .engagement_records
            .is_empty());
        assert_eq!(
            snap.posts[0]
                .engagement
                .as_ref()
                .expect("eng")
                .like_timestamps_status,
            FindingStatus::Unavailable
        );
        // Post p2 deleted by author withholds selftext without fabricating recovered content
        let p2 = snap
            .posts
            .iter()
            .find(|p| p.post_id == "reddit:t3_p2")
            .expect("p2");
        assert!(!p2
            .content_text
            .as_deref()
            .unwrap_or("")
            .contains("[deleted]"));
        assert!(snap.completeness.as_ref().expect("comp").completed);

        // 2. Post comment tree verifies cached token reuse (token_calls still 1), parent/root chain,
        //    duplicate skipping, [removed] withholding, and 'more' truncation completeness=false!
        let thread_out = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicCommentCollection,
                    target: SearchInput::post_url(
                        "https://old.reddit.com/r/rust/comments/p1/thread_root/",
                    )
                    .expect("post url"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("thread ok");
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        let tsnap = thread_out.snapshot.expect("tsnap");
        assert_eq!(tsnap.comments.len(), 3);
        let nested_c2 = tsnap
            .comments
            .iter()
            .find(|c| c.comment_id == "reddit:t1_c2")
            .expect("c2");
        assert_eq!(nested_c2.post_id, "reddit:t3_p1");
        assert_eq!(nested_c2.parent_comment_id.as_deref(), Some("reddit:t1_c1"));
        let removed_c3 = tsnap
            .comments
            .iter()
            .find(|c| c.comment_id == "reddit:t1_c3")
            .expect("c3");
        assert!(removed_c3.comment_text.is_none());
        let tcomp = tsnap.completeness.as_ref().expect("tcomp");
        assert!(!tcomp.completed);
        assert_eq!(tcomp.duplicates_skipped, 1);

        // 3. Subreddit public discovery & private subreddit restriction.
        let sub_out = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::profile_url("https://www.reddit.com/r/rust").expect("r"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("sub ok");
        assert_eq!(sub_out.snapshot.expect("sub snap").posts.len(), 1);

        let priv_out = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::profile_url("https://www.reddit.com/r/privatesub")
                        .expect("priv"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("priv restricted");
        assert_eq!(priv_out.status, FindingStatus::Restricted);

        // 4. Secret & PII redaction across Debug and diagnostics.
        let dbg_conn = format!("{reddit:?}");
        let dbg_diag = format!("{:?}", reddit.diagnostics());
        assert!(!dbg_conn.contains("reddit-client-id-secret-xyz"));
        assert!(!dbg_conn.contains("reddit-client-secret-999"));
        assert!(!dbg_conn.contains("secret-bearer-token-1"));
        assert!(!dbg_diag.contains("reddit-client-id-secret-xyz"));
        assert!(!dbg_diag.contains("reddit-client-secret-999"));
        assert!(!dbg_diag.contains("secret-bearer-token-1"));
    }

    #[tokio::test]
    async fn reddit_security_token_refresh_rate_limit_cancel_timestamps_and_snapshots() {
        let token_calls = Arc::new(AtomicUsize::new(0));
        let token_calls_srv = Arc::clone(&token_calls);
        let retry_hits = Arc::new(AtomicUsize::new(0));
        let retry_hits_srv = Arc::clone(&retry_hits);

        let (base_url, _) = spawn_mock_http(move |_n, req| {
            let line = req.lines().next().unwrap_or("");
            if line.starts_with("POST /api/v1/access_token") {
                let idx = token_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                // Token 1 expires immediately (expires_in=1 -> effective 0s after safety margin), causing refresh!
                let exp = if idx == 1 { 1 } else { 3600 };
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: format!(
                        r#"{{"access_token":"tok-refresh-{idx}","token_type":"bearer","expires_in":{exp}}}"#
                    ),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/ratelimited/about") {
                retry_hits_srv.fetch_add(1, Ordering::SeqCst);
                return MockResponse {
                    status_line: "429 Too Many Requests",
                    extra_headers: vec![("Retry-After", "0")],
                    body: r#"{"message":"Too Many Requests"}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/slowuser/about") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"t2","data":{"name":"slowuser","created_utc":1600000000.0}}"#.to_owned(),
                    delay: Duration::from_millis(400),
                };
            }
            if line.contains("/user/badloop/about") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"t2","data":{"name":"badloop","created_utc":-5.0}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            if line.contains("/user/badloop/submitted") {
                return MockResponse {
                    status_line: "200 OK",
                    extra_headers: vec![],
                    body: r#"{"kind":"Listing","data":{"after":"t3_repeat","children":[{"kind":"t3","data":{"id":"z2","author":"badloop","subreddit_name_prefixed":"r/test","title":"Second ID","selftext":"Body 2","permalink":"/r/test/comments/z2/b/","created_utc":-100.0,"score":1}},{"kind":"t3","data":{"id":"z1","author":"badloop","subreddit_name_prefixed":"r/test","title":"First ID","selftext":"Original Text","permalink":"/r/test/comments/z1/a/","created_utc":1700000000.0,"score":2}}]}}"#.to_owned(),
                    delay: Duration::ZERO,
                };
            }
            MockResponse {
                status_line: "404 Not Found",
                extra_headers: vec![],
                body: "{}".to_owned(),
                delay: Duration::ZERO,
            }
        })
        .await;

        let reddit = RedditConnector::new_loopback_mock(
            format!("{base_url}/api/v1/access_token"),
            &base_url,
            fast_http_config(800, 1),
            RedditCollectionBounds {
                max_listing_pages: 3,
                ..RedditCollectionBounds::default()
            },
            true,
            Some(SecretString::new("cid-sec").expect("c")),
            Some(SecretString::new("csec-sec").expect("s")),
            Some("linux:anviksha-sec:0.1 (by /u/sec)"),
        )
        .expect("reddit mock");

        let ctx = exec_ctx("case-reddit-sec");

        // 1. Token 1 has expires_in=1 -> effective 0 -> next call refreshes OAuth token cleanly.
        let r1 = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("missing_user").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("404 ok");
        assert_eq!(r1.status, FindingStatus::NotFound);

        // 2. Repeated `after` cursor halts safely, negative created_utc stays Unavailable,
        //    and posts are deterministically sorted `z1` < `z2`.
        let r2 = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                    target: SearchInput::username("badloop").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: None,
                    comparison_snapshot: None,
                },
            )
            .await
            .expect("badloop ok");
        assert_eq!(token_calls.load(Ordering::SeqCst), 2);
        let snap1 = r2.snapshot.expect("snap1");
        assert!(!snap1.completeness.as_ref().expect("comp").completed);
        assert_eq!(snap1.posts[0].post_id, "reddit:t3_z1");
        assert_eq!(snap1.posts[1].post_id, "reddit:t3_z2");
        assert!(matches!(
            snap1.posts[1].published_at,
            SourceTimestamp::Unavailable {
                reason: anviksha_core::TimestampUnavailableReason::UnparseableOriginalFormat
            }
        ));

        // 3. HTTP 429 retry exhaustion surfaces RateLimited and increments diagnostics.
        assert!(matches!(
            reddit
                .collect_deep(
                    &ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("ratelimited").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::RateLimited { .. })
        ));
        assert_eq!(retry_hits.load(Ordering::SeqCst), 2);
        assert!(reddit.diagnostics().rate_limit_total >= 1);

        // 4. Cancellation aborts in-flight request safely.
        let (tx, rx) = tokio::sync::watch::channel(false);
        let cancel_ctx = ConnectorExecutionContext {
            case_id: CaseId::new("case-reddit-sec").expect("c"),
            investigator_id: InvestigatorId::new("inv-1").expect("i"),
            collected_at: ts("2026-12-11T12:00:00Z"),
            request_origin: RequestOrigin::Cli,
            cancel: Some(rx),
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = tx.send(true);
        });
        assert!(matches!(
            reddit
                .collect_deep(
                    &cancel_ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::PublicPostDiscovery,
                        target: SearchInput::username("slowuser").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: None,
                        comparison_snapshot: None,
                    },
                )
                .await,
            Err(ConnectorError::ProviderUnavailable { .. })
        ));

        // 5. Snapshot comparison enforces case isolation and classifies absence as NoLongerVisible (NEVER ConfirmedDeleted).
        let cross_ctx = exec_ctx("case-reddit-other");
        assert!(matches!(
            reddit
                .collect_deep(
                    &cross_ctx,
                    &DeepCollectionQuery {
                        capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                        target: SearchInput::username("badloop").expect("u"),
                        allow_media_download: false,
                        prior_snapshot: Some(snap1.clone()),
                        comparison_snapshot: Some(snap1.clone()),
                    },
                )
                .await,
            Err(ConnectorError::ProviderRestricted { .. })
        ));

        let mut snap_later = snap1.clone();
        snap_later.snapshot_id = "reddit-snap-later".to_owned();
        snap_later.collected_at = ts("2026-12-12T12:00:00Z");
        snap_later.posts.pop(); // z2 no longer visible
        let cmp = reddit
            .collect_deep(
                &ctx,
                &DeepCollectionQuery {
                    capability: DeepSearchCapabilityKind::ContentRevisionComparison,
                    target: SearchInput::username("badloop").expect("u"),
                    allow_media_download: false,
                    prior_snapshot: Some(snap1),
                    comparison_snapshot: Some(snap_later),
                },
            )
            .await
            .expect("cmp ok");
        let hist = cmp.historical_activity.expect("hist");
        assert!(matches!(
            hist.integrity_state,
            anviksha_core::HistoricalIntegrityState::NoLongerVisible { .. }
        ));
        assert!(!hist.integrity_state.is_confirmed_deleted());

        // 6. Export authorization boundary & invalid host/loopback SSRF guard.
        assert!(RedditConnector::new_loopback_mock(
            "https://evil.internal/token",
            "https://evil.internal",
            fast_http_config(500, 0),
            RedditCollectionBounds::default(),
            true,
            None,
            None,
            None,
        )
        .is_err());
    }

    #[tokio::test]
    #[ignore = "opt-in live Reddit OAuth2 smoke check (requires ANVIKSHA_REDDIT_* env vars & internet)"]
    async fn reddit_live_oauth_smoke_test() {
        let cfg = anviksha_config::load_from_process_env().expect("env config");
        let reddit = RedditConnector::new(
            HttpRequestConfig::default(),
            cfg.proxy.as_ref(),
            RedditCollectionBounds {
                listing_page_limit: 5,
                max_listing_pages: 1,
                ..RedditCollectionBounds::default()
            },
            cfg.reddit.as_ref(),
            cfg.credentials.reddit_client_id.clone(),
            cfg.credentials.reddit_client_secret.clone(),
        )
        .expect("reddit init");
        let hc = reddit.health_check().await.expect("hc");
        assert!(matches!(
            hc.status,
            ConnectorStatus::Active | ConnectorStatus::Limited | ConnectorStatus::ApiRequired
        ));
    }
}
