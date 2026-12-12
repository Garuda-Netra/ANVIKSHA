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

pub mod error;
pub mod input;
pub mod providers;
pub mod registry;
pub mod reliability;
pub mod result;
pub mod status;
pub mod traits;

pub use error::{ConnectorError, ConnectorResult};
pub use input::{SearchInput, SearchInputKind};
pub use providers::{
    EvidenceImportConnector, GitHubConnector, NvdConnector, PublicApiConfig,
    PublicJsonApiConnector, DEFAULT_GITHUB_API_BASE, DEFAULT_NVD_API_BASE,
};
pub use registry::{ConnectorListing, ConnectorRegistry};
pub use reliability::{
    HttpOutcome, HttpRequestConfig, RateLimitPolicy, ResilientHttpClient, RetryPolicy,
};
pub use result::{
    CommentSummary, ConnectorSearchOutcome, InfrastructureSummary, NormalizedPayload,
    NormalizedResult, PostSummary, ProfileSummary,
};
pub use status::{ConnectorCapability, ConnectorMetadata, ConnectorStatus, HealthCheckResult};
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
}
