//! End-to-end regression test proving every core ANVIKSHA workflow (Health, Cases,
//! Normal Search, Deep Search, Advanced Search / Intel Correlation & Review, Timeline,
//! Evidence Vault SHA-256 persistence, Reports, Audit Trail, CORS & SSRF controls)
//! operates end-to-end without authentication on loopback HTTP (`127.0.0.1`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anviksha_api::{
    build_router, ApiSecurityConfig, ApiState, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_IN_FLIGHT_REQUESTS, DEFAULT_REQUEST_TIMEOUT, LOCAL_OPERATOR_ID,
};
use anviksha_cli::backend::{DeepSearchRequest, DeepSearchScope};
use anviksha_cli::config::{CliApiConfig, CliApiConfigSpec};
use anviksha_cli::validation::{validate_extended_input, ExtendedInputKind, NormalInputKind};
use anviksha_cli::{ApiCliBackend, CliBackend, CliError};
use anviksha_config::{AppEnvironment, DatabaseConfig, EvidenceStorageConfig};
use anviksha_connectors::{
    BlueskyCollectionBounds, BlueskyConnector, ConnectorRegistry, EvidenceImportConnector,
    HttpRequestConfig, RateLimitPolicy, RetryPolicy, SearchInput,
};
use anviksha_core::{CaseId, EvidenceId};
use anviksha_engine::{InvestigationEngine, OutboundNetworkPolicy};
use anviksha_evidence::EvidenceVault;
use anviksha_security::{AuditDecision, PolicyEngine};
use anviksha_storage::{
    AuditRepository, DatabasePool, EvidenceMetadataRepository, StoragePoolConfig,
};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anviksha_noauth_e2e_{}_{}_{}",
            std::process::id(),
            seq,
            label
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

async fn spawn_mock_bluesky_server() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/xrpc/app.bsky.actor.getProfile",
            get(|| async {
                Json(json!({
                    "did": "did:plc:alicee2e123456",
                    "handle": "alice.bsky.social",
                    "displayName": "Alice E2E Investigator Target",
                    "description": "Public Bluesky profile for no-auth E2E regression",
                    "followersCount": 88,
                    "followsCount": 14,
                    "postsCount": 1,
                    "indexedAt": "2026-12-10T10:00:00Z"
                }))
            }),
        )
        .route(
            "/xrpc/app.bsky.feed.getAuthorFeed",
            get(|| async {
                Json(json!({
                    "feed": [{
                        "post": {
                            "uri": "at://did:plc:alicee2e123456/app.bsky.feed.post/3k2e2e1",
                            "cid": "bafyreie2epost1",
                            "author": { "did": "did:plc:alicee2e123456", "handle": "alice.bsky.social" },
                            "record": {
                                "text": "Observable E2E post from public timeline",
                                "createdAt": "2026-12-10T12:00:00Z"
                            },
                            "likeCount": 5,
                            "repostCount": 1,
                            "replyCount": 1
                        }
                    }]
                }))
            }),
        )
        .route(
            "/xrpc/app.bsky.feed.getPostThread",
            get(|| async {
                Json(json!({
                    "thread": {
                        "$type": "app.bsky.feed.defs#threadViewPost",
                        "post": {
                            "uri": "at://did:plc:alicee2e123456/app.bsky.feed.post/3k2e2e1",
                            "cid": "bafyreie2epost1",
                            "author": { "did": "did:plc:alicee2e123456", "handle": "alice.bsky.social" },
                            "record": {
                                "text": "Observable E2E post from public timeline",
                                "createdAt": "2026-12-10T12:00:00Z"
                            }
                        },
                        "replies": [{
                            "$type": "app.bsky.feed.defs#threadViewPost",
                            "post": {
                                "uri": "at://did:plc:bob999/app.bsky.feed.post/3k2reply1",
                                "cid": "bafyreireply1",
                                "author": { "did": "did:plc:bob999", "handle": "bob.bsky.social" },
                                "record": {
                                    "text": "Public reply observed on thread",
                                    "createdAt": "2026-12-10T12:05:00Z"
                                }
                            },
                            "replies": []
                        }]
                    }
                }))
            }),
        );

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind mock bluesky");
    let addr = listener.local_addr().expect("mock bluesky addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_investigation_workflows_run_without_authentication_while_preserving_security() {
    let tmp = TempWorkspace::new("full_workflows");
    let db_path = tmp.dir.join("anviksha_e2e.db");
    let vault_path = tmp.dir.join("vault");

    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let db_cfg = DatabaseConfig::from_url(&db_url, None).expect("db cfg");
    let pool = DatabasePool::connect(
        &db_cfg,
        false,
        StoragePoolConfig::for_backend(anviksha_config::DatabaseBackend::Sqlite),
    )
    .await
    .expect("connect sqlite");
    pool.migrate().await.expect("migrate");

    let storage_cfg = EvidenceStorageConfig::new(vault_path.to_string_lossy(), 16 * 1024 * 1024)
        .expect("storage cfg");
    let vault = EvidenceVault::new(&storage_cfg).expect("vault init");

    let (mock_bsky_url, bsky_handle) = spawn_mock_bluesky_server().await;
    let bsky = BlueskyConnector::new_loopback_mock(
        &mock_bsky_url,
        HttpRequestConfig {
            timeout: Duration::from_secs(3),
            retry: RetryPolicy {
                max_retries: 0,
                ..RetryPolicy::default()
            },
            rate_limit: RateLimitPolicy {
                min_interval: Duration::ZERO,
            },
            max_response_bytes: 1024 * 1024,
            user_agent: "ANVIKSHA-E2E/0.1".to_owned(),
        },
        BlueskyCollectionBounds::default(),
    )
    .expect("bluesky mock");

    let mut registry = ConnectorRegistry::new();
    registry
        .register_deep(Arc::new(bsky))
        .expect("register bluesky");
    registry
        .register_deep(Arc::new(
            EvidenceImportConnector::new(pool.clone()).expect("evidence import init"),
        ))
        .expect("register evidence import");

    let engine = Arc::new(InvestigationEngine::new(
        pool.clone(),
        vault,
        Arc::new(registry),
        PolicyEngine::new(AppEnvironment::Development),
        OutboundNetworkPolicy::public_internet_strict(),
    ));

    let sec = ApiSecurityConfig::new(
        AppEnvironment::Development,
        vec!["http://127.0.0.1:5173".to_owned()],
        DEFAULT_MAX_BODY_BYTES,
        DEFAULT_REQUEST_TIMEOUT,
        DEFAULT_MAX_IN_FLIGHT_REQUESTS,
    )
    .expect("api security");

    let state = ApiState::new(pool.clone(), Arc::clone(&engine), sec);
    state
        .ensure_local_operator()
        .await
        .expect("seed inv-local-operator");

    let api_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind anviksha-api");
    let api_addr = api_listener.local_addr().expect("api addr");
    let api_base = format!("http://{api_addr}");
    let app = build_router(state);
    let api_handle = tokio::spawn(async move {
        let _ = axum::serve(api_listener, app).await;
    });

    // Configure native CLI backend pointing directly at loopback REST API with ZERO credentials/tokens.
    let cli_cfg = CliApiConfig::try_new(CliApiConfigSpec {
        environment: AppEnvironment::Development,
        api_base_url: Some(api_base.clone()),
        allow_insecure_localhost_http: true,
        connect_timeout_secs: 3,
        request_timeout_secs: 5,
        max_response_bytes: 2 * 1024 * 1024,
    })
    .expect("cli cfg");
    let backend = ApiCliBackend::new(cli_cfg).expect("cli backend");

    // 1. Verify /api/v1/auth/session was completely removed (404), while /api/v1/health responds 200 without auth.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");
    let auth_session_resp = http
        .get(format!("{api_base}/api/v1/auth/session"))
        .send()
        .await
        .expect("send /auth/session");
    assert_eq!(auth_session_resp.status().as_u16(), 404);

    let health_resp = http
        .get(format!("{api_base}/api/v1/health"))
        .send()
        .await
        .expect("send /health");
    assert_eq!(health_resp.status().as_u16(), 200);

    // 2. Verify disallowed CORS origin is still strictly denied even without authentication.
    let bad_cors = http
        .get(format!("{api_base}/api/v1/cases"))
        .header("Origin", "https://attacker.example")
        .send()
        .await
        .expect("cors check");
    assert_eq!(bad_cors.status().as_u16(), 403);

    // 3. Create & select an investigation case directly through the API without login.
    let created_case = backend
        .create_case("case-e2e-1", "ANV-E2E-1", "Unauthenticated E2E Case")
        .expect("create case without login");
    assert_eq!(created_case.lead_investigator_id, LOCAL_OPERATOR_ID);

    let listed = backend.list_cases().expect("list cases");
    assert_eq!(listed.len(), 1);

    let case_id = CaseId::new("case-e2e-1").expect("case id");
    backend.select_case(&case_id).expect("select case");

    // 4. Option 1 (Normal Search) executes against live local API + mock Bluesky, preserving provenance & SHA-256.
    let normal_input = SearchInput::username("alice.bsky.social").expect("uname");
    let normal_out = backend
        .execute_normal_search(NormalInputKind::Username, &normal_input)
        .expect("normal search");
    assert!(!normal_out.findings.is_empty());
    assert!(normal_out.findings.iter().any(
        |f| f.status == "OBSERVED" && f.evidence_sha256.as_ref().is_some_and(|h| h.len() == 64)
    ));

    // 5. Option 2 (Deep Search) executes public post & comment collection end-to-end without auth.
    let deep_req = DeepSearchRequest {
        scope: DeepSearchScope::PublicPostsAndComments,
        target: validate_extended_input(ExtendedInputKind::Username, "alice.bsky.social")
            .expect("valid target"),
    };
    let deep_out = backend.execute_deep_search(&deep_req).expect("deep search");
    assert!(!deep_out.findings.is_empty());

    // Confirm Evidence Vault metadata exists in SQLite/PostgreSQL repo for the captured findings.
    let ev_id_str = normal_out
        .findings
        .iter()
        .find(|f| {
            f.status == "OBSERVED" && f.evidence_sha256.as_ref().is_some_and(|h| h.len() == 64)
        })
        .map(|f| f.evidence_id.as_str())
        .expect("observed finding has captured evidence_id");
    let ev_id = EvidenceId::new(ev_id_str).expect("evidence id");
    let ev_rec = EvidenceMetadataRepository::get_by_id(&pool, &ev_id)
        .await
        .expect("get evidence metadata");
    assert_eq!(ev_rec.case_id.as_str(), "case-e2e-1");
    assert!(ev_rec.evidence.has_captured_payload());
    assert!(ev_rec.evidence.sha256().is_some());

    // 6. Option 3 (Intel Correlation, Entity Listing, Optimistic Review & Timeline) works without auth.
    let corr = backend.correlate_case().expect("correlate");
    assert!(corr.entities_persisted > 0);
    let entities = backend.list_intel_entities(None).expect("entities");
    assert!(!entities.is_empty());

    let rels = backend
        .list_intel_relationships(None, false)
        .expect("relationships");
    if let Some(first_rel) = rels.first() {
        let updated = backend
            .review_intel_relationship(
                &first_rel.relationship_id,
                "ACCEPTED",
                first_rel.version,
                "Corroborated in E2E workflow regression test",
            )
            .expect("review relationship");
        assert_eq!(updated.review_state, "ACCEPTED");
        assert_eq!(updated.version, first_rel.version + 1);
    }

    let query_res = backend
        .query_intel("profiles_by_username", Some("alice.bsky.social"))
        .expect("intel query");
    assert_eq!(query_res.case_id, "case-e2e-1");

    let timeline = backend.get_case_timeline().expect("timeline");
    assert!(!timeline.events.is_empty());

    // 7. Outbound SSRF protection remains active even without auth.
    let ssrf_url = SearchInput::profile_url("https://127.0.0.1/internal-secret").expect("url");
    let ssrf_err = backend
        .execute_normal_search(NormalInputKind::ProfileUrl, &ssrf_url)
        .expect_err("SSRF target must be rejected");
    assert!(matches!(
        ssrf_err,
        CliError::ApiRequestFailed { .. } | CliError::PermissionDenied { .. }
    ));

    // 8. Report generation & retrieval (HTML + SHA-256) work without Authorization header.
    let inv_id = normal_out
        .investigation_id
        .as_deref()
        .expect("investigation id");
    let payload_bytes = serde_json::to_vec(&json!({
        "report_id": "rpt-e2e-1",
        "investigation_id": inv_id,
        "format": "html",
        "redaction_policy": "standard",
        "notes": ["<script>alert('xss')</script> sanitized test note"]
    }))
    .expect("serialize report json");
    let report_res = http
        .post(format!("{api_base}/api/v1/cases/case-e2e-1/reports"))
        .header("Content-Type", "application/json")
        .body(payload_bytes)
        .send()
        .await
        .expect("post report");
    assert_eq!(report_res.status().as_u16(), 201);
    let report_bytes = report_res.bytes().await.expect("report bytes");
    let report_body: Value = serde_json::from_slice(&report_bytes).expect("report json");
    let sha256 = report_body["data"]["sha256"].as_str().unwrap_or("");
    assert_eq!(sha256.len(), 64);
    let html_body = report_body["data"]["body_text"].as_str().unwrap_or("");
    assert!(!html_body.contains("<script>"));

    let fetch_report = http
        .get(format!(
            "{api_base}/api/v1/cases/case-e2e-1/reports/rpt-e2e-1"
        ))
        .send()
        .await
        .expect("get report");
    assert_eq!(fetch_report.status().as_u16(), 200);

    // 9. Option 4 Settings reports live API connectivity & DB status cleanly without auth fields.
    let status = backend.inspect_status();
    assert!(status.api_connection_status.contains("CONNECTED"));
    assert_eq!(status.active_case_id.as_deref(), Some("case-e2e-1"));

    // 10. Immutable audit trail continues recording local operator actions in SQLite/Postgres.
    let audit_events = AuditRepository::list_by_case(&pool, &case_id)
        .await
        .expect("audit events");
    assert!(audit_events.len() >= 3);
    assert!(audit_events
        .iter()
        .all(|ev| ev.decision() == AuditDecision::Allowed
            && ev.actor_id().as_ref().map(|a| a.as_str()) == Some(LOCAL_OPERATOR_ID)));

    api_handle.abort();
    bsky_handle.abort();
}
