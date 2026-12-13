//! # `anviksha-cli` — Interactive & Scriptable Terminal Interface
//!
//! Provides ANVIKSHA's Linux-native terminal experience enforcing:
//!
//! - **Official Branding:** Displays `ANVIKSHA (अन्वीक्षा)`, *"The Eye of Intelligence."*,
//!   *"॥ सत्यस्य अन्वेषणम् ॥"*, and *"The Pursuit of Truth."*
//! - **Exact 4-Option Main Menu:** Normal Search, Deep Search, Advanced Deep Search, and Settings,
//!   with Exit handled separately.
//! - **Separated Layers:** CLI parsing (`cli`), menu state (`menu`), domain validation
//!   (`validation`), workflows (`workflows`), redacted settings (`settings`), terminal UI (`ui`),
//!   and backend port (`backend`).
//! - **Zero Fake Results & Zero Secret Leakage:** Unconfigured backends fail honestly with
//!   unavailable diagnostics; secrets, tokens, and database passwords are never printed.

pub mod api_client;
pub mod app;
pub mod backend;
pub mod cli;
pub mod config;
pub mod error;
pub mod menu;
pub mod settings;
pub mod ui;
pub mod validation;
pub mod workflows;

pub use api_client::{
    AnvikshaApiClient, ApiCaseSummary, ApiConnectorReportSummary, ApiCorrelationHistorySummary,
    ApiCorrelationSummary, ApiFindingSummary, ApiHealthView, ApiIntelConflictSummary,
    ApiIntelEntityDetail, ApiIntelEntitySummary, ApiIntelQueryResponse, ApiIntelRelationshipDetail,
    ApiIntelRelationshipSummary, ApiIntelSignalSummary, ApiInvestigationDetail,
    ApiInvestigationExecution, ApiInvestigationSummary, ApiInvestigatorDecisionSummary, ApiReply,
    ApiUnifiedTimeline, ApiUnifiedTimelineEventSummary, CreateCasePayload,
    ReviewRelationshipPayload, StartDeepInvestigationPayload, StartInvestigationPayload,
};
pub use app::{run_cli, run_interactive_loop};
pub use backend::{
    AdvancedSearchRequest, AdvancedSearchScope, ApiCliBackend, BackendCapabilities,
    CapabilityAvailability, CliBackend, CliFindingView, ConnectorConfigStatus, DeepSearchRequest,
    DeepSearchScope, SearchExecutionOutcome, SystemStatusReport, UnconfiguredCliBackend,
    ADVANCED_SEARCH_SCOPES, DEEP_SEARCH_SCOPES,
};
pub use cli::{
    CasesArgs, CasesCommand, CliArgs, CliCommand, IntelArgs, IntelCommand, NormalInputArg,
    NormalSearchArgs, ScopeTargetArgs, SettingsSectionArg,
};
pub use config::{validate_endpoint_url, CliApiConfig, CliApiConfigSpec};
pub use error::{CliError, CliResult};
pub use menu::{
    parse_main_menu_input, parse_submenu_choice, parse_yes_no, MainMenuOption, MenuAction,
    MAIN_MENU_OPTIONS,
};
pub use settings::{run_settings_direct, run_settings_interactive, SettingsItem};
pub use ui::{
    render_branding_banner, wrap_text, BufferedTerminal, LiveTerminal, MenuDisplayItem,
    TerminalSession,
};
pub use validation::{
    mask_sensitive_value, validate_extended_input, validate_normal_input, ExtendedInputKind,
    NormalInputKind, ValidatedCliInput, NORMAL_INPUT_KINDS,
};
pub use workflows::WorkflowExit;

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-cli`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_config::crate_descriptor();
    let _ = anviksha_connectors::crate_descriptor();
    let _ = anviksha_engine::crate_descriptor();
    let _ = anviksha_reports::crate_descriptor();
    let _ = anviksha_security::crate_descriptor();
    let _ = anviksha_api::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-cli",
        purpose: "4-option interactive and Clap terminal client for ANVIKSHA",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use clap::Parser;

    use anviksha_config::{
        AppConfig, AppEnvironment, AppMetadata, ConnectorCredentials, DatabaseConfig,
        EvidenceStorageConfig, LoggingConfig, ProxyConfig, SecretString, ServerConfig,
    };

    use super::*;

    fn run_scripted_interactive(
        scripted_input: &str,
        backend: &dyn CliBackend,
    ) -> (CliResult<()>, String) {
        let cursor = Cursor::new(scripted_input.as_bytes().to_vec());
        let output: Vec<u8> = Vec::new();
        let mut term = BufferedTerminal::new(cursor, output, 80, false);
        let res = run_cli(CliArgs { command: None }, &mut term, backend);
        let text = String::from_utf8(term.into_writer()).expect("valid utf8 output");
        (res, text)
    }

    #[test]
    fn main_menu_has_exactly_four_required_options_and_official_branding() {
        assert_eq!(MAIN_MENU_OPTIONS.len(), 4);
        assert_eq!(MAIN_MENU_OPTIONS[0].title(), "Normal Search");
        assert_eq!(MAIN_MENU_OPTIONS[1].title(), "Deep Search");
        assert_eq!(MAIN_MENU_OPTIONS[2].title(), "Advanced Deep Search");
        assert_eq!(MAIN_MENU_OPTIONS[3].title(), "Settings");

        let backend = UnconfiguredCliBackend::with_config_result(
            AppConfig::development_default().map_err(|e| e.to_string()),
        );
        let (res, out) = run_scripted_interactive("0\n", &backend);
        assert!(res.is_ok());

        // Official branding checks
        assert!(out.contains("ANVIKSHA (अन्वीक्षा)"));
        assert!(out.contains("The Eye of Intelligence."));
        assert!(out.contains("॥ सत्यस्य अन्वेषणम् ॥"));
        assert!(out.contains("The Pursuit of Truth."));

        // Exactly 4 main options + separate exit line
        assert!(out.contains("1. Normal Search"));
        assert!(out.contains("2. Deep Search"));
        assert!(out.contains("3. Advanced Deep Search"));
        assert!(out.contains("4. Settings"));
        assert!(!out.contains("5."));
        assert!(out.contains("[0/Q] Exit"));
    }

    #[test]
    fn normal_and_extended_input_validation_and_redaction() {
        // Phone Number
        assert!(validate_normal_input(NormalInputKind::PhoneNumber, "+14155552671").is_ok());
        assert!(validate_normal_input(NormalInputKind::PhoneNumber, "123").is_err());

        // Email Address
        let email =
            validate_normal_input(NormalInputKind::Email, "alice.secret@example.org").expect("ok");
        assert!(!format!("{email:?}").contains("alice.secret@example.org"));
        assert!(!email.redacted_preview.contains("alice.secret"));
        assert!(validate_normal_input(NormalInputKind::Email, "not-an-email").is_err());

        // Username
        assert!(validate_normal_input(NormalInputKind::Username, "octo_dev").is_ok());
        assert!(validate_normal_input(NormalInputKind::Username, "a@b.com").is_err());

        // Profile URL & Post URL
        assert!(
            validate_normal_input(NormalInputKind::ProfileUrl, "https://example.org/u/alice")
                .is_ok()
        );
        assert!(validate_normal_input(NormalInputKind::PostUrl, "ftp://bad.example").is_err());

        // Extended inputs (Domain, IP, CVE)
        assert!(validate_extended_input(ExtendedInputKind::Domain, "example.org").is_ok());
        assert!(validate_extended_input(ExtendedInputKind::IpAddress, "198.51.100.1").is_ok());
        assert!(validate_extended_input(ExtendedInputKind::CveId, "CVE-2025-12345").is_ok());
        assert!(validate_extended_input(ExtendedInputKind::CveId, "bad-cve").is_err());
    }

    #[test]
    fn clap_parses_interactive_and_direct_subcommands() {
        let default_args = CliArgs::try_parse_from(["anviksha"]).expect("default");
        assert_eq!(default_args.command, None);

        let ns = CliArgs::try_parse_from([
            "anviksha",
            "normal-search",
            "--type",
            "email",
            "--value",
            "secret.user@example.org",
            "--confirm",
        ])
        .expect("normal-search");
        assert!(!format!("{ns:?}").contains("secret.user@example.org"));
        assert_eq!(
            ns.command
                .as_ref()
                .and_then(|c| c.corresponding_main_option()),
            Some(MainMenuOption::NormalSearch)
        );

        let ds = CliArgs::try_parse_from([
            "anviksha",
            "deep-search",
            "--scope",
            "timeline",
            "--target",
            "https://example.org/post/1",
        ])
        .expect("deep-search");
        assert_eq!(
            ds.command
                .as_ref()
                .and_then(|c| c.corresponding_main_option()),
            Some(MainMenuOption::DeepSearch)
        );

        let set = CliArgs::try_parse_from(["anviksha", "settings", "--section", "database"])
            .expect("settings");
        assert_eq!(
            set.command
                .as_ref()
                .and_then(|c| c.corresponding_main_option()),
            Some(MainMenuOption::Settings)
        );
    }

    #[test]
    fn invalid_selections_and_back_exit_and_ctrl_c_eof_navigation() {
        assert!(parse_main_menu_input("5").is_err());
        assert!(parse_main_menu_input("bad").is_err());
        assert!(parse_main_menu_input("").is_err());
        assert_eq!(
            parse_main_menu_input("3").expect("opt 3"),
            MenuAction::Select(MainMenuOption::AdvancedDeepSearch)
        );
        assert_eq!(parse_main_menu_input("q").expect("q"), MenuAction::Exit);
        assert_eq!(parse_submenu_choice("b", 5).expect("b"), MenuAction::Back);

        let backend = UnconfiguredCliBackend::with_config_result(
            AppConfig::development_default().map_err(|e| e.to_string()),
        );

        // Invalid main choice -> Option 1 -> Back ('b') -> Option 4 -> Section 1 -> Back ('b') -> Exit ('0')
        let (res, out) = run_scripted_interactive("99\n1\nb\n4\n1\nb\n0\n", &backend);
        assert!(res.is_ok());
        assert!(out.contains("Invalid choice:"));
        assert!(out.contains("[Application Information]"));
        assert!(out.contains("Exiting ANVIKSHA. Goodbye."));

        // Sudden EOF / Ctrl+C termination handled gracefully without error panic.
        let (eof_res, eof_out) = run_scripted_interactive("", &backend);
        assert!(eof_res.is_ok());
        assert!(eof_out.contains("ANVIKSHA session terminated cleanly."));
    }

    #[test]
    fn settings_redacts_all_secrets_tokens_and_passwords() {
        let mut creds = ConnectorCredentials::default();
        creds.github_token = Some(SecretString::new("ghp_TopSecretCliToken987654").expect("tok"));
        creds.nvd_api_key = Some(SecretString::new("nvd-secret-api-key-111").expect("nvd"));
        creds.shodan_api_key = Some(SecretString::new("shodan-secret-key-222").expect("shodan"));

        let db_secret_url =
            "postgresql://investigator:UltraSecretDbPass!99@db.internal:5432/anviksha";
        let proxy_secret_url = "http://proxy_user:ProxySecretPass77@proxy.internal:8080";

        let mut tmp_storage = std::env::temp_dir();
        tmp_storage.push("anviksha_cli_cfg_test");

        let cfg = AppConfig {
            app: AppMetadata::new(AppEnvironment::Staging),
            database: DatabaseConfig::from_url(db_secret_url, None).expect("db"),
            server: ServerConfig::new("127.0.0.1", 8443).expect("srv"),
            storage: EvidenceStorageConfig::new(
                tmp_storage.to_string_lossy().as_ref(),
                1024 * 1024,
            )
            .expect("storage"),
            logging: LoggingConfig::default(),
            proxy: Some(ProxyConfig::parse(proxy_secret_url).expect("proxy")),
            credentials: creds,
            mastodon: None,
            reddit: None,
        };

        let backend = UnconfiguredCliBackend::with_config_result(Ok(cfg));
        let cursor = Cursor::new(Vec::<u8>::new());
        let output: Vec<u8> = Vec::new();
        let mut term = BufferedTerminal::new(cursor, output, 80, false);

        run_cli(
            CliArgs {
                command: Some(CliCommand::Settings {
                    section: Some(SettingsSectionArg::All),
                }),
            },
            &mut term,
            &backend,
        )
        .expect("settings runs cleanly");

        let rendered = String::from_utf8(term.into_writer()).expect("utf8");
        assert!(!rendered.contains("ghp_TopSecretCliToken987654"));
        assert!(!rendered.contains("nvd-secret-api-key-111"));
        assert!(!rendered.contains("shodan-secret-key-222"));
        assert!(!rendered.contains("UltraSecretDbPass!99"));
        assert!(!rendered.contains("ProxySecretPass77"));
        assert!(rendered.contains("TOKEN CONFIGURED (redacted)"));
        assert!(rendered.contains("NOT CONNECTED"));
    }

    #[test]
    fn search_workflows_honestly_report_backend_unavailable_and_never_fabricate_results() {
        let backend = UnconfiguredCliBackend::with_config_result(
            AppConfig::development_default().map_err(|e| e.to_string()),
        );

        // Option 1: Normal Search -> 3 (Username) -> octo_target -> y (confirm) -> returns to main -> 0 (Exit)
        let (r1, o1) = run_scripted_interactive("1\n3\nocto_target\ny\n0\n", &backend);
        assert!(r1.is_ok());
        assert!(o1.contains("[SERVICE UNAVAILABLE]"));
        assert!(o1.contains("never fabricates profiles"));

        // Option 2: Deep Search -> 1 (Posts/Comments) -> 1 (Post URL) -> https://example.org/p/1 -> y -> 0 (Exit)
        let (r2, o2) =
            run_scripted_interactive("2\n1\n1\nhttps://example.org/p/1\ny\n0\n", &backend);
        assert!(r2.is_ok());
        assert!(o2.contains("Deleted content CANNOT be claimed recovered"));
        assert!(o2.contains("[SERVICE UNAVAILABLE]"));

        // Option 3: Advanced Deep Search -> 4 (Known CVE) -> 3 (CVE ID) -> CVE-2025-0001 -> y -> 0 (Exit)
        let (r3, o3) = run_scripted_interactive("3\n4\n3\nCVE-2025-0001\ny\n0\n", &backend);
        assert!(r3.is_ok());
        assert!(o3.contains("Correlation never verifies identity without evidence"));
        assert!(o3.contains("[SERVICE UNAVAILABLE]"));

        // Direct CLI mode returns explicit BackendUnavailable error when `--confirm` is set.
        let cursor = Cursor::new(Vec::<u8>::new());
        let mut term = BufferedTerminal::new(cursor, Vec::new(), 80, false);
        let direct_err = run_cli(
            CliArgs {
                command: Some(CliCommand::NormalSearch(NormalSearchArgs {
                    case: None,
                    input_type: NormalInputArg::Username,
                    value: "octo_target".to_owned(),
                    confirm: true,
                })),
            },
            &mut term,
            &backend,
        );
        assert!(matches!(
            direct_err,
            Err(CliError::BackendUnavailable { .. })
        ));
    }

    // ---- Prompt 15 Deterministic REST API Tests (No Auth) ----

    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct TestMockResponse {
        status_line: &'static str,
        extra_headers: Vec<(String, String)>,
        body: String,
        delay: Option<Duration>,
    }

    impl TestMockResponse {
        fn json(status_line: &'static str, req_id: &str, body: Value) -> Self {
            Self {
                status_line,
                extra_headers: vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    ("X-Request-Id".to_owned(), req_id.to_owned()),
                ],
                body: body.to_string(),
                delay: None,
            }
        }
    }

    async fn spawn_mock_http_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(&str, &str, &BTreeMap<String, String>, &str) -> TestMockResponse
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind mock server");
        let port = listener.local_addr().expect("addr").port();
        let base_url = format!("http://127.0.0.1:{port}");
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;

                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr_str.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            if buf.len() >= end + content_len {
                                break;
                            }
                        }
                    }

                    let Some(end) = header_end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let body = String::from_utf8_lossy(&buf[end..end + content_len]).to_string();

                    let mut lines = head.lines();
                    let first = lines.next().unwrap_or_default();
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    let mut hdrs = BTreeMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }

                    let resp = handler(method, path, &hdrs, &body);
                    if let Some(d) = resp.delay {
                        tokio::time::sleep(d).await;
                    }

                    let mut raw = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status_line,
                        resp.body.len()
                    );
                    for (k, v) in resp.extra_headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    raw.push_str(&resp.body);
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });

        (base_url, handle)
    }

    fn dev_localhost_config(api_url: &str) -> CliApiConfig {
        CliApiConfig::try_new(CliApiConfigSpec {
            environment: AppEnvironment::Development,
            api_base_url: Some(api_url.to_owned()),
            allow_insecure_localhost_http: true,
            connect_timeout_secs: 2,
            request_timeout_secs: 2,
            max_response_bytes: 65_536,
            ..CliApiConfigSpec::default()
        })
        .expect("valid dev localhost cli cfg")
    }

    #[test]
    fn cli_api_url_validation_policy() {
        let mut prod_http = BTreeMap::new();
        prod_http.insert("ANVIKSHA_ENV".to_owned(), "production".to_owned());
        prod_http.insert(
            "ANVIKSHA_API_URL".to_owned(),
            "http://api.anviksha.example".to_owned(),
        );
        assert!(CliApiConfig::from_env_map(&prod_http).is_err());

        // Remote HTTP rejected even in development.
        let mut remote_dev_http = BTreeMap::new();
        remote_dev_http.insert("ANVIKSHA_ENV".to_owned(), "development".to_owned());
        remote_dev_http.insert(
            "ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP".to_owned(),
            "true".to_owned(),
        );
        remote_dev_http.insert(
            "ANVIKSHA_API_URL".to_owned(),
            "http://remote.attacker.example:8080".to_owned(),
        );
        assert!(CliApiConfig::from_env_map(&remote_dev_http).is_err());

        // Userinfo and non-HTTP schemes rejected.
        assert!(validate_endpoint_url(
            "url",
            "https://user:pass@api.anviksha.example",
            AppEnvironment::Production,
            false
        )
        .is_err());
        assert!(validate_endpoint_url(
            "url",
            "ftp://api.anviksha.example",
            AppEnvironment::Production,
            false
        )
        .is_err());
        assert!(validate_endpoint_url(
            "url",
            "http://127.0.0.1:8080",
            AppEnvironment::Production,
            true
        )
        .is_err());

        // Localhost HTTP permitted in development with explicit flag; production HTTPS succeeds.
        assert!(validate_endpoint_url(
            "url",
            "http://127.0.0.1:8080/",
            AppEnvironment::Development,
            true
        )
        .is_ok());
        assert_eq!(
            validate_endpoint_url(
                "url",
                "https://api.anviksha.example/",
                AppEnvironment::Production,
                false
            )
            .expect("https"),
            "https://api.anviksha.example"
        );
    }

    #[tokio::test]
    async fn api_client_handles_envelopes_redirects_timeouts_oversized_and_status_codes() {
        let redirect_target_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&redirect_target_hits);

        let (redir_target_url, redir_handle) = spawn_mock_http_server(move |_m, _p, _h, _b| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            TestMockResponse::json("200 OK", "req-evil", json!({"leaked": true}))
        })
        .await;

        let target_for_api = redir_target_url.clone();
        let (api_url, api_handle) = spawn_mock_http_server(move |_m, path, _hdrs, _b| match path {
            "/api/v1/health" => TestMockResponse::json(
                "200 OK",
                "req-health-99",
                json!({
                    "success": true,
                    "data": { "status": "healthy", "service": "anviksha-api", "version": "0.1.0", "database_status": "healthy" },
                    "request_id": "req-health-99"
                }),
            ),
            "/api/v1/cases" => TestMockResponse::json(
                "200 OK",
                "req-cases-2",
                json!({ "success": true, "data": [], "request_id": "req-cases-2" }),
            ),
            "/api/v1/cases/case-forbidden" => TestMockResponse::json(
                "403 Forbidden",
                "req-forbid-3",
                json!({
                    "success": false,
                    "error_code": "FORBIDDEN",
                    "message": "cross-case access denied",
                    "request_id": "req-forbid-3"
                }),
            ),
            "/api/v1/cases/case-redirect" => TestMockResponse {
                status_line: "302 Found",
                extra_headers: vec![
                    ("Location".to_owned(), target_for_api.clone()),
                    ("X-Request-Id".to_owned(), "req-redir-4".to_owned()),
                ],
                body: String::new(),
                delay: None,
            },
            "/api/v1/cases/case-slow" => TestMockResponse {
                status_line: "200 OK",
                extra_headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: json!({ "success": true, "data": {}, "request_id": "req-slow" }).to_string(),
                delay: Some(Duration::from_secs(3)),
            },
            "/api/v1/cases/case-huge" => {
                let giant = "x".repeat(128 * 1024);
                TestMockResponse::json(
                    "200 OK",
                    "req-huge-5",
                    json!({ "success": true, "data": { "blob": giant }, "request_id": "req-huge-5" }),
                )
            }
            _ => TestMockResponse::json(
                "404 Not Found",
                "req-404",
                json!({
                    "success": false,
                    "error_code": "RESOURCE_NOT_FOUND",
                    "message": "missing resource",
                    "request_id": "req-404"
                }),
            ),
        })
        .await;

        let mut cfg = dev_localhost_config(&api_url);
        cfg = CliApiConfig::try_new(CliApiConfigSpec {
            request_timeout_secs: 1,
            connect_timeout_secs: 1,
            max_response_bytes: 16 * 1024,
            ..CliApiConfigSpec {
                environment: cfg.environment(),
                api_base_url: Some(api_url.clone()),
                allow_insecure_localhost_http: true,
                ..CliApiConfigSpec::default()
            }
        })
        .expect("cfg");
        let client = AnvikshaApiClient::from_config(&cfg).expect("client");

        // 1. Success envelope + request_id propagation
        let health = client.health().await.expect("health");
        assert_eq!(health.request_id, "req-health-99");
        assert_eq!(health.data.database_status, "healthy");

        // 2. Case listing works without authentication
        let cases_ok = client.list_cases().await.expect("cases ok");
        assert!(cases_ok.data.is_empty());

        // 3. API 403 preserving request_id
        let cid_forbid = anviksha_core::CaseId::new("case-forbidden").expect("cid");
        let err_403 = client.get_case(&cid_forbid).await.expect_err("must 403");
        match err_403 {
            CliError::PermissionDenied { request_id, .. } => {
                assert_eq!(request_id.as_deref(), Some("req-forbid-3"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }

        // 4. Redirect disabled -> REDIRECT_BLOCKED and zero requests sent to redirect target
        let cid_redir = anviksha_core::CaseId::new("case-redirect").expect("cid");
        let err_redir = client
            .get_case(&cid_redir)
            .await
            .expect_err("redirect blocked");
        assert_eq!(redirect_target_hits.load(Ordering::SeqCst), 0);
        assert!(matches!(
            err_redir,
            CliError::ApiRequestFailed {
                ref error_code, ..
            } if error_code == "REDIRECT_BLOCKED"
        ));

        // 5. Timeout handling
        let cid_slow = anviksha_core::CaseId::new("case-slow").expect("cid");
        let err_to = client.get_case(&cid_slow).await.expect_err("timeout");
        assert!(matches!(err_to, CliError::RequestTimeout { .. }));

        // 6. Oversized response limit
        let cid_huge = anviksha_core::CaseId::new("case-huge").expect("cid");
        let err_huge = client.get_case(&cid_huge).await.expect_err("oversized");
        assert!(matches!(
            err_huge,
            CliError::ApiRequestFailed {
                ref error_code, ..
            } if error_code == "RESPONSE_TOO_LARGE"
        ));

        // 7. Connection failure on closed port
        let dead_cfg = dev_localhost_config("http://127.0.0.1:9");
        let dead_client = AnvikshaApiClient::from_config(&dead_cfg).expect("dead client");
        let err_conn = dead_client.health().await.expect_err("conn refused");
        assert!(matches!(err_conn, CliError::BackendUnavailable { .. }));

        api_handle.abort();
        redir_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_backend_executes_cases_search_scopes_and_settings_without_auth() {
        let seen_auth = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_auth_ref = Arc::clone(&seen_auth);
        let (api_url, api_handle) = spawn_mock_http_server(move |method, path, hdrs, body| {
            if let Some(auth) = hdrs.get("authorization") {
                if let Ok(mut g) = seen_auth_ref.try_lock() {
                    g.push(auth.clone());
                }
            }
            if path == "/api/v1/health" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-h",
                    json!({
                        "success": true,
                        "data": { "status": "healthy", "service": "anviksha-api", "version": "0.1.0", "database_status": "healthy" },
                        "request_id": "req-h"
                    }),
                );
            }

            match (method, path) {
                ("GET", "/api/v1/cases") => TestMockResponse::json(
                    "200 OK",
                    "req-cases",
                    json!({
                        "success": true,
                        "data": [{
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Case A",
                            "lead_investigator_id": "inv-local-operator",
                            "status": "OPEN",
                            "created_at": "2026-12-01T00:00:00Z"
                        }],
                        "request_id": "req-cases"
                    }),
                ),
                ("GET", "/api/v1/cases/case-a") => TestMockResponse::json(
                    "200 OK",
                    "req-ca",
                    json!({
                        "success": true,
                        "data": {
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Case A",
                            "lead_investigator_id": "inv-local-operator",
                            "status": "OPEN",
                            "created_at": "2026-12-01T00:00:00Z"
                        },
                        "request_id": "req-ca"
                    }),
                ),
                ("POST", "/api/v1/cases/case-a/investigations") => {
                    let parsed: Value = serde_json::from_str(body).expect("inv json");
                    let mode = parsed["mode"].as_str().unwrap_or("");
                    assert_eq!(mode, "normal_search");
                    TestMockResponse::json(
                        "201 Created",
                        "req-inv-1",
                        json!({
                            "success": true,
                            "data": {
                                "investigation": {
                                    "investigation_id": parsed["investigation_id"],
                                    "case_id": "case-a",
                                    "mode": "NORMAL_SEARCH",
                                    "initiated_by": "inv-local-operator",
                                    "status": "COMPLETED",
                                    "created_at": "2026-12-12T10:00:00Z"
                                },
                                "connector_reports": [{
                                    "connector_id": "github-public",
                                    "status_at_dispatch": "LIMITED",
                                    "state": "SUCCEEDED",
                                    "result_count": 1
                                }],
                                "skipped_connectors": [["nvd", "UNAVAILABLE"]],
                                "findings": [
                                    {
                                        "finding_id": "f-obs-1",
                                        "case_id": "case-a",
                                        "investigation_id": parsed["investigation_id"],
                                        "finding_type": "Profile",
                                        "status": "OBSERVED",
                                        "severity": "INFO",
                                        "source_id": "github-public",
                                        "source_name": "GitHub Public API",
                                        "source_locator": "https://api.github.com/users/octocat",
                                        "collected_at": "2026-12-12T10:00:01Z",
                                        "source_timestamp_utc": "2011-01-25T18:44:36Z",
                                        "source_timestamp_unavailable_reason": null,
                                        "origin_classification": "PUBLIC_OSINT",
                                        "confidence_level": "MEDIUM",
                                        "evidence_id": "ev-gh-1",
                                        "evidence_sha256": "deadbeef",
                                        "summary_or_status_detail": "Public profile observed"
                                    },
                                    {
                                        "finding_id": "f-nf-2",
                                        "case_id": "case-a",
                                        "investigation_id": parsed["investigation_id"],
                                        "finding_type": "Profile",
                                        "status": "NOT_FOUND",
                                        "severity": "INFO",
                                        "source_id": "other-src",
                                        "source_name": "Other Source",
                                        "source_locator": "https://example.org/u/octocat",
                                        "collected_at": "2026-12-12T10:00:01Z",
                                        "source_timestamp_utc": null,
                                        "source_timestamp_unavailable_reason": "NotExposed",
                                        "origin_classification": "PUBLIC_OSINT",
                                        "confidence_level": "HIGH",
                                        "evidence_id": "ev-nf-2",
                                        "evidence_sha256": null,
                                        "summary_or_status_detail": "NOT_FOUND: queried source returned no match"
                                    }
                                ]
                            },
                            "request_id": "req-inv-1"
                        }),
                    )
                }
                _ => TestMockResponse::json(
                    "404 Not Found",
                    "req-404",
                    json!({ "success": false, "error_code": "RESOURCE_NOT_FOUND", "message": "not found", "request_id": "req-404" }),
                ),
            }
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");

        // 1. Direct case listing & selection work with zero login and zero Authorization header.
        let cases = backend.list_cases().expect("list cases");
        assert_eq!(cases.len(), 1);
        assert!(seen_auth.lock().await.is_empty());

        let case_a = anviksha_core::CaseId::new("case-a").expect("ca");
        let sel = backend.select_case(&case_a).expect("select case a");
        assert_eq!(sel.id, "case-a");

        // 2. Normal Search submission returns real API investigation ID, request_id, and epistemic findings.
        let input = anviksha_connectors::SearchInput::username("octocat").expect("uname");
        let outcome = backend
            .execute_normal_search(NormalInputKind::Username, &input)
            .expect("normal search");
        assert_eq!(outcome.case_id.as_deref(), Some("case-a"));
        assert_eq!(outcome.request_id.as_deref(), Some("req-inv-1"));
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].status, "OBSERVED");
        assert_eq!(outcome.findings[1].status, "NOT_FOUND");

        // 3. Unsupported Deep Search scope & Unsupported Advanced Search scope are rejected WITHOUT silent downgrade.
        let deep_req = DeepSearchRequest {
            scope: DeepSearchScope::EngagementInformation,
            target: validate_extended_input(ExtendedInputKind::PostUrl, "https://example.org/p/1")
                .expect("url"),
        };
        assert!(matches!(
            backend.execute_deep_search(&deep_req),
            Err(CliError::UnsupportedCapability { .. })
        ));

        let adv_req = AdvancedSearchRequest {
            scope: AdvancedSearchScope::PublicAttackSurface,
            target: validate_extended_input(ExtendedInputKind::Username, "octocat").expect("u"),
        };
        assert!(matches!(
            backend.execute_advanced_search(&adv_req),
            Err(CliError::UnsupportedCapability { .. })
        ));

        // Incompatible input for KnownCveIntelligence is also rejected before API call.
        let bad_cve = AdvancedSearchRequest {
            scope: AdvancedSearchScope::KnownCveIntelligence,
            target: validate_extended_input(ExtendedInputKind::Domain, "example.org").expect("dom"),
        };
        assert!(matches!(
            backend.execute_advanced_search(&bad_cve),
            Err(CliError::InvalidInput {
                field: "target",
                ..
            })
        ));

        // 4. Settings reports real remote DB health from /api/v1/health cleanly.
        let report = backend.inspect_status();
        assert!(report.api_connection_status.contains("CONNECTED"));
        assert_eq!(report.database_status, "API REPORTED: healthy");
        assert!(report.evidence_storage_status.contains("NOT_EXPOSED"));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_deep_search_bluesky_workflow_and_direct_mode() {
        let seen_deep_reqs = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_ref = Arc::clone(&seen_deep_reqs);

        let (api_url, api_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            if method == "GET" && path == "/api/v1/cases/case-a" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-case-bsky",
                    json!({
                        "success": true,
                        "data": {
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Bluesky CLI Case",
                            "lead_investigator_id": "inv-lead",
                            "status": "OPEN",
                            "created_at": "2026-12-10T00:00:00Z"
                        },
                        "request_id": "req-case-bsky"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/deep-investigations" {
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or(json!({}));
                let inv_id = parsed["investigation_id"].clone();
                let cap = parsed["capability"].clone();
                if let Ok(mut g) = seen_ref.try_lock() {
                    g.push(parsed);
                }
                return TestMockResponse::json(
                    "201 Created",
                    "req-deep-bsky-1",
                    json!({
                        "success": true,
                        "data": {
                            "capability": cap,
                            "investigation": {
                                "investigation_id": inv_id,
                                "case_id": "case-a",
                                "mode": "DeepSearch",
                                "initiated_by": "inv-alice",
                                "status": "COMPLETED",
                                "created_at": "2026-12-12T10:00:00Z"
                            },
                            "connector_reports": [{
                                "connector_id": "bluesky-public",
                                "status_at_dispatch": "LIMITED",
                                "state": "SUCCEEDED",
                                "result_count": 1
                            }],
                            "skipped_connectors": [],
                            "findings": [{
                                "finding_id": "f-bsky-1",
                                "case_id": "case-a",
                                "investigation_id": inv_id,
                                "finding_type": "Comment",
                                "status": "OBSERVED",
                                "severity": "INFO",
                                "source_id": "bluesky-public",
                                "source_name": "Bluesky AT Protocol Public API",
                                "source_locator": "https://bsky.app/profile/alice.bsky.social/post/3k2post1",
                                "collected_at": "2026-12-12T10:00:01Z",
                                "source_timestamp_utc": "2026-12-12T09:50:00Z",
                                "source_timestamp_unavailable_reason": null,
                                "origin_classification": "PUBLIC_OSINT",
                                "confidence_level": "HIGH",
                                "evidence_id": "ev-bsky-1",
                                "evidence_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                "summary_or_status_detail": "Deep snapshot (id=bsky-snap-1, posts=1, comments=2, media=0, revisions=0)"
                            }]
                        },
                        "request_id": "req-deep-bsky-1"
                    }),
                );
            }
            TestMockResponse::json("404 Not Found", "req-404", json!({"error": "nf"}))
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");
        let case_a = anviksha_core::CaseId::new("case-a").expect("case-a");
        backend.select_case(&case_a).expect("select case");

        // 1. Main menu still has strictly 4 required options.
        assert_eq!(MAIN_MENU_OPTIONS.len(), 4);

        // 2. Direct CLI `deep-search` with Bluesky post URL succeeds over POST /deep-investigations.
        let cursor = Cursor::new(Vec::<u8>::new());
        let output: Vec<u8> = Vec::new();
        let mut term = BufferedTerminal::new(cursor, output, 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::DeepSearch(ScopeTargetArgs {
                    case: Some("case-a".to_owned()),
                    scope: Some("posts-comments".to_owned()),
                    target: Some(
                        "https://bsky.app/profile/alice.bsky.social/post/3k2post1".to_owned(),
                    ),
                    confirm: true,
                })),
            },
            &mut term,
            &backend,
        )
        .expect("direct bluesky deep search succeeds");

        let rendered = String::from_utf8(term.into_writer()).expect("utf8");
        assert!(rendered.contains("bluesky-public"));
        assert!(rendered.contains("PUBLIC_OSINT"));
        assert!(rendered.contains("req-deep-bsky-1"));

        // 3. Direct CLI with Bluesky handle under `engagement` scope dispatches `public_engagement_collection`.
        let handle_req = DeepSearchRequest {
            scope: DeepSearchScope::EngagementInformation,
            target: validate_extended_input(ExtendedInputKind::Username, "alice.bsky.social")
                .expect("handle"),
        };
        let eng_out = backend
            .execute_deep_search(&handle_req)
            .expect("bluesky handle deep engagement");
        assert_eq!(eng_out.findings.len(), 1);

        let recorded = seen_deep_reqs.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["capability"], "public_comment_collection");
        assert_eq!(recorded[0]["allow_media_download"], false);
        assert_eq!(recorded[1]["capability"], "public_engagement_collection");
        assert_eq!(recorded[1]["input_kind"], "username");

        // 4. Unsupported timeline scope and non-Bluesky target reject honestly without downgrading.
        let timeline_req = DeepSearchRequest {
            scope: DeepSearchScope::EvidenceBackedTimeline,
            target: validate_extended_input(ExtendedInputKind::Username, "alice.bsky.social")
                .expect("handle"),
        };
        assert!(matches!(
            backend.execute_deep_search(&timeline_req),
            Err(CliError::UnsupportedCapability { .. })
        ));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_settings_renders_safe_connector_diagnostics_and_partial_deep_outcome() {
        let (api_url, api_handle) = spawn_mock_http_server(|method, path, _auth, _body| {
            if method == "GET" && path == "/api/v1/health" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-health-diag",
                    json!({
                        "success": true,
                        "data": {
                            "status": "HEALTHY",
                            "service": "anviksha-api",
                            "version": "0.1.0",
                            "database_status": "SQLite OK"
                        },
                        "request_id": "req-health-diag"
                    }),
                );
            }
            if method == "GET" && path == "/api/v1/deep-investigations/capabilities" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-cap-diag",
                    json!({
                        "success": true,
                        "data": [{
                            "connector_id": "bluesky-public",
                            "connector_name": "Bluesky AT Protocol Public API",
                            "provider_id": "bluesky-atproto",
                            "status": "ACTIVE",
                            "diagnostics": {
                                "status": "ACTIVE",
                                "api_reachability": "Bluesky public AppView XRPC endpoint reachable on last health check",
                                "last_successful_health_check": "2026-12-12T10:00:00Z",
                                "last_collection_attempt": "2026-12-12T10:05:00Z",
                                "last_successful_collection": "2026-12-12T10:04:00Z",
                                "request_success_total": 5,
                                "request_failure_total": 1,
                                "rate_limit_total": 1,
                                "timeout_total": 0,
                                "partial_collection_total": 1,
                                "capability_availability_note": "Health check verifies getProfile reachability only"
                            }
                        }],
                        "request_id": "req-cap-diag"
                    }),
                );
            }
            if method == "GET" && path == "/api/v1/cases/case-a" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-case-diag",
                    json!({
                        "success": true,
                        "data": {
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Diag Case",
                            "lead_investigator_id": "inv-lead",
                            "status": "OPEN",
                            "created_at": "2026-12-10T00:00:00Z"
                        },
                        "request_id": "req-case-diag"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/deep-investigations" {
                return TestMockResponse::json(
                    "201 Created",
                    "req-partial-deep",
                    json!({
                        "success": true,
                        "data": {
                            "capability": "PUBLIC_POST_DISCOVERY",
                            "investigation": {
                                "investigation_id": "inv-part-1",
                                "case_id": "case-a",
                                "mode": "DeepSearch",
                                "initiated_by": "inv-alice",
                                "status": "COMPLETED_WITH_RESTRICTIONS",
                                "created_at": "2026-12-12T10:05:00Z"
                            },
                            "connector_reports": [{
                                "connector_id": "bluesky-public",
                                "status_at_dispatch": "ACTIVE",
                                "state": "SUCCEEDED",
                                "result_count": 1
                            }],
                            "skipped_connectors": [],
                            "partial_collection": true,
                            "incomplete_reasons": ["Reached configured Bluesky feed pagination cap (1 page(s))"],
                            "findings": []
                        },
                        "request_id": "req-partial-deep"
                    }),
                );
            }
            TestMockResponse::json("404 Not Found", "req-404", json!({"error": "nf"}))
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");
        let case_a = anviksha_core::CaseId::new("case-a").expect("case-a");
        backend.select_case(&case_a).expect("select case");

        let cursor = Cursor::new(Vec::<u8>::new());
        let output: Vec<u8> = Vec::new();
        let mut term = BufferedTerminal::new(cursor, output, 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Settings {
                    section: Some(crate::cli::SettingsSectionArg::Connectors),
                }),
            },
            &mut term,
            &backend,
        )
        .expect("settings command runs cleanly");
        let rendered = String::from_utf8(term.into_writer()).expect("utf8");
        assert!(rendered.contains("bluesky-public"));
        assert!(rendered.contains("ok=5"));
        assert!(rendered.contains("429=1"));
        assert!(rendered.contains("partial=1"));
        assert!(rendered.contains("getProfile reachability only"));

        let partial_req = DeepSearchRequest {
            scope: DeepSearchScope::PublicPostsAndComments,
            target: validate_extended_input(ExtendedInputKind::Username, "diaguser.bsky.social")
                .expect("handle"),
        };
        let out = backend
            .execute_deep_search(&partial_req)
            .expect("partial outcome");
        assert!(out.summary.contains("PARTIAL COLLECTION"));
        assert!(out.summary.contains("pagination cap"));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_deep_search_mastodon_urls_handles_and_settings_diagnostics() {
        let seen_reqs = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_ref = Arc::clone(&seen_reqs);

        let (api_url, api_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            if method == "GET" && path == "/api/v1/health" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-h-masto",
                    json!({
                        "success": true,
                        "data": {
                            "status": "HEALTHY",
                            "service": "anviksha-api",
                            "version": "0.1.0",
                            "database_status": "SQLite OK"
                        },
                        "request_id": "req-h-masto"
                    }),
                );
            }
            if method == "GET" && path == "/api/v1/deep-investigations/capabilities" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-cap-masto",
                    json!({
                        "success": true,
                        "data": [{
                            "connector_id": "mastodon-public",
                            "connector_name": "Mastodon Federated REST API",
                            "provider_id": "mastodon-activitypub",
                            "status": "ACTIVE",
                            "diagnostics": {
                                "status": "ACTIVE",
                                "api_reachability": "Configured Mastodon instance metadata endpoint reachable on last health check",
                                "request_success_total": 3,
                                "request_failure_total": 0,
                                "rate_limit_total": 0,
                                "timeout_total": 0,
                                "partial_collection_total": 0,
                                "capability_availability_note": "Health check probes /api/v2/instance"
                            }
                        }],
                        "request_id": "req-cap-masto"
                    }),
                );
            }
            if method == "GET" && path == "/api/v1/cases/case-a" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-case-masto",
                    json!({
                        "success": true,
                        "data": {
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Mastodon CLI Case",
                            "lead_investigator_id": "inv-lead",
                            "status": "OPEN",
                            "created_at": "2026-12-10T00:00:00Z"
                        },
                        "request_id": "req-case-masto"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/deep-investigations" {
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or(json!({}));
                let inv_id = parsed["investigation_id"].clone();
                let cap = parsed["capability"].clone();
                if let Ok(mut g) = seen_ref.try_lock() {
                    g.push(parsed);
                }
                return TestMockResponse::json(
                    "201 Created",
                    "req-deep-masto-1",
                    json!({
                        "success": true,
                        "data": {
                            "capability": cap,
                            "investigation": {
                                "investigation_id": inv_id,
                                "case_id": "case-a",
                                "mode": "DeepSearch",
                                "initiated_by": "inv-alice",
                                "status": "COMPLETED",
                                "created_at": "2026-12-12T10:00:00Z"
                            },
                            "connector_reports": [{
                                "connector_id": "mastodon-public",
                                "status_at_dispatch": "ACTIVE",
                                "state": "SUCCEEDED",
                                "result_count": 1
                            }],
                            "skipped_connectors": [],
                            "partial_collection": false,
                            "incomplete_reasons": [],
                            "findings": [{
                                "finding_id": "f-masto-1",
                                "case_id": "case-a",
                                "investigation_id": inv_id,
                                "finding_type": "Comment",
                                "status": "OBSERVED",
                                "severity": "INFO",
                                "source_id": "mastodon-public",
                                "source_name": "Mastodon Federated REST API",
                                "source_locator": "https://mastodon.social/@gargron/12345",
                                "collected_at": "2026-12-12T10:00:01Z",
                                "source_timestamp_utc": "2026-12-12T09:50:00Z",
                                "source_timestamp_unavailable_reason": null,
                                "origin_classification": "PUBLIC_OSINT",
                                "confidence_level": "HIGH",
                                "evidence_id": "ev-masto-1",
                                "evidence_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                "summary_or_status_detail": "Deep snapshot (id=masto-snap-1, posts=1, comments=1, media=0, revisions=0)"
                            }]
                        },
                        "request_id": "req-deep-masto-1"
                    }),
                );
            }
            TestMockResponse::json("404 Not Found", "req-404", json!({"error": "nf"}))
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");
        let case_a = anviksha_core::CaseId::new("case-a").expect("case-a");
        backend.select_case(&case_a).expect("select case");

        assert_eq!(MAIN_MENU_OPTIONS.len(), 4);

        // 1. Direct CLI with Mastodon status URL dispatches cleanly.
        let cursor = Cursor::new(Vec::<u8>::new());
        let output: Vec<u8> = Vec::new();
        let mut term = BufferedTerminal::new(cursor, output, 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::DeepSearch(ScopeTargetArgs {
                    case: Some("case-a".to_owned()),
                    scope: Some("posts-comments".to_owned()),
                    target: Some("https://mastodon.social/@gargron/12345".to_owned()),
                    confirm: true,
                })),
            },
            &mut term,
            &backend,
        )
        .expect("mastodon post url deep search succeeds");
        let rendered = String::from_utf8(term.into_writer()).expect("utf8");
        assert!(rendered.contains("mastodon-public"));
        assert!(rendered.contains("PUBLIC_OSINT"));
        assert!(rendered.contains("req-deep-masto-1"));

        // 2. Profile URL and bare configured local username dispatch cleanly.
        let prof_req = DeepSearchRequest {
            scope: DeepSearchScope::PublicPostsAndComments,
            target: validate_extended_input(
                ExtendedInputKind::ProfileUrl,
                "https://mastodon.social/@gargron",
            )
            .expect("profile url"),
        };
        assert_eq!(
            backend
                .execute_deep_search(&prof_req)
                .expect("ok")
                .findings
                .len(),
            1
        );
        let user_req = DeepSearchRequest {
            scope: DeepSearchScope::PublicPostsAndComments,
            target: validate_extended_input(ExtendedInputKind::Username, "gargron")
                .expect("local user"),
        };
        assert_eq!(
            backend
                .execute_deep_search(&user_req)
                .expect("ok")
                .findings
                .len(),
            1
        );

        let recorded = seen_reqs.lock().await;
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0]["input_kind"], "post_url");
        assert_eq!(recorded[1]["input_kind"], "profile_url");
        assert_eq!(recorded[2]["input_kind"], "username");

        // 3. Settings displays safe mastodon-public diagnostics without leaking JWT.
        let mut sterm =
            BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Settings {
                    section: Some(crate::cli::SettingsSectionArg::Connectors),
                }),
            },
            &mut sterm,
            &backend,
        )
        .expect("settings ok");
        let s_out = String::from_utf8(sterm.into_writer()).expect("utf8");
        assert!(s_out.contains("mastodon-public"));
        assert!(s_out.contains("ok=3"));
        assert!(!s_out.contains("cli-masto-jwt"));

        // 4. Unsupported URLs fail explicitly.
        let bad_req = DeepSearchRequest {
            scope: DeepSearchScope::PublicPostsAndComments,
            target: validate_extended_input(
                ExtendedInputKind::ProfileUrl,
                "https://127.0.0.1/@alice",
            )
            .expect("parsed url"),
        };
        assert!(matches!(
            backend.execute_deep_search(&bad_req),
            Err(CliError::UnsupportedCapability { .. })
        ));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_deep_search_reddit_urls_subreddit_username_and_settings_diagnostics() {
        let seen_reqs = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_clone = Arc::clone(&seen_reqs);

        let (api_url, api_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            if method == "GET" && path == "/api/v1/health" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-h",
                    json!({"success": true, "data": {"service": "anviksha-api", "version": "0.1.0", "status": "HEALTHY", "database_status": "CONNECTED"}, "request_id": "req-h"}),
                );
            }
            if method == "GET" && path == "/api/v1/cases/case-a" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-c",
                    json!({"success": true, "data": {"id": "case-a", "case_code": "C-RED", "title": "Reddit Case", "lead_investigator_id": "inv-lead", "status": "OPEN", "created_at": "2026-12-10T00:00:00Z"}, "request_id": "req-c"}),
                );
            }
            if method == "GET" && path == "/api/v1/deep-investigations/capabilities" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-caps",
                    json!({
                        "success": true,
                        "data": [{
                            "connector_id": "reddit-public",
                            "connector_name": "Reddit Public Data API Connector",
                            "provider_id": "reddit",
                            "status": "ACTIVE",
                            "capabilities": [],
                            "diagnostics": {
                                "status": "ACTIVE",
                                "api_reachability": "Reddit OAuth2 token + https://oauth.reddit.com reachable on last check",
                                "request_success_total": 4,
                                "request_failure_total": 0,
                                "rate_limit_total": 0,
                                "timeout_total": 0,
                                "partial_collection_total": 0,
                                "capability_availability_note": "Reddit OAuth2 active; public posts/comments/subreddits supported"
                            }
                        }],
                        "request_id": "req-caps"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/deep-investigations" {
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or(json!({}));
                let inv_id = parsed["investigation_id"].clone();
                let cap = parsed["capability"].clone();
                if let Ok(mut g) = seen_clone.try_lock() {
                    g.push(parsed);
                }
                return TestMockResponse::json(
                    "201 Created",
                    "req-deep-reddit-1",
                    json!({
                        "success": true,
                        "data": {
                            "capability": cap,
                            "investigation": {
                                "investigation_id": inv_id,
                                "case_id": "case-a",
                                "mode": "DeepSearch",
                                "initiated_by": "inv-1",
                                "status": "COMPLETED",
                                "created_at": "2026-12-12T10:00:00Z"
                            },
                            "connector_reports": [{
                                "connector_id": "reddit-public",
                                "status_at_dispatch": "ACTIVE",
                                "state": "SUCCEEDED",
                                "result_count": 1
                            }],
                            "skipped_connectors": [],
                            "partial_collection": false,
                            "incomplete_reasons": [],
                            "findings": [{
                                "finding_id": "f-red-1",
                                "case_id": "case-a",
                                "investigation_id": inv_id,
                                "finding_type": "Post",
                                "status": "OBSERVED",
                                "severity": "INFO",
                                "source_id": "reddit-public",
                                "source_name": "Reddit Data API (OAuth2)",
                                "source_locator": "https://www.reddit.com/r/rust/comments/abc123/test/",
                                "collected_at": "2026-12-12T10:00:01Z",
                                "source_timestamp_utc": "2026-12-12T09:50:00Z",
                                "source_timestamp_unavailable_reason": null,
                                "origin_classification": "PUBLIC_OSINT",
                                "confidence_level": "HIGH",
                                "evidence_id": "ev-reddit-1",
                                "evidence_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                                "summary_or_status_detail": "Deep snapshot (id=reddit-snap-1, posts=1, comments=1, media=0, revisions=0)"
                            }]
                        },
                        "request_id": "req-deep-reddit-1"
                    }),
                );
            }
            TestMockResponse::json("404 Not Found", "req-404", json!({"error": "nf"}))
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");
        let case_a = anviksha_core::CaseId::new("case-a").expect("case-a");
        backend.select_case(&case_a).expect("select case");

        assert_eq!(MAIN_MENU_OPTIONS.len(), 4);

        // 1. Direct CLI with Reddit post URL dispatches cleanly.
        let mut term =
            BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::DeepSearch(ScopeTargetArgs {
                    case: Some("case-a".to_owned()),
                    scope: Some("posts-comments".to_owned()),
                    target: Some("https://www.reddit.com/r/rust/comments/abc123/test/".to_owned()),
                    confirm: true,
                })),
            },
            &mut term,
            &backend,
        )
        .expect("reddit post url succeeds");
        let rendered = String::from_utf8(term.into_writer()).expect("utf8");
        assert!(rendered.contains("reddit-public"));
        assert!(rendered.contains("PUBLIC_OSINT"));
        assert!(rendered.contains("req-deep-reddit-1"));

        // 2. Reddit user profile URL, subreddit URL, and username all dispatch cleanly.
        for (kind, raw) in [
            (
                ExtendedInputKind::ProfileUrl,
                "https://www.reddit.com/user/alice_dev",
            ),
            (
                ExtendedInputKind::ProfileUrl,
                "https://www.reddit.com/r/rust",
            ),
            (ExtendedInputKind::Username, "alice_dev"),
        ] {
            let req = DeepSearchRequest {
                scope: DeepSearchScope::PublicPostsAndComments,
                target: validate_extended_input(kind, raw).expect("valid reddit target"),
            };
            assert_eq!(
                backend
                    .execute_deep_search(&req)
                    .expect("ok")
                    .findings
                    .len(),
                1
            );
        }

        let recorded = seen_reqs.lock().await;
        assert_eq!(recorded.len(), 4);
        assert_eq!(recorded[0]["input_kind"], "post_url");
        assert_eq!(recorded[1]["input_kind"], "profile_url");
        assert_eq!(recorded[2]["input_kind"], "profile_url");
        assert_eq!(recorded[3]["input_kind"], "username");

        // 3. Settings displays safe reddit-public diagnostics without leaking JWT.
        let mut sterm =
            BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::<u8>::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Settings {
                    section: Some(crate::cli::SettingsSectionArg::Connectors),
                }),
            },
            &mut sterm,
            &backend,
        )
        .expect("settings ok");
        let s_out = String::from_utf8(sterm.into_writer()).expect("utf8");
        assert!(s_out.contains("reddit-public"));
        assert!(s_out.contains("ok=4"));
        assert!(!s_out.contains("cli-reddit-jwt"));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_intel_commands_support_correlation_review_timeline_and_queries() {
        let (api_url, api_handle) = spawn_mock_http_server(|method, path, _auth, body| {
            if method == "GET" && path == "/api/v1/cases/case-a" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-case-intel",
                    json!({
                        "success": true,
                        "data": {
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Intel Case",
                            "lead_investigator_id": "inv-alice",
                            "status": "ACTIVE",
                            "created_at": "2026-12-12T10:00:00Z"
                        },
                        "request_id": "req-case-intel"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/intel/correlate" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-corr-1",
                    json!({
                        "success": true,
                        "data": {
                            "case_id": "case-a",
                            "entities_persisted": 4,
                            "relationships_persisted": 2,
                            "rejected_preserved_count": 1,
                            "conflict_count": 0,
                            "history_entries_recorded": 2,
                            "timeline_event_count": 3,
                            "assessed_at": "2026-12-12T12:00:00Z"
                        },
                        "request_id": "req-corr-1"
                    }),
                );
            }
            if method == "POST" && path == "/api/v1/cases/case-a/intel/relationships/rel-1/review" {
                let req_json: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                return TestMockResponse::json(
                    "200 OK",
                    "req-rev-1",
                    json!({
                        "success": true,
                        "data": {
                            "relationship_id": "rel-1",
                            "case_id": "case-a",
                            "relationship_type": "PROFILES_SHARE_OBSERVED_ATTRIBUTE",
                            "source_entity_id": "ent-1",
                            "target_entity_id": "ent-2",
                            "classification": "WEAK_INDICATOR",
                            "score": 25,
                            "review_state": req_json["review_state"],
                            "version": 2,
                            "confidence_level": "LOW",
                            "origin_classification": "PUBLIC_OSINT",
                            "source_platforms": ["bluesky", "github"],
                            "source_references": [],
                            "observed_at_utc": null,
                            "observed_at_unavailable_reason": "NotExposedBySource",
                            "collection_timestamp": "2026-12-12T12:00:00Z",
                            "evidence_ids": ["ev-1", "ev-2"],
                            "signals": [],
                            "conflicts": [],
                            "explanation": "Analytical comparison",
                            "decisions_count": 1
                        },
                        "request_id": "req-rev-1"
                    }),
                );
            }
            if method == "GET" && path == "/api/v1/cases/case-a/timeline" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-tl-1",
                    json!({
                        "success": true,
                        "data": {
                            "case_id": "case-a",
                            "source_event_count": 1,
                            "collection_event_count": 1,
                            "investigator_action_count": 0,
                            "unavailable_timestamp_count": 1,
                            "confirmed_deletion_count": 0,
                            "no_longer_visible_count": 1,
                            "events": [{
                                "event_id": "tl-1",
                                "case_id": "case-a",
                                "kind": "CONTENT_NO_LONGER_VISIBLE",
                                "origin_category": "SOURCE_ACTIVITY",
                                "platform": "bluesky",
                                "actor_ref": null,
                                "source_url": null,
                                "source_timestamp_utc": null,
                                "source_timestamp_unavailable_reason": "NotExposedBySource",
                                "collected_at": "2026-12-12T12:00:00Z",
                                "confirmed_deletion": false,
                                "historical_state": "NO_LONGER_VISIBLE",
                                "origin_classification": "PUBLIC_OSINT",
                                "evidence_ids": ["ev-1"],
                                "related_entity_ids": ["ent-1"],
                                "related_relationship_id": null,
                                "summary": "Item missing on follow-up poll"
                            }]
                        },
                        "request_id": "req-tl-1"
                    }),
                );
            }
            if method == "GET" && path.starts_with("/api/v1/cases/case-a/intel/query") {
                return TestMockResponse::json(
                    "200 OK",
                    "req-q-1",
                    json!({
                        "success": true,
                        "data": {
                            "case_id": "case-a",
                            "query_label": "PROFILES_BY_USERNAME",
                            "entities": [],
                            "relationships": [],
                            "timeline_events": [],
                            "summary_notes": ["Username match alone never proves same person"]
                        },
                        "request_id": "req-q-1"
                    }),
                );
            }
            TestMockResponse::json(
                "404 Not Found",
                "req-404",
                json!({
                    "success": false,
                    "error_code": "NOT_FOUND",
                    "message": "not found",
                    "request_id": "req-404"
                }),
            )
        })
        .await;

        let backend = ApiCliBackend::new(dev_localhost_config(&api_url)).expect("backend");

        // 1. Run `anviksha intel correlate --case case-a`
        let mut t1 = BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Intel(IntelArgs {
                    action: IntelCommand::Correlate {
                        case: Some("case-a".to_owned()),
                    },
                })),
            },
            &mut t1,
            &backend,
        )
        .expect("correlate cli ok");
        let out1 = String::from_utf8(t1.into_writer()).expect("utf8");
        assert!(out1.contains("Rejected Preserved    : 1"));

        // 2. Run `anviksha intel review`
        let mut t2 = BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Intel(IntelArgs {
                    action: IntelCommand::Review {
                        case: Some("case-a".to_owned()),
                        id: "rel-1".to_owned(),
                        state: "REJECTED".to_owned(),
                        version: 1,
                        reason: "Coincidental handle".to_owned(),
                    },
                })),
            },
            &mut t2,
            &backend,
        )
        .expect("review cli ok");
        let out2 = String::from_utf8(t2.into_writer()).expect("utf8");
        assert!(out2.contains("state=REJECTED (v2)"));

        // 3. Run `anviksha intel timeline` & `query`
        let mut t3 = BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Intel(IntelArgs {
                    action: IntelCommand::Timeline {
                        case: Some("case-a".to_owned()),
                    },
                })),
            },
            &mut t3,
            &backend,
        )
        .expect("timeline ok");
        let out3 = String::from_utf8(t3.into_writer()).expect("utf8");
        assert!(out3.contains("confirmed_del=false"));
        assert!(out3.contains("missing_not_deleted=1"));

        let mut t4 = BufferedTerminal::new(Cursor::new(Vec::<u8>::new()), Vec::new(), 80, false);
        run_cli(
            CliArgs {
                command: Some(CliCommand::Intel(IntelArgs {
                    action: IntelCommand::Query {
                        case: Some("case-a".to_owned()),
                        kind: "profiles_by_username".to_owned(),
                        param: Some("alice".to_owned()),
                    },
                })),
            },
            &mut t4,
            &backend,
        )
        .expect("query ok");
        let out4 = String::from_utf8(t4.into_writer()).expect("utf8");
        assert!(out4.contains("PROFILES_BY_USERNAME"));

        api_handle.abort();
    }
}
