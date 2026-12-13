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
pub mod oidc_client;
pub mod settings;
pub mod token_store;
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
    DeepSearchScope, SearchExecutionOutcome, SessionStatusView, SystemStatusReport,
    UnconfiguredCliBackend, ADVANCED_SEARCH_SCOPES, DEEP_SEARCH_SCOPES,
};
pub use cli::{
    AuthArgs, AuthCommand, CasesArgs, CasesCommand, CliArgs, CliCommand, IntelArgs, IntelCommand,
    NormalInputArg, NormalSearchArgs, ScopeTargetArgs, SettingsSectionArg,
};
pub use config::{validate_endpoint_url, CliApiConfig, CliApiConfigSpec};
pub use error::{CliError, CliResult};
pub use menu::{
    parse_main_menu_input, parse_submenu_choice, parse_yes_no, MainMenuOption, MenuAction,
    MAIN_MENU_OPTIONS,
};
pub use oidc_client::{
    LogoutReport, LoopbackCallbackServer, OidcPkceClient, OidcProviderMetadata, PkceAuthChallenge,
};
pub use settings::{run_settings_direct, run_settings_interactive, SettingsItem};
pub use token_store::{
    current_unix_secs, derive_account_key, InMemoryTokenStore, InvestigatorSession,
    OsKeyringTokenStore, StoredTokens, TokenStore, TrustedInvestigatorIdentity,
    UnavailableTokenStore,
};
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
            oidc: None,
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

    // ---- Prompt 15 Deterministic REST API + OIDC PKCE + TokenStore Tests ----

    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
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

    struct EphemeralCliEdKey {
        kid: String,
        pkcs8: Vec<u8>,
        jwk: jsonwebtoken::jwk::Jwk,
    }

    impl EphemeralCliEdKey {
        fn generate(kid: &str) -> Self {
            use jsonwebtoken::jwk::{
                AlgorithmParameters, CommonParameters, EllipticCurve, Jwk, KeyAlgorithm,
                OctetKeyPairParameters, OctetKeyPairType, PublicKeyUse,
            };
            use ring::signature::{Ed25519KeyPair, KeyPair};

            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
            let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());

            let jwk = Jwk {
                common: CommonParameters {
                    public_key_use: Some(PublicKeyUse::Signature),
                    key_operations: None,
                    key_algorithm: Some(KeyAlgorithm::EdDSA),
                    key_id: Some(kid.to_owned()),
                    x509_url: None,
                    x509_chain: None,
                    x509_sha1_fingerprint: None,
                    x509_sha256_fingerprint: None,
                },
                algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                    key_type: OctetKeyPairType::OctetKeyPair,
                    curve: EllipticCurve::Ed25519,
                    x,
                }),
            };

            Self {
                kid: kid.to_owned(),
                pkcs8: pkcs8.as_ref().to_vec(),
                jwk,
            }
        }

        fn sign(&self, claims: &Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.kid = Some(self.kid.clone());
            let enc = jsonwebtoken::EncodingKey::from_ed_der(&self.pkcs8);
            jsonwebtoken::encode(&header, claims, &enc).expect("sign jwt")
        }
    }

    fn dev_localhost_config(api_url: &str, oidc_issuer: Option<&str>) -> CliApiConfig {
        CliApiConfig::try_new(CliApiConfigSpec {
            environment: AppEnvironment::Development,
            api_base_url: Some(api_url.to_owned()),
            oidc_issuer_url: oidc_issuer.map(ToOwned::to_owned),
            oidc_client_id: oidc_issuer.map(|_| "anviksha-cli-test".to_owned()),
            allow_insecure_localhost_http: true,
            connect_timeout_secs: 2,
            request_timeout_secs: 2,
            max_response_bytes: 65_536,
            ..CliApiConfigSpec::default()
        })
        .expect("valid dev localhost cli cfg")
    }

    #[test]
    fn cli_api_url_and_secret_policy_validation() {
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

        // Userinfo / query / ftp / client_secret all rejected.
        let mut with_secret = BTreeMap::new();
        with_secret.insert(
            "ANVIKSHA_API_URL".to_owned(),
            "https://api.anviksha.example".to_owned(),
        );
        with_secret.insert(
            "ANVIKSHA_OIDC_CLIENT_SECRET".to_owned(),
            "forbid-secret".to_owned(),
        );
        assert!(CliApiConfig::from_env_map(&with_secret).is_err());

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
        let (api_url, api_handle) = spawn_mock_http_server(move |_m, path, hdrs, _b| match path {
            "/api/v1/health" => TestMockResponse::json(
                "200 OK",
                "req-health-99",
                json!({
                    "success": true,
                    "data": { "status": "healthy", "service": "anviksha-api", "version": "0.1.0", "database_status": "healthy" },
                    "request_id": "req-health-99"
                }),
            ),
            "/api/v1/cases" => {
                if hdrs.get("authorization").map(String::as_str) != Some("Bearer good-jwt-secret") {
                    return TestMockResponse::json(
                        "401 Unauthorized",
                        "req-unauth-1",
                        json!({
                            "success": false,
                            "error_code": "UNAUTHENTICATED",
                            "message": "bearer rejected",
                            "request_id": "req-unauth-1"
                        }),
                    );
                }
                TestMockResponse::json(
                    "200 OK",
                    "req-cases-2",
                    json!({ "success": true, "data": [], "request_id": "req-cases-2" }),
                )
            }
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

        let mut cfg = dev_localhost_config(&api_url, None);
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

        // 2. API 401
        let err_401 = client
            .list_cases("wrong-token")
            .await
            .expect_err("must 401");
        assert!(matches!(err_401, CliError::AuthenticationRequired { .. }));

        // 3. API 403 preserving request_id
        let cid_forbid = anviksha_core::CaseId::new("case-forbidden").expect("cid");
        let err_403 = client
            .get_case("good-jwt-secret", &cid_forbid)
            .await
            .expect_err("must 403");
        match err_403 {
            CliError::PermissionDenied { request_id, .. } => {
                assert_eq!(request_id.as_deref(), Some("req-forbid-3"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }

        // 4. Redirect disabled -> REDIRECT_BLOCKED and zero requests sent to redirect target
        let cid_redir = anviksha_core::CaseId::new("case-redirect").expect("cid");
        let err_redir = client
            .get_case("good-jwt-secret", &cid_redir)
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
        let err_to = client
            .get_case("good-jwt-secret", &cid_slow)
            .await
            .expect_err("timeout");
        assert!(matches!(err_to, CliError::RequestTimeout { .. }));

        // 6. Oversized response limit
        let cid_huge = anviksha_core::CaseId::new("case-huge").expect("cid");
        let err_huge = client
            .get_case("good-jwt-secret", &cid_huge)
            .await
            .expect_err("oversized");
        assert!(matches!(
            err_huge,
            CliError::ApiRequestFailed {
                ref error_code, ..
            } if error_code == "RESPONSE_TOO_LARGE"
        ));

        // 7. Connection failure on closed port
        let dead_cfg = dev_localhost_config("http://127.0.0.1:9", None);
        let dead_client = AnvikshaApiClient::from_config(&dead_cfg).expect("dead client");
        let err_conn = dead_client.health().await.expect_err("conn refused");
        assert!(matches!(err_conn, CliError::BackendUnavailable { .. }));

        api_handle.abort();
        redir_handle.abort();
    }

    #[tokio::test]
    async fn oidc_pkce_loopback_id_token_refresh_secure_store_and_logout() {
        let ed_key = Arc::new(EphemeralCliEdKey::generate("idp-k1"));
        let expected_verifier_challenge = Arc::new(tokio::sync::Mutex::new(None::<String>));
        let expected_nonce = Arc::new(tokio::sync::Mutex::new(None::<String>));
        let issued_issuer = Arc::new(tokio::sync::Mutex::new(String::new()));

        let k_ref = Arc::clone(&ed_key);
        let ch_ref = Arc::clone(&expected_verifier_challenge);
        let nonce_ref = Arc::clone(&expected_nonce);
        let iss_ref = Arc::clone(&issued_issuer);

        let (idp_url, idp_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            let iss_now = iss_ref.try_lock().map(|g| g.clone()).unwrap_or_default();
            if method == "GET" && path == "/.well-known/openid-configuration" {
                return TestMockResponse::json(
                    "200 OK",
                    "oidc-disc",
                    json!({
                        "issuer": iss_now,
                        "authorization_endpoint": format!("{iss_now}/authorize"),
                        "token_endpoint": format!("{iss_now}/token"),
                        "jwks_uri": format!("{iss_now}/jwks.json"),
                        "end_session_endpoint": format!("{iss_now}/logout")
                    }),
                );
            }
            if method == "GET" && path == "/jwks.json" {
                return TestMockResponse::json(
                    "200 OK",
                    "oidc-jwks",
                    json!({ "keys": [k_ref.jwk] }),
                );
            }
            if method == "POST" && path == "/token" {
                // Verify PKCE public client sends ZERO client_secret!
                assert!(!body.contains("client_secret"));
                let mut params = BTreeMap::new();
                for pair in body.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        params.insert(k.to_owned(), v.to_owned());
                    }
                }
                let grant = params.get("grant_type").map(String::as_str).unwrap_or("");
                let now = current_unix_secs().expect("clock");
                let nonce_val = nonce_ref.try_lock().ok().and_then(|g| g.clone());

                if grant == "authorization_code" {
                    let verifier = params.get("code_verifier").expect("code_verifier");
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    let expected = ch_ref
                        .try_lock()
                        .ok()
                        .and_then(|g| g.clone())
                        .expect("expected challenge");
                    assert_eq!(computed, expected);

                    let id_jwt = k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-cli-alice",
                        "aud": "anviksha-cli-test",
                        "azp": "anviksha-cli-test",
                        "nonce": nonce_val.expect("nonce"),
                        "iat": now,
                        "exp": now + 300,
                        "nbf": now.saturating_sub(5)
                    }));
                    return TestMockResponse::json(
                        "200 OK",
                        "oidc-tok",
                        json!({
                            "access_token": "secret-access-token-abc",
                            "token_type": "Bearer",
                            "expires_in": 300,
                            "refresh_token": "secret-refresh-token-xyz",
                            "id_token": id_jwt
                        }),
                    );
                }

                if grant == "refresh_token" {
                    assert_eq!(
                        params.get("refresh_token").map(String::as_str),
                        Some("secret-refresh-token-xyz")
                    );
                    let id_jwt = k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-cli-alice",
                        "aud": "anviksha-cli-test",
                        "iat": now,
                        "exp": now + 600,
                        "nbf": now.saturating_sub(5)
                    }));
                    return TestMockResponse::json(
                        "200 OK",
                        "oidc-ref",
                        json!({
                            "access_token": "secret-refreshed-access-999",
                            "token_type": "Bearer",
                            "expires_in": 600,
                            "refresh_token": "secret-refresh-token-2",
                            "id_token": id_jwt
                        }),
                    );
                }
            }
            TestMockResponse::json(
                "400 Bad Request",
                "oidc-err",
                json!({ "error": "bad_request" }),
            )
        })
        .await;

        *issued_issuer.lock().await = idp_url.clone();

        // UnavailableTokenStore refuses plaintext persistence cleanly.
        let cfg = dev_localhost_config(&idp_url, Some(&idp_url));
        let unavail_oidc =
            OidcPkceClient::new(cfg.clone(), Arc::new(UnavailableTokenStore)).expect("oidc");
        let unavail_err = unavail_oidc
            .login_interactive_browser(true, |_, _| Ok(()))
            .await
            .expect_err("must fail cleanly without plaintext fallback");
        assert!(matches!(
            unavail_err,
            CliError::SecureStorageUnavailable { .. }
        ));

        // Full OIDC PKCE loopback round-trip with InMemoryTokenStore.
        let store = Arc::new(InMemoryTokenStore::new());
        let oidc = OidcPkceClient::new(cfg.clone(), Arc::clone(&store) as Arc<dyn TokenStore>)
            .expect("oidc");
        let meta = oidc.discover_metadata().await.expect("discover");
        let pkce = PkceAuthChallenge::generate().expect("pkce");
        assert!(!format!("{pkce:?}").contains(pkce.expose_verifier()));

        *expected_verifier_challenge.lock().await = Some(pkce.code_challenge().to_owned());
        *expected_nonce.lock().await = Some(pkce.nonce().to_owned());

        let cb = LoopbackCallbackServer::bind(0)
            .await
            .expect("bind loopback");
        let redirect_uri = cb.redirect_uri().to_owned();
        assert!(redirect_uri.starts_with("http://127.0.0.1:"));

        let state_copy = pkce.state().to_owned();
        let redir_copy = redirect_uri.clone();
        let browser_sim = tokio::spawn(async move {
            let client = reqwest::Client::new();
            let _ = client
                .get(format!("{redir_copy}?code=auth-code-77&state={state_copy}"))
                .send()
                .await
                .expect("callback GET");
        });

        let code = cb
            .wait_for_code(pkce.state(), Duration::from_secs(5))
            .await
            .expect("wait_for_code");
        browser_sim.await.expect("sim");
        assert_eq!(code, "auth-code-77");

        // Reject mismatched state on loopback listener.
        let cb_bad = LoopbackCallbackServer::bind(0).await.expect("bind bad");
        let bad_redir = cb_bad.redirect_uri().to_owned();
        let bad_sim = tokio::spawn(async move {
            let client = reqwest::Client::new();
            let _ = client
                .get(format!("{bad_redir}?code=x&state=tampered-state"))
                .send()
                .await;
        });
        let mismatch_err = cb_bad
            .wait_for_code("expected-state", Duration::from_secs(5))
            .await
            .expect_err("must reject state mismatch");
        bad_sim.await.expect("sim2");
        assert!(matches!(
            mismatch_err,
            CliError::AuthenticationRequired { .. }
        ));

        // Exchange code + PKCE verifier -> validates ID token signature & nonce -> saves to TokenStore.
        let tokens = oidc
            .exchange_authorization_code(&meta, &code, &redirect_uri, &pkce, true)
            .await
            .expect("exchange");
        let tok_dbg = format!("{tokens:?}");
        assert!(!tok_dbg.contains("secret-access-token-abc"));
        assert!(!tok_dbg.contains("secret-refresh-token-xyz"));

        // Refresh token flow succeeds when provider issued refresh_token.
        let refreshed = oidc
            .refresh_tokens(&meta, &tokens, true)
            .await
            .expect("refresh");
        assert_eq!(
            refreshed.expose_access_token(),
            "secret-refreshed-access-999"
        );

        // Logout clears TokenStore and reports honest non-revocation status.
        let logout_rep = oidc.logout(true).await.expect("logout");
        assert!(logout_rep.local_credentials_cleared);
        assert!(!logout_rep.server_revocation_supported);
        assert!(store
            .load(&oidc.account_key().expect("key"))
            .expect("load")
            .is_none());

        idp_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_backend_enforces_cases_search_scopes_settings_and_session_expiry() {
        let (api_url, api_handle) = spawn_mock_http_server(|method, path, hdrs, body| {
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

            if hdrs.get("authorization").map(String::as_str) != Some("Bearer alice-valid-jwt") {
                return TestMockResponse::json(
                    "401 Unauthorized",
                    "req-401",
                    json!({
                        "success": false,
                        "error_code": "UNAUTHENTICATED",
                        "message": "missing or invalid token",
                        "request_id": "req-401"
                    }),
                );
            }

            match (method, path) {
                ("GET", "/api/v1/auth/session") => TestMockResponse::json(
                    "200 OK",
                    "req-sess",
                    json!({
                        "success": true,
                        "data": {
                            "investigator_id": "inv-alice",
                            "username": "alice_analyst",
                            "role": "ANALYST",
                            "active": true,
                            "authorized_case_ids": ["case-a"]
                        },
                        "request_id": "req-sess"
                    }),
                ),
                ("GET", "/api/v1/cases") => TestMockResponse::json(
                    "200 OK",
                    "req-cases",
                    json!({
                        "success": true,
                        "data": [{
                            "id": "case-a",
                            "case_code": "CASE-A",
                            "title": "Authorized Case A",
                            "lead_investigator_id": "inv-lead",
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
                            "title": "Authorized Case A",
                            "lead_investigator_id": "inv-lead",
                            "status": "OPEN",
                            "created_at": "2026-12-01T00:00:00Z"
                        },
                        "request_id": "req-ca"
                    }),
                ),
                ("GET", "/api/v1/cases/case-b") => TestMockResponse::json(
                    "403 Forbidden",
                    "req-cb-403",
                    json!({
                        "success": false,
                        "error_code": "FORBIDDEN",
                        "message": "cross-case access denied",
                        "request_id": "req-cb-403"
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
                                    "initiated_by": "inv-alice",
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

        let store = Arc::new(InMemoryTokenStore::new());
        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::clone(&store) as Arc<dyn TokenStore>,
        )
        .expect("backend");

        // 1. Missing authentication blocks search & case listing cleanly.
        assert!(matches!(
            backend.list_cases(),
            Err(CliError::AuthenticationRequired { .. })
        ));

        // 2. Attach valid non-expired token -> resolves trusted API session from /api/v1/auth/session.
        let now = current_unix_secs().expect("clock");
        let valid_tokens = StoredTokens::try_new(
            "alice-valid-jwt",
            None,
            None,
            now + 600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tok");
        let sess_view = backend.attach_tokens(valid_tokens, true).expect("attach");
        assert!(sess_view.authenticated);
        assert_eq!(
            sess_view
                .trusted_identity
                .as_ref()
                .map(|i| i.investigator_id.as_str()),
            Some("inv-alice")
        );

        // 3. Cross-case denial on unassigned Case B; Case A selection succeeds.
        let case_b = anviksha_core::CaseId::new("case-b").expect("cb");
        assert!(matches!(
            backend.select_case(&case_b),
            Err(CliError::PermissionDenied { .. })
        ));
        assert!(backend.selected_case().is_none());

        let case_a = anviksha_core::CaseId::new("case-a").expect("ca");
        let sel = backend.select_case(&case_a).expect("select case a");
        assert_eq!(sel.id, "case-a");

        // 4. Normal Search submission returns real API investigation ID, request_id, and epistemic findings.
        let input = anviksha_connectors::SearchInput::username("octocat").expect("uname");
        let outcome = backend
            .execute_normal_search(NormalInputKind::Username, &input)
            .expect("normal search");
        assert_eq!(outcome.case_id.as_deref(), Some("case-a"));
        assert_eq!(outcome.request_id.as_deref(), Some("req-inv-1"));
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].status, "OBSERVED");
        assert_eq!(outcome.findings[1].status, "NOT_FOUND");

        // 5. Unsupported Deep Search scope & Unsupported Advanced Search scope are rejected WITHOUT silent downgrade.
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

        // 6. Settings reports real remote DB health from /api/v1/health and marks unexposed fields NOT_EXPOSED without token leakage.
        let report = backend.inspect_status();
        assert!(report.api_connection_status.contains("CONNECTED"));
        assert_eq!(report.database_status, "API REPORTED: healthy");
        assert!(report.evidence_storage_status.contains("NOT_EXPOSED"));
        let report_dbg = format!("{report:?}");
        assert!(!report_dbg.contains("alice-valid-jwt"));

        // 7. Expired token fails safely before API call.
        let expired_tokens = StoredTokens::try_new(
            "alice-valid-jwt",
            None,
            None,
            now.saturating_sub(10),
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("expired");
        backend
            .attach_tokens_without_probe(expired_tokens, false)
            .expect("attach expired");
        assert!(matches!(
            backend.list_cases(),
            Err(CliError::AuthenticationRequired { .. })
        ));

        // 8. Logout clears session & local credential store cleanly.
        let logout = backend.auth_logout().expect("logout");
        assert!(!logout.server_revocation_supported);
        assert!(!backend.session_status().authenticated);

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oidc_id_token_negative_claims_signatures_algs_and_refresh_validation() {
        let ed_key = Arc::new(EphemeralCliEdKey::generate("idp-sec-k1"));
        let rogue_key = EphemeralCliEdKey::generate("idp-sec-k1");
        let mode = Arc::new(tokio::sync::Mutex::new("ok".to_owned()));
        let issued_issuer = Arc::new(tokio::sync::Mutex::new(String::new()));

        let k_ref = Arc::clone(&ed_key);
        let m_ref = Arc::clone(&mode);
        let iss_ref = Arc::clone(&issued_issuer);

        let (idp_url, idp_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            let iss_now = iss_ref.try_lock().map(|g| g.clone()).unwrap_or_default();
            if method == "GET" && path == "/.well-known/openid-configuration" {
                return TestMockResponse::json(
                    "200 OK",
                    "oidc-disc",
                    json!({
                        "issuer": iss_now,
                        "authorization_endpoint": format!("{iss_now}/authorize"),
                        "token_endpoint": format!("{iss_now}/token"),
                        "jwks_uri": format!("{iss_now}/jwks.json")
                    }),
                );
            }
            if method == "GET" && path == "/jwks.json" {
                return TestMockResponse::json(
                    "200 OK",
                    "oidc-jwks",
                    json!({ "keys": [k_ref.jwk] }),
                );
            }
            if method == "POST" && path == "/token" {
                let now = current_unix_secs().expect("clock");
                let cur_mode = m_ref.try_lock().map(|g| g.clone()).unwrap_or_default();

                if cur_mode == "fail_http_400" {
                    return TestMockResponse::json(
                        "400 Bad Request",
                        "oidc-ref-fail",
                        json!({ "error": "invalid_grant" }),
                    );
                }

                let bad_id_token = match cur_mode.as_str() {
                    "wrong_iss" => k_ref.sign(&json!({
                        "iss": "https://wrong-idp.example",
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "wrong_aud" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "other-client-id",
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "multi_aud_missing_azp" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": ["anviksha-cli-test", "extra-aud"],
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "wrong_azp" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": ["anviksha-cli-test", "extra-aud"],
                        "azp": "rogue-azp-client",
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "valid_multi_aud_azp" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": ["anviksha-cli-test", "extra-aud"],
                        "azp": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "wrong_nonce" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "tampered-nonce",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "expired" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now.saturating_sub(600),
                        "exp": now.saturating_sub(120)
                    })),
                    "future_nbf" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now,
                        "nbf": now + 300,
                        "exp": now + 600
                    })),
                    "future_iat" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now + 300,
                        "exp": now + 600
                    })),
                    "hs256_alg" => jsonwebtoken::encode(
                        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
                        &json!({
                            "iss": iss_now,
                            "sub": "sub-alice",
                            "aud": "anviksha-cli-test",
                            "nonce": "n-expected",
                            "iat": now,
                            "exp": now + 300
                        }),
                        &jsonwebtoken::EncodingKey::from_secret(b"sym-secret"),
                    )
                    .expect("hs256"),
                    "none_alg" => format!(
                        "{}.{}.",
                        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
                        URL_SAFE_NO_PAD.encode(
                            json!({
                                "iss": iss_now,
                                "sub": "sub-alice",
                                "aud": "anviksha-cli-test",
                                "nonce": "n-expected",
                                "iat": now,
                                "exp": now + 300
                            })
                            .to_string()
                        )
                    ),
                    "jku_header" => {
                        let mut hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
                        hdr.kid = Some("idp-sec-k1".to_owned());
                        hdr.jku = Some("https://evil.example/jwks.json".to_owned());
                        jsonwebtoken::encode(
                            &hdr,
                            &json!({
                                "iss": iss_now,
                                "sub": "sub-alice",
                                "aud": "anviksha-cli-test",
                                "nonce": "n-expected",
                                "iat": now,
                                "exp": now + 300
                            }),
                            &jsonwebtoken::EncodingKey::from_ed_der(&k_ref.pkcs8),
                        )
                        .expect("jku")
                    }
                    "rogue_sig" => rogue_key.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-alice",
                        "aud": "anviksha-cli-test",
                        "nonce": "n-expected",
                        "iat": now,
                        "exp": now + 300
                    })),
                    "missing_id_token" => {
                        return TestMockResponse::json(
                            "200 OK",
                            "oidc-no-id",
                            json!({
                                "access_token": "acc-no-id",
                                "token_type": "Bearer",
                                "expires_in": 300
                            }),
                        );
                    }
                    "zero_ttl" => {
                        let ok_jwt = k_ref.sign(&json!({
                            "iss": iss_now,
                            "sub": "sub-alice",
                            "aud": "anviksha-cli-test",
                            "iat": now,
                            "exp": now + 300
                        }));
                        return TestMockResponse::json(
                            "200 OK",
                            "oidc-zero-ttl",
                            json!({
                                "access_token": "acc-zero-ttl",
                                "token_type": "Bearer",
                                "expires_in": 0,
                                "id_token": ok_jwt
                            }),
                        );
                    }
                    "sub_swap_refresh" => k_ref.sign(&json!({
                        "iss": iss_now,
                        "sub": "sub-other-person",
                        "aud": "anviksha-cli-test",
                        "iat": now,
                        "exp": now + 300
                    })),
                    _ => unreachable!(),
                };

                let _ = body;
                return TestMockResponse::json(
                    "200 OK",
                    "oidc-tok",
                    json!({
                        "access_token": "acc-tok-test",
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "refresh_token": "ref-tok-1",
                        "id_token": bad_id_token
                    }),
                );
            }
            TestMockResponse::json("404 Not Found", "oidc-404", json!({"error": "not_found"}))
        })
        .await;

        *issued_issuer.lock().await = idp_url.clone();

        let cfg = dev_localhost_config(&idp_url, Some(&idp_url));
        let store = Arc::new(InMemoryTokenStore::new());
        let oidc = OidcPkceClient::new(cfg.clone(), Arc::clone(&store) as Arc<dyn TokenStore>)
            .expect("oidc");
        let meta = oidc.discover_metadata().await.expect("meta");

        let mut pkce = PkceAuthChallenge::generate().expect("pkce");
        // Helper builds deterministic nonce verification by reusing exchange response path:
        // first verify valid_multi_aud_azp fails when nonce mismatches "n-expected", and then test negative cases!
        for case_name in [
            "wrong_iss",
            "wrong_aud",
            "multi_aud_missing_azp",
            "wrong_azp",
            "wrong_nonce",
            "expired",
            "future_nbf",
            "future_iat",
            "hs256_alg",
            "none_alg",
            "jku_header",
            "rogue_sig",
        ] {
            *mode.lock().await = case_name.to_owned();
            let err = oidc
                .exchange_authorization_code(
                    &meta,
                    "c1",
                    "http://127.0.0.1:1/callback",
                    &pkce,
                    false,
                )
                .await
                .expect_err(&format!("case `{case_name}` must be rejected"));
            assert!(
                matches!(err, CliError::AuthenticationRequired { .. }),
                "case `{case_name}` unexpected error: {err:?}"
            );
        }

        // Verify valid multi-audience + matching `azp` succeeds when nonce matches!
        // Build a matching StoredTokens baseline with subject "sub-alice" for refresh negative checks.
        let now = current_unix_secs().expect("clock");
        let valid_base_id = ed_key.sign(&json!({
            "iss": idp_url,
            "sub": "sub-alice",
            "aud": ["anviksha-cli-test", "extra-aud"],
            "azp": "anviksha-cli-test",
            "iat": now,
            "exp": now + 300
        }));
        let base_tokens = StoredTokens::try_new(
            "acc-expired",
            Some("ref-tok-1"),
            Some(&valid_base_id),
            now.saturating_sub(20),
            &idp_url,
            "anviksha-cli-test",
        )
        .expect("base tokens");

        for bad_refresh in [
            "missing_id_token",
            "zero_ttl",
            "sub_swap_refresh",
            "fail_http_400",
        ] {
            *mode.lock().await = bad_refresh.to_owned();
            let err = oidc
                .refresh_tokens(&meta, &base_tokens, false)
                .await
                .expect_err(&format!("refresh `{bad_refresh}` must fail"));
            assert!(matches!(err, CliError::AuthenticationRequired { .. }));
        }

        // Verify `valid_multi_aud_azp` actually passes refresh (nonce optional on refresh)!
        *mode.lock().await = "valid_multi_aud_azp".to_owned();
        let refreshed_ok = oidc
            .refresh_tokens(&meta, &base_tokens, false)
            .await
            .expect("multi_aud + valid azp succeeds on refresh");
        assert_eq!(refreshed_ok.expose_access_token(), "acc-tok-test");

        // Verify ApiCliBackend clears BOTH in-memory session AND TokenStore when refresh fails!
        *mode.lock().await = "fail_http_400".to_owned();
        let backend =
            ApiCliBackend::new(cfg, Arc::clone(&store) as Arc<dyn TokenStore>).expect("backend");
        backend
            .attach_tokens_without_probe(base_tokens, true)
            .expect("saved expired tokens");
        assert!(store
            .load(&oidc.account_key().expect("k"))
            .expect("load")
            .is_some());
        let list_err = backend.list_cases().expect_err("failed refresh denies");
        assert!(matches!(list_err, CliError::AuthenticationRequired { .. }));
        assert!(!backend.session_status().authenticated);
        assert!(store
            .load(&oidc.account_key().expect("k"))
            .expect("load after fail")
            .is_none());
        let _ = &mut pkce;

        idp_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oidc_loopback_callback_expiration_duplicate_path_and_bearer_separation() {
        // 1. Expired loopback callback returns RequestTimeout.
        let cb_exp = LoopbackCallbackServer::bind(0).await.expect("bind exp");
        let exp_err = cb_exp
            .wait_for_code("state-exp", Duration::from_millis(50))
            .await
            .expect_err("must expire");
        assert!(matches!(exp_err, CliError::RequestTimeout { .. }));

        // 2. Unexpected path rejected.
        let cb_path = LoopbackCallbackServer::bind(0).await.expect("bind path");
        let path_uri = cb_path
            .redirect_uri()
            .replace("/callback", "/unexpected?code=c&state=s");
        let h1 = tokio::spawn(async move {
            let _ = reqwest::Client::new().get(path_uri).send().await;
        });
        let path_err = cb_path
            .wait_for_code("s", Duration::from_secs(5))
            .await
            .expect_err("wrong path rejected");
        h1.await.expect("h1");
        assert!(matches!(path_err, CliError::AuthenticationRequired { .. }));

        // 3. Non-GET method rejected.
        let cb_post = LoopbackCallbackServer::bind(0).await.expect("bind post");
        let post_uri = format!("{}?code=c&state=s", cb_post.redirect_uri());
        let h2 = tokio::spawn(async move {
            let _ = reqwest::Client::new().post(post_uri).send().await;
        });
        let post_err = cb_post
            .wait_for_code("s", Duration::from_secs(5))
            .await
            .expect_err("POST rejected");
        h2.await.expect("h2");
        assert!(matches!(post_err, CliError::AuthenticationRequired { .. }));

        // 4. Duplicate `code` query parameter rejected (HTTP parameter pollution defense).
        let cb_dup_q = LoopbackCallbackServer::bind(0).await.expect("bind dupq");
        let dup_q_uri = format!("{}?code=c1&code=c2&state=s", cb_dup_q.redirect_uri());
        let h3 = tokio::spawn(async move {
            let _ = reqwest::Client::new().get(dup_q_uri).send().await;
        });
        let dup_q_err = cb_dup_q
            .wait_for_code("s", Duration::from_secs(5))
            .await
            .expect_err("duplicate code param rejected");
        h3.await.expect("h3");
        assert!(matches!(dup_q_err, CliError::AuthenticationRequired { .. }));

        // 5. One-shot callback closes listener immediately; duplicate HTTP request afterwards fails.
        let cb_once = LoopbackCallbackServer::bind(0).await.expect("bind once");
        let once_uri = format!("{}?code=once-code&state=once-state", cb_once.redirect_uri());
        let once_uri_replay = once_uri.clone();
        let h4 = tokio::spawn(async move {
            let resp = reqwest::Client::new()
                .get(once_uri)
                .send()
                .await
                .expect("first callback");
            let status = resp.status();
            let text = resp.text().await.expect("html");
            // Browser HTML must never echo code or state.
            assert_eq!(status, reqwest::StatusCode::OK);
            assert!(!text.contains("once-code"));
            assert!(!text.contains("once-state"));
        });
        let got_code = cb_once
            .wait_for_code("once-state", Duration::from_secs(5))
            .await
            .expect("once code");
        h4.await.expect("h4");
        assert_eq!(got_code, "once-code");

        // Replay to closed loopback port is refused.
        let replay_res = reqwest::Client::new().get(once_uri_replay).send().await;
        assert!(replay_res.is_err());

        // 6. Access token vs ID token separation: API requests send access_token and NEVER id_token.
        let seen_auth = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_ref = Arc::clone(&seen_auth);
        let (api_url, api_handle) = spawn_mock_http_server(move |_m, path, hdrs, _b| {
            if let Some(auth) = hdrs.get("authorization") {
                if let Ok(mut g) = seen_ref.try_lock() {
                    g.push(auth.clone());
                }
            }
            if path == "/api/v1/cases" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sep",
                    json!({ "success": true, "data": [], "request_id": "req-sep" }),
                );
            }
            TestMockResponse::json("404 Not Found", "req-404", json!({"error": "nf"}))
        })
        .await;

        let now = current_unix_secs().expect("clock");
        let tokens = StoredTokens::try_new(
            "oauth-access-token-only",
            None,
            Some("oidc-id-token-must-never-be-sent"),
            now + 300,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("toks");
        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        backend
            .attach_tokens_without_probe(tokens, false)
            .expect("attach");
        let _ = backend.list_cases().expect("list cases");

        let headers_seen = seen_auth.lock().await.clone();
        assert_eq!(
            headers_seen,
            vec!["Bearer oauth-access-token-only".to_owned()]
        );
        assert!(!headers_seen
            .iter()
            .any(|h| h.contains("oidc-id-token-must-never-be-sent")));

        api_handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_deep_search_bluesky_workflow_and_direct_mode() {
        let seen_deep_reqs = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_ref = Arc::clone(&seen_deep_reqs);

        let (api_url, api_handle) = spawn_mock_http_server(move |method, path, _hdrs, body| {
            if method == "GET" && path == "/api/v1/auth/session" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sess-bsky",
                    json!({
                        "success": true,
                        "data": {
                            "investigator_id": "inv-alice",
                            "username": "alice_analyst",
                            "role": "ANALYST",
                            "active": true,
                            "authorized_case_ids": ["case-a"]
                        },
                        "request_id": "req-sess-bsky"
                    }),
                );
            }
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

        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        let now = current_unix_secs().expect("clock");
        let tokens = StoredTokens::try_new(
            "cli-deep-jwt",
            None,
            None,
            now + 600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tokens");
        backend.attach_tokens(tokens, false).expect("attach");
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
            if method == "GET" && path == "/api/v1/auth/session" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sess-diag",
                    json!({
                        "success": true,
                        "data": {
                            "investigator_id": "inv-alice",
                            "username": "alice_analyst",
                            "role": "ANALYST",
                            "active": true,
                            "authorized_case_ids": ["case-a"]
                        },
                        "request_id": "req-sess-diag"
                    }),
                );
            }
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

        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        let now = current_unix_secs().expect("clock");
        let tokens = StoredTokens::try_new(
            "cli-diag-secret-jwt",
            None,
            None,
            now + 600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tokens");
        backend.attach_tokens(tokens, false).expect("attach");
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
        assert!(!rendered.contains("cli-diag-secret-jwt"));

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
            if method == "GET" && path == "/api/v1/auth/session" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sess-masto",
                    json!({
                        "success": true,
                        "data": {
                            "investigator_id": "inv-alice",
                            "username": "alice_analyst",
                            "role": "ANALYST",
                            "active": true,
                            "authorized_case_ids": ["case-a"]
                        },
                        "request_id": "req-sess-masto"
                    }),
                );
            }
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

        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        let now = current_unix_secs().expect("clock");
        let tokens = StoredTokens::try_new(
            "cli-masto-jwt",
            None,
            None,
            now + 600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tokens");
        backend.attach_tokens(tokens, false).expect("attach");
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
            if method == "GET" && path == "/api/v1/auth/session" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sess",
                    json!({"success": true, "data": {"investigator_id": "inv-1", "username": "analyst", "role": "ANALYST", "active": true, "authorized_case_ids": ["case-a"]}, "request_id": "req-sess"}),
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

        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        let now = current_unix_secs().expect("clock");
        let tokens = StoredTokens::try_new(
            "cli-reddit-jwt",
            None,
            None,
            now + 600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tokens");
        backend.attach_tokens(tokens, false).expect("attach");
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
            if method == "GET" && path == "/api/v1/auth/session" {
                return TestMockResponse::json(
                    "200 OK",
                    "req-sess-intel",
                    json!({
                        "success": true,
                        "data": {
                            "investigator_id": "inv-alice",
                            "username": "alice_analyst",
                            "role": "ANALYST",
                            "active": true,
                            "authorized_case_ids": ["case-a"]
                        },
                        "request_id": "req-sess-intel"
                    }),
                );
            }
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

        let backend = ApiCliBackend::new(
            dev_localhost_config(&api_url, None),
            Arc::new(InMemoryTokenStore::new()),
        )
        .expect("backend");
        let now = current_unix_secs().expect("now");
        let tokens = StoredTokens::try_new(
            "cli-intel-jwt",
            None,
            None,
            now + 3600,
            "https://idp.example",
            "anviksha-cli-test",
        )
        .expect("tokens");
        backend.attach_tokens(tokens, false).expect("attach");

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
