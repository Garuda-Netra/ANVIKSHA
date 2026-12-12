//! # `anviksha-config` — Runtime Configuration & Secret Wrapper
//!
//! Provides strongly typed, validated runtime configuration for **ANVIKSHA (अन्वीक्षा)**.
//!
//! ## Design Highlights
//!
//! - Reads configuration strictly from runtime environment variables (`ANVIKSHA_*`) via
//!   [`load_from_process_env`] or the pure parser [`load_from_pairs`].
//! - Never reads `.env` files automatically and never fabricates missing production settings.
//! - Wraps API credentials and database DSNs in secret-redacting types ([`SecretString`]) so
//!   `Debug`, errors, and [`AppConfig::redacted_summary`] never expose credentials.
//! - Keeps zero external dependencies (`std` + `anviksha-core`).

pub mod app;
pub mod database;
pub mod environment;
pub mod error;
pub mod logging;
pub mod oidc;
pub mod secrets;
pub mod server;
pub mod storage;

pub use app::{AppConfig, AppEnvironment, AppMetadata, MastodonConfig, ProxyConfig, RedditConfig};
pub use database::{DatabaseBackend, DatabaseConfig, DEFAULT_DEV_DATABASE_URL};
pub use environment::{
    load_from_pairs, load_from_process_env, ENV_APP_ENV, ENV_CENSYS_API_ID, ENV_CENSYS_API_SECRET,
    ENV_DATABASE_URL, ENV_EVIDENCE_MAX_CAPTURE_BYTES, ENV_EVIDENCE_STORAGE_PATH, ENV_GITHUB_TOKEN,
    ENV_HIBP_API_KEY, ENV_LOG_FORMAT, ENV_LOG_LEVEL, ENV_MASTODON_ACCESS_TOKEN,
    ENV_MASTODON_ALLOWED_INSTANCES, ENV_MASTODON_INSTANCE, ENV_NVD_API_KEY, ENV_OIDC_ALLOWED_ALGS,
    ENV_OIDC_AUDIENCE, ENV_OIDC_CLOCK_SKEW_SECS, ENV_OIDC_DISCOVERY_URL, ENV_OIDC_ISSUER_URL,
    ENV_OIDC_JWKS_CACHE_TTL_SECS, ENV_OIDC_JWKS_MAX_KEYS, ENV_OIDC_JWKS_MIN_REFRESH_SECS,
    ENV_OIDC_JWKS_URL, ENV_PREFIX, ENV_PROXY_URL, ENV_REDDIT_CLIENT_ID, ENV_REDDIT_CLIENT_SECRET,
    ENV_REDDIT_ENABLED, ENV_REDDIT_REDIRECT_URI, ENV_REDDIT_USER_AGENT, ENV_SERVER_HOST,
    ENV_SERVER_PORT, ENV_SHODAN_API_KEY, ENV_VIRUSTOTAL_API_KEY, ENV_YOUTUBE_API_KEY,
};
pub use error::{ConfigError, ConfigResult};
pub use logging::{LogFormat, LogLevel, LoggingConfig};
pub use oidc::{
    OidcConfig, OidcConfigSpec, OidcSigningAlgorithm, DEFAULT_JWKS_CACHE_TTL_SECS,
    DEFAULT_JWKS_MAX_KEYS, DEFAULT_JWKS_MIN_REFRESH_SECS, DEFAULT_OIDC_CLOCK_SKEW_SECS,
};
pub use secrets::{ConnectorCredentials, SecretString};
pub use server::{ServerConfig, DEFAULT_SERVER_HOST, DEFAULT_SERVER_PORT};
pub use storage::{
    EvidenceStorageConfig, DEFAULT_EVIDENCE_STORAGE_PATH, DEFAULT_MAX_CAPTURE_BYTES,
};

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-config`.
pub fn crate_descriptor() -> CrateDescriptor {
    CrateDescriptor {
        name: "anviksha-config",
        purpose: "Settings, database backend, proxy, and logging configuration",
        stage: CrateStage::DomainFoundation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn default_configuration_is_valid_for_development() {
        let cfg = AppConfig::development_default().expect("dev default should succeed");
        assert_eq!(cfg.app.environment, AppEnvironment::Development);
        assert_eq!(cfg.server.host(), "127.0.0.1");
        assert_eq!(cfg.server.port(), 8080);
        assert_eq!(cfg.database.backend(), DatabaseBackend::Sqlite);
        assert_eq!(cfg.logging.level, LogLevel::Info);
        assert!(cfg.proxy.is_none());
        assert!(cfg.credentials.configured_connectors().is_empty());
        assert!(cfg.validate().is_ok());

        let parsed_empty = load_from_pairs(Vec::<(String, String)>::new())
            .expect("empty env should produce valid development defaults");
        assert_eq!(parsed_empty, cfg);
    }

    #[test]
    fn environment_variable_parsing_populates_all_fields() {
        let vars = kv(&[
            ("ANVIKSHA_ENV", "production"),
            ("ANVIKSHA_LOG_LEVEL", "warn"),
            ("ANVIKSHA_LOG_FORMAT", "json"),
            ("ANVIKSHA_SERVER_HOST", "127.0.0.1"),
            ("ANVIKSHA_SERVER_PORT", "9443"),
            (
                "ANVIKSHA_DATABASE_URL",
                "postgres://anviksha:top_secret_pw@db.internal:5432/anviksha_prod",
            ),
            (
                "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                "/var/lib/anviksha/evidence",
            ),
            ("ANVIKSHA_EVIDENCE_MAX_CAPTURE_BYTES", "10485760"),
            ("ANVIKSHA_PROXY_URL", "socks5h://127.0.0.1:9050"),
            ("ANVIKSHA_GITHUB_TOKEN", "ghp_placeholder_test_value"),
            ("ANVIKSHA_NVD_API_KEY", "nvd_placeholder_test_value"),
        ]);

        let cfg = load_from_pairs(vars).expect("valid production env should parse");
        assert_eq!(cfg.app.environment, AppEnvironment::Production);
        assert_eq!(cfg.logging.level, LogLevel::Warn);
        assert_eq!(cfg.logging.format, LogFormat::Json);
        assert_eq!(cfg.server.bind_display(), "127.0.0.1:9443");
        assert_eq!(cfg.database.backend(), DatabaseBackend::Postgres);
        assert_eq!(
            cfg.storage.root_path().to_str(),
            Some("/var/lib/anviksha/evidence")
        );
        assert_eq!(cfg.storage.max_capture_bytes(), 10_485_760);
        assert_eq!(
            cfg.proxy.as_ref().map(ProxyConfig::expose_url),
            Some("socks5h://127.0.0.1:9050")
        );
        assert_eq!(
            cfg.credentials
                .github_token
                .as_ref()
                .map(SecretString::expose_secret),
            Some("ghp_placeholder_test_value")
        );
        assert_eq!(
            cfg.credentials.configured_connectors(),
            vec!["github".to_owned(), "nvd".to_owned()]
        );
    }

    #[test]
    fn invalid_port_is_rejected() {
        for bad_port in ["0", "65536", "-1", "abc", ""] {
            let err = load_from_pairs(kv(&[("ANVIKSHA_SERVER_PORT", bad_port)]))
                .expect_err("invalid port must be rejected");
            assert!(matches!(
                err,
                ConfigError::InvalidValue {
                    field: "server.port",
                    env_var: Some("ANVIKSHA_SERVER_PORT"),
                    ..
                }
            ));
        }
    }

    #[test]
    fn invalid_environment_is_rejected() {
        for bad_env in ["", "   ", "local", "prod_invalid"] {
            let err = load_from_pairs(kv(&[("ANVIKSHA_ENV", bad_env)]))
                .expect_err("invalid environment must fail");
            assert!(matches!(
                err,
                ConfigError::InvalidValue {
                    field: "app.environment",
                    env_var: Some("ANVIKSHA_ENV"),
                    ..
                }
            ));
        }
    }

    #[test]
    fn missing_production_database_configuration_is_rejected() {
        let err = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                "/var/lib/anviksha/evidence",
            ),
        ]))
        .expect_err("production without ANVIKSHA_DATABASE_URL must fail");

        assert!(matches!(
            err,
            ConfigError::MissingRequired {
                field: "database.url",
                env_var: "ANVIKSHA_DATABASE_URL",
                ..
            }
        ));

        let placeholder_err = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_DATABASE_URL",
                "postgres://anviksha:CHANGE_ME_DB_PASSWORD@127.0.0.1:5432/anviksha",
            ),
            (
                "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                "/var/lib/anviksha/evidence",
            ),
        ]))
        .expect_err("placeholder password must be rejected in production");
        assert!(matches!(
            placeholder_err,
            ConfigError::ValidationFailed {
                field: "database.url",
                ..
            }
        ));
    }

    #[test]
    fn optional_connector_credentials_handle_unset_empty_and_paired_keys() {
        let cfg = load_from_pairs(kv(&[
            ("ANVIKSHA_SHODAN_API_KEY", ""),
            ("ANVIKSHA_HIBP_API_KEY", "hibp_sample_token"),
        ]))
        .expect("empty optional key is treated as unset");

        assert!(cfg.credentials.shodan_api_key.is_none());
        assert_eq!(
            cfg.credentials
                .hibp_api_key
                .as_ref()
                .map(SecretString::expose_secret),
            Some("hibp_sample_token")
        );

        let partial_censys = load_from_pairs(kv(&[("ANVIKSHA_CENSYS_API_ID", "id_only")]))
            .expect_err("partial Censys credentials must fail validation");
        assert!(matches!(
            partial_censys,
            ConfigError::ValidationFailed {
                field: "credentials.censys",
                ..
            }
        ));

        let whitespace_key = load_from_pairs(kv(&[("ANVIKSHA_GITHUB_TOKEN", "   ")]))
            .expect_err("whitespace-only credential should be rejected");
        assert!(matches!(
            whitespace_key,
            ConfigError::InvalidValue {
                field: "credentials",
                env_var: Some("ANVIKSHA_GITHUB_TOKEN"),
                ..
            }
        ));
    }

    #[test]
    fn secrets_and_passwords_are_redacted_in_debug_errors_and_summaries() {
        let secret_token = "ultra_secret_api_token_9911";
        let db_pass = "ultra_secret_db_pass_8822";
        let proxy_pass = "ultra_secret_proxy_pass_7733";

        let secret = SecretString::new(secret_token).expect("valid secret");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert!(!format!("{secret:?}").contains(secret_token));

        let cfg = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_DATABASE_URL",
                &format!("postgres://anviksha:{db_pass}@db.local:5432/anviksha"),
            ),
            (
                "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                "/var/lib/anviksha/evidence",
            ),
            (
                "ANVIKSHA_PROXY_URL",
                &format!("http://proxyuser:{proxy_pass}@127.0.0.1:8888"),
            ),
            ("ANVIKSHA_SHODAN_API_KEY", secret_token),
        ]))
        .expect("valid config");

        let debug_dump = format!("{cfg:?}");
        let summary = cfg.redacted_summary();
        for output in [&debug_dump, &summary] {
            assert!(!output.contains(secret_token));
            assert!(!output.contains(db_pass));
            assert!(!output.contains(proxy_pass));
            assert!(output.contains("[REDACTED]"));
        }

        let err = DatabaseConfig::from_url(
            "mysql://user:secret_pw_123@host/db",
            Some("ANVIKSHA_DATABASE_URL"),
        )
        .expect_err("unsupported scheme");
        assert!(!err.to_string().contains("secret_pw_123"));
    }

    #[test]
    fn invalid_storage_configuration_is_rejected() {
        for bad_path in ["", "   ", "../outside", "/var/lib/../escape"] {
            let err = load_from_pairs(kv(&[("ANVIKSHA_EVIDENCE_STORAGE_PATH", bad_path)]))
                .expect_err("invalid storage path must fail");
            assert!(matches!(
                err,
                ConfigError::InvalidValue {
                    field: "storage.root_path",
                    env_var: Some("ANVIKSHA_EVIDENCE_STORAGE_PATH"),
                    ..
                }
            ));
        }

        let missing_prod_storage = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_DATABASE_URL",
                "postgres://anviksha:real_pw@127.0.0.1:5432/anviksha",
            ),
        ]))
        .expect_err("missing production storage path must fail");
        assert!(matches!(
            missing_prod_storage,
            ConfigError::MissingRequired {
                field: "storage.root_path",
                env_var: "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                ..
            }
        ));
    }

    #[test]
    fn invalid_proxy_configuration_is_rejected() {
        for bad_proxy in [
            "   ",
            "ftp://127.0.0.1:21",
            "http://",
            "socks5://proxy:0",
            "https://proxy:99999",
            "http://bad host:8080",
        ] {
            let err = load_from_pairs(kv(&[("ANVIKSHA_PROXY_URL", bad_proxy)]))
                .expect_err("invalid proxy URL must fail");
            assert!(matches!(
                err,
                ConfigError::InvalidValue {
                    field: "proxy.url",
                    env_var: Some("ANVIKSHA_PROXY_URL"),
                    ..
                }
            ));
        }
    }

    #[test]
    fn configuration_validation_catches_cross_field_and_host_errors() {
        let bad_host = load_from_pairs(kv(&[("ANVIKSHA_SERVER_HOST", "http://127.0.0.1")]))
            .expect_err("host with scheme must fail");
        assert!(matches!(
            bad_host,
            ConfigError::InvalidValue {
                field: "server.host",
                ..
            }
        ));

        let bad_log = load_from_pairs(kv(&[("ANVIKSHA_LOG_LEVEL", "verbose")]))
            .expect_err("unsupported log level must fail");
        assert!(matches!(
            bad_log,
            ConfigError::InvalidValue {
                field: "logging.level",
                ..
            }
        ));

        let mut manual = AppConfig::development_default().expect("dev default");
        manual.credentials.censys_api_id = Some(SecretString::new("only_id").expect("secret"));
        assert!(matches!(
            manual.validate(),
            Err(ConfigError::ValidationFailed {
                field: "credentials.censys",
                ..
            })
        ));
    }

    #[test]
    fn oidc_configuration_validates_https_algorithms_and_partial_settings() {
        // Production rejects http:// OIDC URLs.
        let prod_http = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_DATABASE_URL",
                "postgres://user:pw@db.internal:5432/db",
            ),
            ("ANVIKSHA_EVIDENCE_STORAGE_PATH", "/var/lib/anviksha/vault"),
            (
                "ANVIKSHA_OIDC_ISSUER_URL",
                "http://idp.internal/realms/anviksha",
            ),
            ("ANVIKSHA_OIDC_AUDIENCE", "anviksha-api"),
            ("ANVIKSHA_OIDC_JWKS_URL", "https://idp.internal/jwks"),
        ]));
        assert!(matches!(
            prod_http,
            Err(ConfigError::InvalidValue {
                field: "oidc.issuer_url",
                ..
            })
        ));

        // Rejects unsigned `none` algorithm.
        let bad_alg = load_from_pairs(kv(&[
            ("ANVIKSHA_OIDC_ISSUER_URL", "https://idp.example.org"),
            ("ANVIKSHA_OIDC_AUDIENCE", "anviksha-api"),
            ("ANVIKSHA_OIDC_JWKS_URL", "https://idp.example.org/jwks"),
            ("ANVIKSHA_OIDC_ALLOWED_ALGS", "none"),
        ]));
        assert!(matches!(
            bad_alg,
            Err(ConfigError::InvalidValue {
                field: "oidc.allowed_algorithms",
                ..
            })
        ));

        // Partial OIDC vars fail cleanly instead of guessing defaults.
        let partial = load_from_pairs(kv(&[(
            "ANVIKSHA_OIDC_ISSUER_URL",
            "https://idp.example.org",
        )]));
        assert!(matches!(partial, Err(ConfigError::MissingRequired { .. })));

        // Valid production OIDC parses and preserves bounds.
        let valid = load_from_pairs(kv(&[
            ("ANVIKSHA_ENV", "production"),
            (
                "ANVIKSHA_DATABASE_URL",
                "postgres://user:pw@db.internal:5432/db",
            ),
            ("ANVIKSHA_EVIDENCE_STORAGE_PATH", "/var/lib/anviksha/vault"),
            ("ANVIKSHA_OIDC_ISSUER_URL", "https://idp.example.org/"),
            ("ANVIKSHA_OIDC_AUDIENCE", "anviksha-api"),
            (
                "ANVIKSHA_OIDC_JWKS_URL",
                "https://idp.example.org/.well-known/jwks.json",
            ),
            ("ANVIKSHA_OIDC_ALLOWED_ALGS", "RS256,EdDSA"),
            ("ANVIKSHA_OIDC_CLOCK_SKEW_SECS", "45"),
        ]))
        .expect("valid prod oidc");
        let oidc = valid.oidc.as_ref().expect("oidc present");
        assert_eq!(oidc.issuer_url(), "https://idp.example.org");
        assert_eq!(oidc.clock_skew_secs(), 45);
        assert_eq!(
            oidc.allowed_algorithms(),
            &[OidcSigningAlgorithm::Rs256, OidcSigningAlgorithm::EdDsa]
        );
    }

    #[test]
    fn mastodon_instance_allowlist_and_token_redaction() {
        let valid = load_from_pairs(kv(&[
            ("ANVIKSHA_MASTODON_INSTANCE", "Mastodon.Social"),
            (
                "ANVIKSHA_MASTODON_ALLOWED_INSTANCES",
                "fosstodon.org, infosec.exchange",
            ),
            ("ANVIKSHA_MASTODON_ACCESS_TOKEN", "masto-secret-tok-999"),
        ]))
        .expect("valid mastodon config");
        let m = valid.mastodon.as_ref().expect("mastodon cfg");
        assert_eq!(m.default_instance.as_deref(), Some("mastodon.social"));
        assert_eq!(
            m.allowed_instances,
            vec!["fosstodon.org", "infosec.exchange", "mastodon.social"]
        );
        let summary = valid.redacted_summary();
        assert!(summary.contains("mastodon"));
        assert!(!summary.contains("masto-secret-tok-999"));
        assert!(!format!("{valid:?}").contains("masto-secret-tok-999"));

        // Rejects scheme, IP literals, ports, and localhost/internal suffixes.
        for bad in [
            "https://mastodon.social",
            "127.0.0.1",
            "mastodon.social:8443",
            "localhost",
            "masto.internal",
        ] {
            assert!(load_from_pairs(kv(&[("ANVIKSHA_MASTODON_ALLOWED_INSTANCES", bad)])).is_err());
        }
    }

    #[test]
    fn reddit_oauth_config_validation_and_secret_redaction() {
        let valid = load_from_pairs(kv(&[
            ("ANVIKSHA_REDDIT_ENABLED", "true"),
            ("ANVIKSHA_REDDIT_CLIENT_ID", "red-client-id-123"),
            ("ANVIKSHA_REDDIT_CLIENT_SECRET", "red-super-secret-456"),
            (
                "ANVIKSHA_REDDIT_USER_AGENT",
                "linux:anviksha-osint:0.1 (by /u/anviksha_test)",
            ),
            (
                "ANVIKSHA_REDDIT_REDIRECT_URI",
                "https://anviksha.example.org/callback",
            ),
        ]))
        .expect("valid reddit config");

        let r = valid.reddit.as_ref().expect("reddit cfg");
        assert!(r.enabled);
        assert_eq!(
            r.user_agent,
            "linux:anviksha-osint:0.1 (by /u/anviksha_test)"
        );
        assert_eq!(
            r.redirect_uri.as_deref(),
            Some("https://anviksha.example.org/callback")
        );

        let summary = valid.redacted_summary();
        let dbg = format!("{valid:?}");
        assert!(summary.contains("reddit=enabled"));
        assert!(summary.contains("reddit"));
        assert!(!summary.contains("red-client-id-123"));
        assert!(!summary.contains("red-super-secret-456"));
        assert!(!dbg.contains("red-client-id-123"));
        assert!(!dbg.contains("red-super-secret-456"));

        // Fail closed when enabled without credentials or User-Agent.
        assert!(matches!(
            load_from_pairs(kv(&[
                ("ANVIKSHA_REDDIT_ENABLED", "true"),
                ("ANVIKSHA_REDDIT_USER_AGENT", "linux:test:1 (by /u/a)"),
            ])),
            Err(ConfigError::MissingRequired {
                field: "credentials.reddit_client_id",
                ..
            })
        ));
        assert!(matches!(
            load_from_pairs(kv(&[
                ("ANVIKSHA_REDDIT_ENABLED", "true"),
                ("ANVIKSHA_REDDIT_CLIENT_ID", "id-only"),
                ("ANVIKSHA_REDDIT_CLIENT_SECRET", "sec-only"),
            ])),
            Err(ConfigError::MissingRequired {
                field: "reddit.user_agent",
                ..
            })
        ));

        // Paired credential invariant rejects client_id without client_secret.
        assert!(matches!(
            load_from_pairs(kv(&[("ANVIKSHA_REDDIT_CLIENT_ID", "id-only")])),
            Err(ConfigError::ValidationFailed {
                field: "credentials.reddit",
                ..
            })
        ));

        // Production rejects non-HTTPS redirect URI.
        assert!(matches!(
            load_from_pairs(kv(&[
                ("ANVIKSHA_ENV", "production"),
                (
                    "ANVIKSHA_DATABASE_URL",
                    "postgres://user:pw@db.internal:5432/db"
                ),
                ("ANVIKSHA_EVIDENCE_STORAGE_PATH", "/var/lib/anviksha/vault"),
                ("ANVIKSHA_REDDIT_ENABLED", "false"),
                (
                    "ANVIKSHA_REDDIT_REDIRECT_URI",
                    "http://localhost:8080/reddit/cb"
                ),
            ])),
            Err(ConfigError::InvalidValue {
                field: "reddit.redirect_uri",
                ..
            })
        ));
    }
}
