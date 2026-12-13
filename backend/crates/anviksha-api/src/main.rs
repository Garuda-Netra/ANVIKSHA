//! Daemon entrypoint for `anvikshad` HTTP API server.
//!
//! Reads validated environment configuration via `anviksha-config`, connects the database pool,
//! runs pending migrations, ensures `inv-local-operator` exists, binds the Axum server strictly
//! to loopback (`127.0.0.1` / `::1` / `localhost`), and serves `/health`, `/api/v1/health`,
//! `/api/v1/openapi.json`, and unauthenticated `/api/v1/*` local workstation routes.

use std::io::Write;
use std::sync::Arc;

use anviksha_api::{build_router, crate_descriptor, ApiSecurityConfig, ApiState};
use anviksha_config::{load_from_process_env, AppEnvironment};
use anviksha_connectors::{
    BlueskyCollectionBounds, BlueskyConnector, ConnectorRegistry, EvidenceImportConnector,
    GitHubConnector, HttpRequestConfig, MastodonCollectionBounds, MastodonConnector, NvdConnector,
    RedditCollectionBounds, RedditConnector, DEFAULT_GITHUB_API_BASE, DEFAULT_NVD_API_BASE,
};
use anviksha_engine::{InvestigationEngine, OutboundNetworkPolicy};
use anviksha_evidence::EvidenceVault;
use anviksha_security::PolicyEngine;
use anviksha_storage::{DatabasePool, StoragePoolConfig};

fn emit_stderr(msg: &str) {
    let mut stderr = std::io::stderr();
    let _ = writeln!(stderr, "{msg}");
}

#[tokio::main]
async fn main() {
    let desc = crate_descriptor();
    let cfg = match load_from_process_env() {
        Ok(c) => c,
        Err(err) => {
            emit_stderr(&format!("anvikshad configuration error: {err}"));
            std::process::exit(1);
        }
    };

    let pool_cfg = StoragePoolConfig::for_backend(cfg.database.backend());
    let require_migration = cfg.app.environment == AppEnvironment::Production;
    let pool = match DatabasePool::connect(&cfg.database, require_migration, pool_cfg).await {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(&format!("anvikshad database connection failed: {err}"));
            std::process::exit(1);
        }
    };

    if let Err(err) = pool.migrate().await {
        emit_stderr(&format!("anvikshad migration failed: {err}"));
        std::process::exit(1);
    }

    let vault = match EvidenceVault::new(&cfg.storage) {
        Ok(v) => v,
        Err(err) => {
            emit_stderr(&format!("anvikshad evidence vault error: {err}"));
            std::process::exit(1);
        }
    };

    let mut registry = ConnectorRegistry::new();
    match EvidenceImportConnector::new(pool.clone()) {
        Ok(ev_conn) => {
            if let Err(err) = registry.register_deep(Arc::new(ev_conn)) {
                emit_stderr(&format!("anvikshad connector registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad evidence-import init warning: {err}")),
    }
    match BlueskyConnector::new(
        HttpRequestConfig::default(),
        cfg.proxy.as_ref(),
        BlueskyCollectionBounds::default(),
    ) {
        Ok(bsky_conn) => {
            if let Err(err) = registry.register_deep(Arc::new(bsky_conn)) {
                emit_stderr(&format!("anvikshad bluesky registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad bluesky init warning: {err}")),
    }
    match MastodonConnector::new(
        HttpRequestConfig::default(),
        cfg.proxy.as_ref(),
        MastodonCollectionBounds::default(),
        cfg.mastodon.as_ref(),
        cfg.credentials.mastodon_access_token.clone(),
    ) {
        Ok(masto_conn) => {
            if let Err(err) = registry.register_deep(Arc::new(masto_conn)) {
                emit_stderr(&format!("anvikshad mastodon registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad mastodon init warning: {err}")),
    }
    match RedditConnector::new(
        HttpRequestConfig::default(),
        cfg.proxy.as_ref(),
        RedditCollectionBounds::default(),
        cfg.reddit.as_ref(),
        cfg.credentials.reddit_client_id.clone(),
        cfg.credentials.reddit_client_secret.clone(),
    ) {
        Ok(reddit_conn) => {
            if let Err(err) = registry.register_deep(Arc::new(reddit_conn)) {
                emit_stderr(&format!("anvikshad reddit registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad reddit init warning: {err}")),
    }
    match GitHubConnector::new(
        DEFAULT_GITHUB_API_BASE,
        HttpRequestConfig::default(),
        cfg.proxy.as_ref(),
        cfg.credentials.github_token.clone(),
    ) {
        Ok(gh_conn) => {
            if let Err(err) = registry.register(Arc::new(gh_conn)) {
                emit_stderr(&format!("anvikshad github registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad github init warning: {err}")),
    }
    match NvdConnector::new(
        DEFAULT_NVD_API_BASE,
        HttpRequestConfig::default(),
        cfg.proxy.as_ref(),
        cfg.credentials.nvd_api_key.clone(),
        false,
    ) {
        Ok(nvd_conn) => {
            if let Err(err) = registry.register(Arc::new(nvd_conn)) {
                emit_stderr(&format!("anvikshad nvd registration warning: {err}"));
            }
        }
        Err(err) => emit_stderr(&format!("anvikshad nvd init warning: {err}")),
    }
    let registry = Arc::new(registry);
    let network_policy = match cfg.app.environment {
        AppEnvironment::Production => OutboundNetworkPolicy::public_internet_strict(),
        _ => OutboundNetworkPolicy::public_internet_standard(),
    };
    let engine = Arc::new(InvestigationEngine::new(
        pool.clone(),
        vault,
        registry,
        PolicyEngine::new(cfg.app.environment),
        network_policy,
    ));

    let security = ApiSecurityConfig {
        environment: cfg.app.environment,
        ..ApiSecurityConfig::production_default()
    };

    let api_state = ApiState::new(pool, engine, security);
    if let Err(err) = api_state.ensure_local_operator().await {
        emit_stderr(&format!(
            "anvikshad failed preparing local workstation investigator record: {err:?}"
        ));
        std::process::exit(1);
    }

    let app = build_router(api_state);
    let bind_addr = cfg.server.bind_display();

    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            emit_stderr(&format!("anvikshad failed to bind `{bind_addr}`: {err}"));
            std::process::exit(1);
        }
    };

    emit_stderr(&format!(
        "anvikshad ({}) listening on http://{} (unauthenticated loopback mode)",
        desc.name, bind_addr
    ));

    if let Err(err) = axum::serve(listener, app).await {
        emit_stderr(&format!("anvikshad server error: {err}"));
        std::process::exit(1);
    }
}
