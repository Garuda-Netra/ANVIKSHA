//! Daemon entrypoint for `anvikshad` HTTP API server.
//!
//! Reads validated environment configuration via `anviksha-config`, connects the database pool,
//! runs pending migrations, binds the Axum server with `ProductionUnconfiguredAuthProvider`
//! (failing closed on protected endpoints until a real identity provider is integrated),
//! and serves `/health`, `/api/v1/health`, `/api/v1/openapi.json`, and protected `/api/v1/*` routes.

use std::io::Write;
use std::sync::Arc;

use anviksha_api::{
    build_router, crate_descriptor, ApiSecurityConfig, ApiState, OidcJwtAuthenticator,
};
use anviksha_config::{load_from_process_env, AppEnvironment};
use anviksha_connectors::ConnectorRegistry;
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

    let registry = Arc::new(ConnectorRegistry::new());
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

    let mut api_state = ApiState::new(pool.clone(), engine, security);
    if let Some(oidc_cfg) = cfg.oidc {
        match OidcJwtAuthenticator::from_config_http(pool, oidc_cfg) {
            Ok(oidc_auth) => {
                api_state = api_state.with_auth_provider(Arc::new(oidc_auth));
                emit_stderr("anvikshad OIDC JWT authenticator enabled");
            }
            Err(_) => {
                emit_stderr(
                    "anvikshad OIDC initialization error: unable to configure JWKS HTTP client",
                );
                std::process::exit(1);
            }
        }
    } else {
        emit_stderr(
            "anvikshad OIDC unconfigured; protected endpoints fail closed (401 UNAUTHORIZED)",
        );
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
        "anvikshad ({}) listening on http://{}",
        desc.name, bind_addr
    ));

    if let Err(err) = axum::serve(listener, app).await {
        emit_stderr(&format!("anvikshad server error: {err}"));
        std::process::exit(1);
    }
}
