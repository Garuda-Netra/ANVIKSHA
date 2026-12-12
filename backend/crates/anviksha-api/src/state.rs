//! Shared, secret-safe Axum application state.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use tokio::sync::{Mutex, RwLock, Semaphore};

use anviksha_engine::InvestigationEngine;
use anviksha_evidence::CustodyLedger;
use anviksha_security::PolicyEngine;
use anviksha_storage::DatabasePool;

use crate::auth::{AuthProvider, ProductionUnconfiguredAuthProvider};
use crate::dto::GeneratedReportResponseDto;
use crate::security::ApiSecurityConfig;

const MAX_CACHED_REPORTS: usize = 256;

#[derive(Default)]
pub(crate) struct BoundedReportCache {
    entries: BTreeMap<(String, String), GeneratedReportResponseDto>,
    insertion_order: VecDeque<(String, String)>,
}

impl BoundedReportCache {
    pub fn insert(
        &mut self,
        case_id: String,
        report_id: String,
        report: GeneratedReportResponseDto,
    ) {
        let key = (case_id, report_id);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_CACHED_REPORTS {
                if let Some(oldest) = self.insertion_order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.insertion_order.push_back(key.clone());
        }
        self.entries.insert(key, report);
    }

    pub fn get(&self, case_id: &str, report_id: &str) -> Option<&GeneratedReportResponseDto> {
        self.entries
            .get(&(case_id.to_owned(), report_id.to_owned()))
    }
}

/// Shared application state injected into Axum routers and middleware.
#[derive(Clone)]
pub struct ApiState {
    pub(crate) pool: DatabasePool,
    pub(crate) engine: Arc<InvestigationEngine>,
    pub(crate) policy: PolicyEngine,
    pub(crate) auth: Arc<dyn AuthProvider>,
    pub(crate) security: ApiSecurityConfig,
    pub(crate) concurrency_limiter: Arc<Semaphore>,
    pub(crate) custody_ledger: Arc<Mutex<CustodyLedger>>,
    pub(crate) report_cache: Arc<RwLock<BoundedReportCache>>,
    pub(crate) request_counter: Arc<AtomicU64>,
}

impl fmt::Debug for ApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiState")
            .field("environment", &self.security.environment)
            .field("pool", &self.pool)
            .field(
                "max_in_flight_requests",
                &self.security.max_in_flight_requests,
            )
            .finish_non_exhaustive()
    }
}

impl ApiState {
    /// Creates application state defaulting to fail-closed production authentication.
    pub fn new(
        pool: DatabasePool,
        engine: Arc<InvestigationEngine>,
        security: ApiSecurityConfig,
    ) -> Self {
        let policy = PolicyEngine::new(security.environment);
        let permits = security.max_in_flight_requests;
        Self {
            pool,
            engine,
            policy,
            auth: Arc::new(ProductionUnconfiguredAuthProvider),
            security,
            concurrency_limiter: Arc::new(Semaphore::new(permits)),
            custody_ledger: Arc::new(Mutex::new(CustodyLedger::new())),
            report_cache: Arc::new(RwLock::new(BoundedReportCache::default())),
            request_counter: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Replaces the authentication provider (e.g. a future OIDC/JWT verifier or `#[cfg(test)]` mock).
    pub fn with_auth_provider(mut self, auth: Arc<dyn AuthProvider>) -> Self {
        self.auth = auth;
        self
    }

    pub fn security(&self) -> &ApiSecurityConfig {
        &self.security
    }
}
