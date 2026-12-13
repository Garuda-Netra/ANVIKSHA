//! Shared, secret-safe Axum application state.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use tokio::sync::{Mutex, RwLock, Semaphore};

use anviksha_core::{CaseId, InvestigatorId, InvestigatorIdentity, InvestigatorRole, Timestamp};
use anviksha_engine::InvestigationEngine;
use anviksha_evidence::CustodyLedger;
use anviksha_security::{
    AccessContext, AuthenticatedActor, AuthenticationOutcome, PolicyEngine, RequestOrigin,
};
use anviksha_storage::{DatabasePool, InvestigatorRepository, StorageError};

use crate::dto::GeneratedReportResponseDto;
use crate::error::ApiError;
use crate::security::ApiSecurityConfig;

pub const LOCAL_OPERATOR_ID: &str = "inv-local-operator";
pub const LOCAL_OPERATOR_USERNAME: &str = "local_operator";
pub const LOCAL_OPERATOR_DISPLAY_NAME: &str = "Local Workstation Investigator";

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
    /// Creates unauthenticated local workstation application state.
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
            security,
            concurrency_limiter: Arc::new(Semaphore::new(permits)),
            custody_ledger: Arc::new(Mutex::new(CustodyLedger::new())),
            report_cache: Arc::new(RwLock::new(BoundedReportCache::default())),
            request_counter: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn security(&self) -> &ApiSecurityConfig {
        &self.security
    }

    /// Canonical local investigator identity used for database foreign keys and audit trails.
    pub fn local_operator_identity() -> Result<InvestigatorIdentity, ApiError> {
        let id = InvestigatorId::new(LOCAL_OPERATOR_ID)?;
        Ok(InvestigatorIdentity::new(
            id,
            LOCAL_OPERATOR_USERNAME,
            Some(LOCAL_OPERATOR_DISPLAY_NAME),
            InvestigatorRole::Admin,
            true,
        )?)
    }

    /// Ensures the canonical local investigator record exists in the database so foreign keys
    /// for cases, investigations, findings, evidence, and audit events remain valid without login.
    pub async fn ensure_local_operator(&self) -> Result<InvestigatorId, ApiError> {
        let identity = Self::local_operator_identity()?;
        match InvestigatorRepository::get_by_id(&self.pool, identity.id()).await {
            Ok(_) => Ok(identity.id().clone()),
            Err(StorageError::RecordNotFound { .. }) => {
                let now = Timestamp::now_utc()?;
                match InvestigatorRepository::create(&self.pool, &identity, now).await {
                    Ok(()) | Err(StorageError::DuplicateRecord { .. }) => Ok(identity.id().clone()),
                    Err(err) => Err(err.into()),
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Constructs an internal execution context scoped to the requested case IDs.
    pub fn local_access_context(
        &self,
        cases: impl IntoIterator<Item = CaseId>,
    ) -> Result<AccessContext, ApiError> {
        let identity = Self::local_operator_identity()?;
        let now = Timestamp::now_utc()?;
        Ok(AccessContext::new(
            AuthenticatedActor::from_identity(identity),
            AuthenticationOutcome::Authenticated,
            cases,
            RequestOrigin::Api,
            now,
        ))
    }
}
