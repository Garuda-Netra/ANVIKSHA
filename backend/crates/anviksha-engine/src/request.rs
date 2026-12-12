//! Validated investigation request, scope, and bounded collection limit models.

use std::time::Duration;

use anviksha_connectors::{DeepCollectionQuery, SearchInput};
use anviksha_core::{CaseId, InvestigationId, InvestigationMode, InvestigatorId, SourceId};
use anviksha_security::RequestOrigin;
use tokio::sync::watch;

use crate::error::{EngineError, EngineResult};

pub const MAX_BOUNDED_CONCURRENCY: usize = 16;
pub const MAX_BOUNDED_CONNECTORS: usize = 64;

/// Requested scope controlling search depth, connector subset, and private target override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvestigationScope {
    pub mode: InvestigationMode,
    pub allowed_connectors: Option<Vec<SourceId>>,
    /// Must also be allowed by the engine's `OutboundNetworkPolicy` to take effect.
    pub allow_private_network_targets: bool,
}

impl InvestigationScope {
    pub fn normal(allowed_connectors: Option<Vec<SourceId>>) -> Self {
        Self {
            mode: InvestigationMode::NormalSearch,
            allowed_connectors,
            allow_private_network_targets: false,
        }
    }
}

/// Resource and concurrency bounds enforced during connector execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionLimits {
    pub max_concurrency: usize,
    pub max_connectors: usize,
    pub per_connector_timeout: Duration,
    pub total_timeout: Duration,
}

impl Default for CollectionLimits {
    fn default() -> Self {
        Self {
            max_concurrency: 4,
            max_connectors: 16,
            per_connector_timeout: Duration::from_secs(15),
            total_timeout: Duration::from_secs(60),
        }
    }
}

impl CollectionLimits {
    pub fn validate(&self) -> EngineResult<()> {
        if self.max_concurrency == 0 || self.max_concurrency > MAX_BOUNDED_CONCURRENCY {
            return Err(EngineError::InvalidRequest {
                field: "limits.max_concurrency",
                reason: "max_concurrency must be between 1 and 16",
            });
        }
        if self.max_connectors == 0 || self.max_connectors > MAX_BOUNDED_CONNECTORS {
            return Err(EngineError::InvalidRequest {
                field: "limits.max_connectors",
                reason: "max_connectors must be between 1 and 64",
            });
        }
        if self.per_connector_timeout.is_zero() {
            return Err(EngineError::InvalidRequest {
                field: "limits.per_connector_timeout",
                reason: "per_connector_timeout must be greater than zero",
            });
        }
        if self.total_timeout < self.per_connector_timeout {
            return Err(EngineError::InvalidRequest {
                field: "limits.total_timeout",
                reason: "total_timeout must be at least per_connector_timeout",
            });
        }
        Ok(())
    }
}

/// Complete validated investigation request submitted to `InvestigationEngine`.
///
/// `Debug` relies on `SearchInput`'s PII redaction so personal identifiers
/// (usernames, emails, phone numbers, URLs) are never printed in plain logs.
#[derive(Debug, Clone)]
pub struct InvestigationRequest {
    pub investigation_id: InvestigationId,
    pub case_id: CaseId,
    pub investigator_id: InvestigatorId,
    pub input: SearchInput,
    pub scope: InvestigationScope,
    pub limits: CollectionLimits,
    pub origin: RequestOrigin,
    pub cancel: Option<watch::Receiver<bool>>,
}

impl InvestigationRequest {
    /// Validates structural bounds and scope invariants prior to execution.
    pub fn validate(&self) -> EngineResult<()> {
        self.limits.validate()?;
        if let Some(ref subset) = self.scope.allowed_connectors {
            if subset.is_empty() {
                return Err(EngineError::InvalidRequest {
                    field: "scope.allowed_connectors",
                    reason: "allowed_connectors cannot be empty when explicitly specified",
                });
            }
        }
        Ok(())
    }
}

/// Validated Deep Search capability request submitted to `InvestigationEngine::execute_deep`.
#[derive(Debug, Clone)]
pub struct DeepInvestigationRequest {
    pub investigation_id: InvestigationId,
    pub case_id: CaseId,
    pub investigator_id: InvestigatorId,
    pub query: DeepCollectionQuery,
    pub allowed_connectors: Option<Vec<SourceId>>,
    pub allow_private_network_targets: bool,
    pub limits: CollectionLimits,
    pub origin: RequestOrigin,
    pub cancel: Option<watch::Receiver<bool>>,
}

impl DeepInvestigationRequest {
    /// Validates limits and connector subset bounds without permitting silent downgrades.
    pub fn validate(&self) -> EngineResult<()> {
        self.limits.validate()?;
        if let Some(ref subset) = self.allowed_connectors {
            if subset.is_empty() {
                return Err(EngineError::InvalidRequest {
                    field: "allowed_connectors",
                    reason: "allowed_connectors cannot be empty when explicitly specified",
                });
            }
        }
        Ok(())
    }
}
