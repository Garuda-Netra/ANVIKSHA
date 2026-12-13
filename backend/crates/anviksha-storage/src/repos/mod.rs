//! Typed, parameterized repository implementations for ANVIKSHA persistence.

pub mod audit;
pub mod cases;
pub mod findings;
pub mod identity_mappings;
pub mod intel;
pub mod investigations;
pub mod investigators;

use crate::pool::DatabasePool;
use crate::tx::StorageTransaction;

/// Execution target accepting either a shared [`DatabasePool`] or an active [`StorageTransaction`].
pub enum QueryExecutor<'a, 't: 'a> {
    Pool(&'a DatabasePool),
    Tx(&'a mut StorageTransaction<'t>),
}

impl<'a> From<&'a DatabasePool> for QueryExecutor<'a, 'a> {
    fn from(pool: &'a DatabasePool) -> Self {
        Self::Pool(pool)
    }
}

impl<'a, 't: 'a> From<&'a mut StorageTransaction<'t>> for QueryExecutor<'a, 't> {
    fn from(tx: &'a mut StorageTransaction<'t>) -> Self {
        Self::Tx(tx)
    }
}

pub use audit::AuditRepository;
pub use cases::CaseRepository;
pub use findings::{EvidenceMetadataRecord, EvidenceMetadataRepository, FindingRepository};
pub use identity_mappings::{CaseMembershipRepository, IdentityMappingRepository};
pub use intel::{
    IntelGraphRepository, IntelRelationshipFilter, PersistedCorrelationHistoryRecord,
    PersistedEntityRecord, PersistedRelationshipDecisionRecord, PersistedRelationshipRecord,
};
pub use investigations::InvestigationRepository;
pub use investigators::InvestigatorRepository;
