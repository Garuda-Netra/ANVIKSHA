//! Deep Search connector capability contract, query validation, and honest status boundaries.
//!
//! Connectors must declare support explicitly per [`DeepSearchCapabilityKind`] using the
//! existing [`ConnectorStatus`] model and must never claim live platform support or permit
//! unauthorized media downloads when not backed by source permissions and real implementation.

use std::fmt;

use async_trait::async_trait;

use anviksha_core::{
    CollectionSnapshot, DataOrigin, FindingStatus, HistoricalActivity, PublicProfileActivity,
    SourceId,
};

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::SearchInput;
use crate::result::NormalizedResult;
use crate::status::ConnectorStatus;
use crate::traits::{Connector, ConnectorExecutionContext};

/// Standardized Deep Search collection capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeepSearchCapabilityKind {
    PublicPostDiscovery,
    PublicCommentCollection,
    PublicEngagementCollection,
    PublicMediaReferences,
    HistoricalSnapshots,
    ContentRevisionComparison,
}

impl DeepSearchCapabilityKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PublicPostDiscovery => "PUBLIC_POST_DISCOVERY",
            Self::PublicCommentCollection => "PUBLIC_COMMENT_COLLECTION",
            Self::PublicEngagementCollection => "PUBLIC_ENGAGEMENT_COLLECTION",
            Self::PublicMediaReferences => "PUBLIC_MEDIA_REFERENCES",
            Self::HistoricalSnapshots => "HISTORICAL_SNAPSHOTS",
            Self::ContentRevisionComparison => "CONTENT_REVISION_COMPARISON",
        }
    }
}

/// All 6 Deep Search capabilities in canonical order.
pub const ALL_DEEP_SEARCH_CAPABILITIES: [DeepSearchCapabilityKind; 6] = [
    DeepSearchCapabilityKind::PublicPostDiscovery,
    DeepSearchCapabilityKind::PublicCommentCollection,
    DeepSearchCapabilityKind::PublicEngagementCollection,
    DeepSearchCapabilityKind::PublicMediaReferences,
    DeepSearchCapabilityKind::HistoricalSnapshots,
    DeepSearchCapabilityKind::ContentRevisionComparison,
];

/// Explicit per-capability declaration exposed by every Deep Search connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepSearchCapabilityDescriptor {
    pub capability: DeepSearchCapabilityKind,
    pub supported: bool,
    pub data_origin: DataOrigin,
    pub media_download_permitted: bool,
    pub description: &'static str,
    pub limitation_note: Option<&'static str>,
}

/// Validated Deep Search collection query passed to [`DeepSearchConnector::collect_deep`].
///
/// Custom `Debug` relies on [`SearchInput`] redaction to keep target PII safe.
#[derive(Clone, PartialEq, Eq)]
pub struct DeepCollectionQuery {
    pub capability: DeepSearchCapabilityKind,
    pub target: SearchInput,
    pub allow_media_download: bool,
    pub prior_snapshot: Option<CollectionSnapshot>,
    pub comparison_snapshot: Option<CollectionSnapshot>,
}

impl fmt::Debug for DeepCollectionQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeepCollectionQuery")
            .field("capability", &self.capability)
            .field("target", &self.target)
            .field("allow_media_download", &self.allow_media_download)
            .field("has_prior_snapshot", &self.prior_snapshot.is_some())
            .field(
                "has_comparison_snapshot",
                &self.comparison_snapshot.is_some(),
            )
            .finish()
    }
}

/// Structured output emitted by [`DeepSearchConnector::collect_deep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepSearchOutcome {
    pub connector_id: SourceId,
    pub connector_status: ConnectorStatus,
    pub capability: DeepSearchCapabilityKind,
    pub status: FindingStatus,
    pub snapshot: Option<CollectionSnapshot>,
    pub profile_activity: Option<PublicProfileActivity>,
    pub historical_activity: Option<HistoricalActivity>,
    pub normalized_results: Vec<NormalizedResult>,
    pub notes: Vec<String>,
}

/// Contract implemented by connectors supporting structured Deep Search capabilities.
#[async_trait]
pub trait DeepSearchConnector: Connector {
    /// Returns explicit support declarations across Deep Search capabilities.
    fn deep_capabilities(&self) -> &[DeepSearchCapabilityDescriptor];

    /// Checks whether `capability` is explicitly supported by this connector implementation.
    fn supports_deep_capability(&self, capability: DeepSearchCapabilityKind) -> bool {
        self.deep_capabilities()
            .iter()
            .any(|d| d.capability == capability && d.supported)
    }

    /// Checks whether this connector accepts the target syntax/instance for execution (`true` by default).
    fn accepts_target(&self, _input: &SearchInput) -> bool {
        true
    }

    /// Checks whether media downloading is permitted for `capability` on this source.
    fn allows_media_download(&self, capability: DeepSearchCapabilityKind) -> bool {
        self.deep_capabilities()
            .iter()
            .any(|d| d.capability == capability && d.supported && d.media_download_permitted)
    }

    /// Executes a validated Deep Search collection or historical comparison operation.
    async fn collect_deep(
        &self,
        ctx: &ConnectorExecutionContext,
        query: &DeepCollectionQuery,
    ) -> ConnectorResult<DeepSearchOutcome>;
}

/// Validates that a connector truly supports `query.capability` and permits any requested media download.
pub fn validate_deep_connector_query(
    connector: &dyn DeepSearchConnector,
    query: &DeepCollectionQuery,
) -> ConnectorResult<()> {
    let cid = connector.metadata().id.clone();
    if !connector.status().can_execute() {
        return Err(ConnectorError::ProviderUnavailable {
            connector_id: cid,
            reason: "connector is not in an executable status for Deep Search",
        });
    }
    if !connector.supports_deep_capability(query.capability) {
        return Err(ConnectorError::ProviderRestricted {
            connector_id: cid,
            reason: "connector explicitly does not support the requested Deep Search capability",
        });
    }
    if query.allow_media_download && !connector.allows_media_download(query.capability) {
        return Err(ConnectorError::ProviderRestricted {
            connector_id: cid,
            reason: "media download refused: source or platform permissions do not permit media download",
        });
    }
    Ok(())
}
