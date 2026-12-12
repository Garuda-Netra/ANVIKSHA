//! Connector registry for registration, status inspection, and capability matching.

use std::collections::BTreeMap;
use std::sync::Arc;

use anviksha_core::SourceId;

use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::status::{ConnectorMetadata, ConnectorStatus};
use crate::traits::Connector;

/// Summary view returned when listing registered connectors.
#[derive(Debug, Clone)]
pub struct ConnectorListing {
    pub metadata: ConnectorMetadata,
    pub status: ConnectorStatus,
}

/// Registry managing initialized ANVIKSHA connectors by unique `SourceId`.
#[derive(Default)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<SourceId, Arc<dyn Connector>>,
}

impl ConnectorRegistry {
    pub fn new() -> Self {
        Self {
            connectors: BTreeMap::new(),
        }
    }

    /// Registers a connector, rejecting duplicate `SourceId` registrations.
    pub fn register(&mut self, connector: Arc<dyn Connector>) -> ConnectorResult<()> {
        let id = connector.metadata().id.clone();
        if self.connectors.contains_key(&id) {
            return Err(ConnectorError::DuplicateConnector { connector_id: id });
        }
        self.connectors.insert(id, connector);
        Ok(())
    }

    /// Looks up a connector by stable `SourceId`.
    pub fn get(&self, id: &SourceId) -> ConnectorResult<Arc<dyn Connector>> {
        self.connectors
            .get(id)
            .cloned()
            .ok_or_else(|| ConnectorError::ConnectorNotFound {
                connector_id: id.clone(),
            })
    }

    /// Lists all registered connectors with metadata and live status.
    pub fn list(&self) -> Vec<ConnectorListing> {
        self.connectors
            .values()
            .map(|c| ConnectorListing {
                metadata: c.metadata().clone(),
                status: c.status(),
            })
            .collect()
    }

    /// Returns all registered connectors declaring support for `kind` (regardless of status).
    pub fn matching_capability(&self, kind: SearchInputKind) -> Vec<Arc<dyn Connector>> {
        self.connectors
            .values()
            .filter(|c| c.metadata().supports_input(kind))
            .cloned()
            .collect()
    }

    /// Selects only connectors that both support `input.kind()` and are currently runnable.
    pub fn compatible_for(&self, input: &SearchInput) -> Vec<Arc<dyn Connector>> {
        let kind = input.kind();
        self.connectors
            .values()
            .filter(|c| c.metadata().supports_input(kind) && c.status().can_execute())
            .cloned()
            .collect()
    }
}
