//! Connector registry for registration, status inspection, and capability matching.

use std::collections::BTreeMap;
use std::sync::Arc;

use anviksha_core::SourceId;

use crate::deep_search::{
    DeepSearchCapabilityDescriptor, DeepSearchCapabilityKind, DeepSearchConnector,
};
use crate::error::{ConnectorError, ConnectorResult};
use crate::input::{SearchInput, SearchInputKind};
use crate::status::{ConnectorDiagnostics, ConnectorMetadata, ConnectorStatus};
use crate::traits::Connector;

/// Summary view returned when listing registered connectors.
#[derive(Debug, Clone)]
pub struct ConnectorListing {
    pub metadata: ConnectorMetadata,
    pub status: ConnectorStatus,
}

/// Summary view returned when listing Deep Search connector capabilities.
#[derive(Debug, Clone)]
pub struct DeepConnectorListing {
    pub metadata: ConnectorMetadata,
    pub status: ConnectorStatus,
    pub deep_capabilities: Vec<DeepSearchCapabilityDescriptor>,
}

/// Registry managing initialized ANVIKSHA connectors by unique `SourceId`.
#[derive(Default)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<SourceId, Arc<dyn Connector>>,
    deep_connectors: BTreeMap<SourceId, Arc<dyn DeepSearchConnector>>,
}

impl ConnectorRegistry {
    pub fn new() -> Self {
        Self {
            connectors: BTreeMap::new(),
            deep_connectors: BTreeMap::new(),
        }
    }

    /// Registers a connector, rejecting duplicate `SourceId` registrations.
    pub fn register(&mut self, connector: Arc<dyn Connector>) -> ConnectorResult<()> {
        let id = connector.metadata().id.clone();
        if self.connectors.contains_key(&id) || self.deep_connectors.contains_key(&id) {
            return Err(ConnectorError::DuplicateConnector { connector_id: id });
        }
        self.connectors.insert(id, connector);
        Ok(())
    }

    /// Registers a [`DeepSearchConnector`] into both base and Deep Search capability indexes.
    pub fn register_deep(
        &mut self,
        connector: Arc<dyn DeepSearchConnector>,
    ) -> ConnectorResult<()> {
        let id = connector.metadata().id.clone();
        if self.connectors.contains_key(&id) || self.deep_connectors.contains_key(&id) {
            return Err(ConnectorError::DuplicateConnector { connector_id: id });
        }
        let base_arc: Arc<dyn Connector> = connector.clone();
        self.connectors.insert(id.clone(), base_arc);
        self.deep_connectors.insert(id, connector);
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

    /// Looks up a registered Deep Search connector by `SourceId`.
    pub fn get_deep(&self, id: &SourceId) -> ConnectorResult<Arc<dyn DeepSearchConnector>> {
        self.deep_connectors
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

    /// Lists all registered Deep Search connectors and their declared capabilities.
    pub fn list_deep(&self) -> Vec<DeepConnectorListing> {
        self.deep_connectors
            .values()
            .map(|c| DeepConnectorListing {
                metadata: c.metadata().clone(),
                status: c.status(),
                deep_capabilities: c.deep_capabilities().to_vec(),
            })
            .collect()
    }

    /// Lists secret-free operational health & telemetry diagnostics across registered connectors.
    pub fn list_diagnostics(&self) -> Vec<ConnectorDiagnostics> {
        self.connectors.values().map(|c| c.diagnostics()).collect()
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

    /// Returns Deep Search connectors declaring `capability` (even if non-executable, for skipped tracking).
    pub fn matching_deep_capability(
        &self,
        capability: DeepSearchCapabilityKind,
        kind: SearchInputKind,
    ) -> Vec<Arc<dyn DeepSearchConnector>> {
        self.deep_connectors
            .values()
            .filter(|c| c.supports_deep_capability(capability) && c.metadata().supports_input(kind))
            .cloned()
            .collect()
    }

    /// Selects only executable Deep Search connectors explicitly supporting `capability` and `input`.
    pub fn compatible_for_deep(
        &self,
        capability: DeepSearchCapabilityKind,
        input: &SearchInput,
    ) -> Vec<Arc<dyn DeepSearchConnector>> {
        let kind = input.kind();
        self.deep_connectors
            .values()
            .filter(|c| {
                c.status().can_execute()
                    && c.supports_deep_capability(capability)
                    && c.metadata().supports_input(kind)
            })
            .cloned()
            .collect()
    }
}
