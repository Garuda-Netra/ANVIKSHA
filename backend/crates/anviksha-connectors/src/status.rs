//! Connector status model, capability descriptors, and health-check responses.

use std::fmt;

use anviksha_core::{DataOrigin, FindingType, SourceId, Timestamp};

use crate::input::SearchInputKind;

/// Operational status of a connector.
///
/// Connectors must not claim `ACTIVE` merely because configuration exists;
/// `ACTIVE` requires verified runtime access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectorStatus {
    /// Working integration with verified access.
    Active,
    /// Only partial capabilities or unauthenticated/rate-capped access are available.
    Limited,
    /// Required provider credentials or API access are missing.
    ApiRequired,
    /// Supports investigator-provided evidence import, not live remote querying.
    EvidenceImport,
    /// Integration cannot currently operate.
    Unavailable,
}

impl ConnectorStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Limited => "LIMITED",
            Self::ApiRequired => "API_REQUIRED",
            Self::EvidenceImport => "EVIDENCE_IMPORT",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    /// Returns true if the connector can execute searches in its current state.
    pub const fn can_execute(&self) -> bool {
        matches!(self, Self::Active | Self::Limited | Self::EvidenceImport)
    }
}

impl fmt::Display for ConnectorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit capability declaration describing one supported input -> finding mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorCapability {
    pub input_kind: SearchInputKind,
    pub finding_types: Vec<FindingType>,
    pub data_origin: DataOrigin,
    pub summary: &'static str,
}

/// Static identity and declared capabilities of a connector implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorMetadata {
    pub id: SourceId,
    pub name: &'static str,
    pub description: &'static str,
    pub provider_id: &'static str,
    pub version: &'static str,
    pub requires_credentials: bool,
    pub capabilities: Vec<ConnectorCapability>,
}

impl ConnectorMetadata {
    pub fn supports_input(&self, kind: SearchInputKind) -> bool {
        self.capabilities.iter().any(|c| c.input_kind == kind)
    }
}

/// Result returned by `Connector::health_check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckResult {
    pub connector_id: SourceId,
    pub status: ConnectorStatus,
    pub detail: String,
    pub checked_at: Timestamp,
}

/// Safe, secret-free operational diagnostics distinguishing reachability from capability support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorDiagnostics {
    pub connector_id: SourceId,
    pub status: ConnectorStatus,
    pub api_reachability: &'static str,
    pub last_successful_health_check: Option<Timestamp>,
    pub last_collection_attempt: Option<Timestamp>,
    pub last_successful_collection: Option<Timestamp>,
    pub request_success_total: u64,
    pub request_failure_total: u64,
    pub rate_limit_total: u64,
    pub timeout_total: u64,
    pub partial_collection_total: u64,
    pub capability_availability_note: &'static str,
}
