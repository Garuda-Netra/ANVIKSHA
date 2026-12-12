//! Immutable, secret-safe audit event domain models.
//!
//! Note: These types model structured security audit events only. Database
//! persistence and cryptographic hash-chaining are deferred to later stages.

use std::collections::BTreeMap;
use std::fmt;

use anviksha_core::{CaseId, InvestigatorId, Timestamp};

use crate::auth_boundary::{AccessContext, RequestOrigin};
use crate::error::{SecurityError, SecurityResult};
use crate::policy::{AuthorizationDecision, ResourceScope};
use crate::rbac::Permission;

const MAX_AUDIT_ID_LEN: usize = 128;
const MAX_RESOURCE_ID_LEN: usize = 128;
const MAX_REASON_LEN: usize = 256;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VAL_LEN: usize = 256;

const FORBIDDEN_METADATA_TERMS: &[&str] = &[
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "raw_evidence",
    "raw_payload",
    "payload_bytes",
    "authorization",
    "cookie",
    "credential",
];

/// Validated identifier for an audit event record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuditEventId(String);

impl AuditEventId {
    pub fn new(raw: impl AsRef<str>) -> SecurityResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > MAX_AUDIT_ID_LEN {
            return Err(SecurityError::InvalidAuditData {
                field: "event_id",
                reason: "event_id must be 1..=128 characters",
            });
        }
        if trimmed.contains("..")
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(SecurityError::InvalidAuditData {
                field: "event_id",
                reason: "event_id contains invalid characters",
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuditEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Security-sensitive action recorded in an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditAction {
    AuthorizationCheck,
    CaseViewed,
    CaseCreated,
    CaseUpdated,
    CaseAssigned,
    CaseClosed,
    InvestigationRequested,
    InvestigationCancelled,
    FindingModified,
    EvidenceUploaded,
    EvidenceExported,
    ReportExported,
    ConnectorConfigured,
    InvestigatorModified,
    SettingsModified,
    AuthenticationSucceeded,
    AuthenticationFailed,
    AuthenticationDeniedDisabledOrUnknown,
    IdentityMappingChanged,
    CaseMembershipChanged,
    SessionEvent,
}

impl AuditAction {
    pub const fn from_permission(permission: Permission) -> Self {
        match permission {
            Permission::CaseView => Self::CaseViewed,
            Permission::CaseCreate => Self::CaseCreated,
            Permission::CaseUpdate => Self::CaseUpdated,
            Permission::CaseAssign => Self::CaseAssigned,
            Permission::CaseClose => Self::CaseClosed,
            Permission::InvestigationView => Self::AuthorizationCheck,
            Permission::InvestigationManage => Self::InvestigationRequested,
            Permission::FindingView => Self::AuthorizationCheck,
            Permission::FindingManage => Self::FindingModified,
            Permission::EvidenceView => Self::AuthorizationCheck,
            Permission::EvidenceUpload => Self::EvidenceUploaded,
            Permission::EvidenceExport => Self::EvidenceExported,
            Permission::ConnectorView => Self::AuthorizationCheck,
            Permission::ConnectorConfigure => Self::ConnectorConfigured,
            Permission::ReportView => Self::AuthorizationCheck,
            Permission::ReportExport => Self::ReportExported,
            Permission::AuditLogView => Self::AuthorizationCheck,
            Permission::InvestigatorView => Self::AuthorizationCheck,
            Permission::InvestigatorManage => Self::InvestigatorModified,
            Permission::SystemSettingsView => Self::AuthorizationCheck,
            Permission::SystemSettingsManage | Permission::SecuritySettingsManage => {
                Self::SettingsModified
            }
        }
    }
}

/// Resource category targeted by an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditResourceType {
    Case,
    Investigation,
    Finding,
    Evidence,
    Connector,
    Report,
    AuditLog,
    Investigator,
    SystemSettings,
    SecuritySettings,
    Authentication,
    IdentityMapping,
    CaseMembership,
}

impl AuditResourceType {
    pub const fn from_permission(permission: Permission) -> Self {
        match permission {
            Permission::CaseView
            | Permission::CaseCreate
            | Permission::CaseUpdate
            | Permission::CaseAssign
            | Permission::CaseClose => Self::Case,
            Permission::InvestigationView | Permission::InvestigationManage => Self::Investigation,
            Permission::FindingView | Permission::FindingManage => Self::Finding,
            Permission::EvidenceView | Permission::EvidenceUpload | Permission::EvidenceExport => {
                Self::Evidence
            }
            Permission::ConnectorView | Permission::ConnectorConfigure => Self::Connector,
            Permission::ReportView | Permission::ReportExport => Self::Report,
            Permission::AuditLogView => Self::AuditLog,
            Permission::InvestigatorView | Permission::InvestigatorManage => Self::Investigator,
            Permission::SystemSettingsView | Permission::SystemSettingsManage => {
                Self::SystemSettings
            }
            Permission::SecuritySettingsManage => Self::SecuritySettings,
        }
    }
}

/// Authorization outcome stored on an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditDecision {
    Allowed,
    Denied,
}

/// Safe, bounded key-value metadata rejecting credential-like keys and large/raw payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditMetadata {
    entries: BTreeMap<String, String>,
}

impl AuditMetadata {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts a validated non-secret metadata entry.
    pub fn insert(&mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> SecurityResult<()> {
        let k = key.as_ref().trim();
        let v = value.as_ref().trim();

        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN {
            return Err(SecurityError::InvalidAuditData {
                field: "metadata.key",
                reason: "metadata key must be 1..=64 characters",
            });
        }
        if !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(SecurityError::InvalidAuditData {
                field: "metadata.key",
                reason: "metadata key contains invalid characters",
            });
        }
        let lower_key = k.to_ascii_lowercase();
        if FORBIDDEN_METADATA_TERMS
            .iter()
            .any(|term| lower_key.contains(term))
        {
            return Err(SecurityError::InvalidAuditData {
                field: "metadata.key",
                reason: "secret or raw-evidence keys are forbidden in audit metadata",
            });
        }

        if v.is_empty() || v.len() > MAX_METADATA_VAL_LEN {
            return Err(SecurityError::InvalidAuditData {
                field: "metadata.value",
                reason: "metadata value must be 1..=256 characters",
            });
        }
        if v.chars().any(char::is_control) {
            return Err(SecurityError::InvalidAuditData {
                field: "metadata.value",
                reason: "metadata value cannot contain control characters",
            });
        }

        self.entries.insert(k.to_owned(), v.to_owned());
        Ok(())
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
}

/// Construction specification for an immutable [`AuditEvent`].
#[derive(Debug, Clone)]
pub struct AuditEventSpec {
    pub event_id: AuditEventId,
    pub actor_id: Option<InvestigatorId>,
    pub action: AuditAction,
    pub resource_type: AuditResourceType,
    pub resource_id: Option<String>,
    pub case_id: Option<CaseId>,
    pub decision: AuditDecision,
    pub timestamp: Timestamp,
    pub reason: String,
    pub origin: RequestOrigin,
    pub metadata: AuditMetadata,
}

/// Immutable, append-oriented security audit event model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    event_id: AuditEventId,
    actor_id: Option<InvestigatorId>,
    action: AuditAction,
    resource_type: AuditResourceType,
    resource_id: Option<String>,
    case_id: Option<CaseId>,
    decision: AuditDecision,
    timestamp: Timestamp,
    reason: String,
    origin: RequestOrigin,
    metadata: AuditMetadata,
}

impl AuditEvent {
    /// Validates and constructs an immutable audit event.
    pub fn try_new(spec: AuditEventSpec) -> SecurityResult<Self> {
        let cleaned_resource_id = match spec.resource_id {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() || t.len() > MAX_RESOURCE_ID_LEN {
                    return Err(SecurityError::InvalidAuditData {
                        field: "resource_id",
                        reason: "resource_id must be 1..=128 characters when provided",
                    });
                }
                if t.chars().any(char::is_control) {
                    return Err(SecurityError::InvalidAuditData {
                        field: "resource_id",
                        reason: "resource_id cannot contain control characters",
                    });
                }
                Some(t.to_owned())
            }
            None => None,
        };

        let cleaned_reason = spec.reason.trim();
        if cleaned_reason.is_empty() || cleaned_reason.len() > MAX_REASON_LEN {
            return Err(SecurityError::InvalidAuditData {
                field: "reason",
                reason: "audit reason must be 1..=256 characters",
            });
        }
        if cleaned_reason.chars().any(char::is_control) {
            return Err(SecurityError::InvalidAuditData {
                field: "reason",
                reason: "audit reason cannot contain control characters",
            });
        }

        Ok(Self {
            event_id: spec.event_id,
            actor_id: spec.actor_id,
            action: spec.action,
            resource_type: spec.resource_type,
            resource_id: cleaned_resource_id,
            case_id: spec.case_id,
            decision: spec.decision,
            timestamp: spec.timestamp,
            reason: cleaned_reason.to_owned(),
            origin: spec.origin,
            metadata: spec.metadata,
        })
    }

    /// Builds a structured audit event directly from an authorization decision.
    pub fn from_decision(
        event_id: AuditEventId,
        context: Option<&AccessContext>,
        decision: &AuthorizationDecision,
        resource_id: Option<&str>,
        timestamp: Timestamp,
        default_origin: RequestOrigin,
        metadata: AuditMetadata,
    ) -> SecurityResult<Self> {
        let permission = decision.permission();
        let case_id = match decision.scope() {
            ResourceScope::Case(id) => Some(id.clone()),
            ResourceScope::Global => None,
        };
        let (audit_decision, reason) = match decision {
            AuthorizationDecision::Allow { .. } => (
                AuditDecision::Allowed,
                format!("permission {} granted", permission.as_str()),
            ),
            AuthorizationDecision::Deny { reason, .. } => {
                (AuditDecision::Denied, reason.as_str().to_owned())
            }
        };
        let actor_id = context.map(|ctx| ctx.actor().id().clone());
        let origin = context.map(AccessContext::origin).unwrap_or(default_origin);

        Self::try_new(AuditEventSpec {
            event_id,
            actor_id,
            action: AuditAction::from_permission(permission),
            resource_type: AuditResourceType::from_permission(permission),
            resource_id: resource_id.map(str::to_owned),
            case_id,
            decision: audit_decision,
            timestamp,
            reason,
            origin,
            metadata,
        })
    }

    pub fn event_id(&self) -> &AuditEventId {
        &self.event_id
    }

    pub fn actor_id(&self) -> Option<&InvestigatorId> {
        self.actor_id.as_ref()
    }

    pub const fn action(&self) -> AuditAction {
        self.action
    }

    pub const fn resource_type(&self) -> AuditResourceType {
        self.resource_type
    }

    pub fn resource_id(&self) -> Option<&str> {
        self.resource_id.as_deref()
    }

    pub fn case_id(&self) -> Option<&CaseId> {
        self.case_id.as_ref()
    }

    pub const fn decision(&self) -> AuditDecision {
        self.decision
    }

    pub const fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn origin(&self) -> RequestOrigin {
        self.origin
    }

    pub fn metadata(&self) -> &AuditMetadata {
        &self.metadata
    }
}
