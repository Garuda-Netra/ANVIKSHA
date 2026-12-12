//! Investigator identity, case identity, and investigation lifecycle state machines.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::ids::{CaseId, InvestigationId, InvestigatorId};
use crate::time::Timestamp;

/// RBAC roles supported for ANVIKSHA investigators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvestigatorRole {
    Admin,
    LeadInvestigator,
    Analyst,
    Auditor,
}

impl InvestigatorRole {
    /// Returns the canonical role label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "ADMIN",
            Self::LeadInvestigator => "LEAD_INVESTIGATOR",
            Self::Analyst => "ANALYST",
            Self::Auditor => "AUDITOR",
        }
    }
}

/// Validated investigator identity domain entity (contains no credential material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigatorIdentity {
    id: InvestigatorId,
    username: String,
    display_name: Option<String>,
    role: InvestigatorRole,
    active: bool,
}

impl InvestigatorIdentity {
    /// Creates a validated investigator identity.
    pub fn new(
        id: InvestigatorId,
        username: impl AsRef<str>,
        display_name: Option<&str>,
        role: InvestigatorRole,
        active: bool,
    ) -> CoreResult<Self> {
        let username_trimmed = username.as_ref().trim();
        if username_trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "InvestigatorIdentity",
                field: "username",
            });
        }
        if username_trimmed.len() > 64
            || !username_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(CoreError::InvalidDomainData {
                field: "InvestigatorIdentity.username",
                reason: "username must be 1..=64 safe ASCII handle characters",
            });
        }

        let cleaned_display = match display_name {
            Some(name) => {
                let t = name.trim();
                if t.is_empty() {
                    return Err(CoreError::InvalidDomainData {
                        field: "InvestigatorIdentity.display_name",
                        reason: "display_name cannot be blank when provided",
                    });
                }
                Some(t.to_owned())
            }
            None => None,
        };

        Ok(Self {
            id,
            username: username_trimmed.to_owned(),
            display_name: cleaned_display,
            role,
            active,
        })
    }

    pub fn id(&self) -> &InvestigatorId {
        &self.id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    pub fn role(&self) -> InvestigatorRole {
        self.role
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// Lifecycle states of an investigation case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaseStatus {
    Open,
    Active,
    Paused,
    Closed,
    Archived,
}

impl CaseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Active => "ACTIVE",
            Self::Paused => "PAUSED",
            Self::Closed => "CLOSED",
            Self::Archived => "ARCHIVED",
        }
    }

    /// Validates and executes a case lifecycle transition.
    pub fn transition_to(self, next: Self) -> CoreResult<Self> {
        let allowed = match (self, next) {
            (Self::Open, Self::Active | Self::Paused | Self::Closed | Self::Archived) => true,
            (Self::Active, Self::Paused | Self::Closed) => true,
            (Self::Paused, Self::Active | Self::Closed | Self::Archived) => true,
            (Self::Closed, Self::Open | Self::Archived) => true,
            _ => false,
        };
        if allowed {
            Ok(next)
        } else {
            Err(CoreError::InvalidStateTransition {
                entity: "CaseStatus",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

/// Validated case identity defining an isolation boundary for investigations and evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseIdentity {
    id: CaseId,
    case_code: String,
    title: String,
    lead_investigator: InvestigatorId,
    status: CaseStatus,
    created_at: Timestamp,
}

impl CaseIdentity {
    /// Creates a validated case identity.
    pub fn new(
        id: CaseId,
        case_code: impl AsRef<str>,
        title: impl AsRef<str>,
        lead_investigator: InvestigatorId,
        status: CaseStatus,
        created_at: Timestamp,
    ) -> CoreResult<Self> {
        let code = case_code.as_ref().trim();
        if code.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "CaseIdentity",
                field: "case_code",
            });
        }
        if code.len() > 64
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(CoreError::InvalidDomainData {
                field: "CaseIdentity.case_code",
                reason: "case_code must be 1..=64 ASCII alphanumeric, '-', or '_' characters",
            });
        }

        let title_trimmed = title.as_ref().trim();
        if title_trimmed.is_empty() {
            return Err(CoreError::MissingRequiredField {
                entity: "CaseIdentity",
                field: "title",
            });
        }

        Ok(Self {
            id,
            case_code: code.to_owned(),
            title: title_trimmed.to_owned(),
            lead_investigator,
            status,
            created_at,
        })
    }

    pub fn id(&self) -> &CaseId {
        &self.id
    }

    pub fn case_code(&self) -> &str {
        &self.case_code
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn lead_investigator(&self) -> &InvestigatorId {
        &self.lead_investigator
    }

    pub fn status(&self) -> CaseStatus {
        self.status
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Transitions the case status using explicit lifecycle rules.
    pub fn transition_status(&mut self, next: CaseStatus) -> CoreResult<()> {
        self.status = self.status.transition_to(next)?;
        Ok(())
    }
}

/// Top-level ANVIKSHA search modes corresponding to CLI Options 1–3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvestigationMode {
    NormalSearch,
    DeepSearch,
    AdvancedDeepSearch,
}

impl InvestigationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NormalSearch => "NORMAL_SEARCH",
            Self::DeepSearch => "DEEP_SEARCH",
            Self::AdvancedDeepSearch => "ADVANCED_DEEP_SEARCH",
        }
    }
}

/// Lifecycle statuses for an individual investigation job execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvestigationStatus {
    Pending,
    Running,
    Completed,
    CompletedWithRestrictions,
    Failed,
    Cancelled,
}

impl InvestigationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Completed => "COMPLETED",
            Self::CompletedWithRestrictions => "COMPLETED_WITH_RESTRICTIONS",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    /// Returns true if the investigation status is terminal.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::CompletedWithRestrictions | Self::Failed | Self::Cancelled
        )
    }

    /// Validates and executes a job status transition.
    pub fn transition_to(self, next: Self) -> CoreResult<Self> {
        let allowed = match (self, next) {
            (Self::Pending, Self::Running | Self::Failed | Self::Cancelled) => true,
            (
                Self::Running,
                Self::Completed | Self::CompletedWithRestrictions | Self::Failed | Self::Cancelled,
            ) => true,
            _ => false,
        };
        if allowed {
            Ok(next)
        } else {
            Err(CoreError::InvalidStateTransition {
                entity: "InvestigationStatus",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

/// Header identity for a tracked investigation execution run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationIdentity {
    id: InvestigationId,
    case_id: CaseId,
    mode: InvestigationMode,
    initiated_by: InvestigatorId,
    status: InvestigationStatus,
    created_at: Timestamp,
}

impl InvestigationIdentity {
    pub fn new(
        id: InvestigationId,
        case_id: CaseId,
        mode: InvestigationMode,
        initiated_by: InvestigatorId,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            case_id,
            mode,
            initiated_by,
            status: InvestigationStatus::Pending,
            created_at,
        }
    }

    pub fn id(&self) -> &InvestigationId {
        &self.id
    }

    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    pub fn mode(&self) -> InvestigationMode {
        self.mode
    }

    pub fn initiated_by(&self) -> &InvestigatorId {
        &self.initiated_by
    }

    pub fn status(&self) -> InvestigationStatus {
        self.status
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn transition_status(&mut self, next: InvestigationStatus) -> CoreResult<()> {
        self.status = self.status.transition_to(next)?;
        Ok(())
    }
}
