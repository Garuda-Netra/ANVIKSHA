//! Role-Based Access Control (RBAC) permissions and least-privilege role mappings.

use std::fmt;

use anviksha_core::InvestigatorRole;

/// Fine-grained authorization permissions across ANVIKSHA subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    // Cases
    CaseView,
    CaseCreate,
    CaseUpdate,
    CaseAssign,
    CaseClose,
    // Investigations
    InvestigationView,
    InvestigationManage,
    // Findings
    FindingView,
    FindingManage,
    // Evidence
    EvidenceView,
    EvidenceUpload,
    EvidenceExport,
    // Connectors
    ConnectorView,
    ConnectorConfigure,
    // Reports
    ReportView,
    ReportExport,
    // Audit logs
    AuditLogView,
    // User / Investigator management
    InvestigatorView,
    InvestigatorManage,
    // Security & system settings
    SystemSettingsView,
    SystemSettingsManage,
    SecuritySettingsManage,
}

impl Permission {
    /// Canonical uppercase permission identifier.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CaseView => "CASE_VIEW",
            Self::CaseCreate => "CASE_CREATE",
            Self::CaseUpdate => "CASE_UPDATE",
            Self::CaseAssign => "CASE_ASSIGN",
            Self::CaseClose => "CASE_CLOSE",
            Self::InvestigationView => "INVESTIGATION_VIEW",
            Self::InvestigationManage => "INVESTIGATION_MANAGE",
            Self::FindingView => "FINDING_VIEW",
            Self::FindingManage => "FINDING_MANAGE",
            Self::EvidenceView => "EVIDENCE_VIEW",
            Self::EvidenceUpload => "EVIDENCE_UPLOAD",
            Self::EvidenceExport => "EVIDENCE_EXPORT",
            Self::ConnectorView => "CONNECTOR_VIEW",
            Self::ConnectorConfigure => "CONNECTOR_CONFIGURE",
            Self::ReportView => "REPORT_VIEW",
            Self::ReportExport => "REPORT_EXPORT",
            Self::AuditLogView => "AUDIT_LOG_VIEW",
            Self::InvestigatorView => "INVESTIGATOR_VIEW",
            Self::InvestigatorManage => "INVESTIGATOR_MANAGE",
            Self::SystemSettingsView => "SYSTEM_SETTINGS_VIEW",
            Self::SystemSettingsManage => "SYSTEM_SETTINGS_MANAGE",
            Self::SecuritySettingsManage => "SECURITY_SETTINGS_MANAGE",
        }
    }

    /// Returns true if this permission governs a case-isolated resource.
    ///
    /// Case-scoped permissions cannot be satisfied under `ResourceScope::Global`.
    pub const fn requires_case_scope(&self) -> bool {
        matches!(
            self,
            Self::CaseView
                | Self::CaseUpdate
                | Self::CaseAssign
                | Self::CaseClose
                | Self::InvestigationView
                | Self::InvestigationManage
                | Self::FindingView
                | Self::FindingManage
                | Self::EvidenceView
                | Self::EvidenceUpload
                | Self::EvidenceExport
                | Self::ReportView
                | Self::ReportExport
        )
    }

    /// Complete catalog of defined permissions for exhaustive testing and auditing.
    pub const ALL: &'static [Permission] = &[
        Self::CaseView,
        Self::CaseCreate,
        Self::CaseUpdate,
        Self::CaseAssign,
        Self::CaseClose,
        Self::InvestigationView,
        Self::InvestigationManage,
        Self::FindingView,
        Self::FindingManage,
        Self::EvidenceView,
        Self::EvidenceUpload,
        Self::EvidenceExport,
        Self::ConnectorView,
        Self::ConnectorConfigure,
        Self::ReportView,
        Self::ReportExport,
        Self::AuditLogView,
        Self::InvestigatorView,
        Self::InvestigatorManage,
        Self::SystemSettingsView,
        Self::SystemSettingsManage,
        Self::SecuritySettingsManage,
    ];
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const ADMIN_PERMISSIONS: &[Permission] = &[
    Permission::CaseView,
    Permission::CaseCreate,
    Permission::CaseUpdate,
    Permission::CaseAssign,
    Permission::CaseClose,
    Permission::InvestigationView,
    Permission::InvestigationManage,
    Permission::FindingView,
    Permission::FindingManage,
    Permission::EvidenceView,
    Permission::EvidenceUpload,
    Permission::EvidenceExport,
    Permission::ConnectorView,
    Permission::ConnectorConfigure,
    Permission::ReportView,
    Permission::ReportExport,
    Permission::AuditLogView,
    Permission::InvestigatorView,
    Permission::InvestigatorManage,
    Permission::SystemSettingsView,
    Permission::SystemSettingsManage,
    Permission::SecuritySettingsManage,
];

const LEAD_INVESTIGATOR_PERMISSIONS: &[Permission] = &[
    Permission::CaseView,
    Permission::CaseCreate,
    Permission::CaseUpdate,
    Permission::CaseAssign,
    Permission::CaseClose,
    Permission::InvestigationView,
    Permission::InvestigationManage,
    Permission::FindingView,
    Permission::FindingManage,
    Permission::EvidenceView,
    Permission::EvidenceUpload,
    Permission::EvidenceExport,
    Permission::ConnectorView,
    Permission::ReportView,
    Permission::ReportExport,
    Permission::InvestigatorView,
];

const ANALYST_PERMISSIONS: &[Permission] = &[
    Permission::CaseView,
    Permission::InvestigationView,
    Permission::InvestigationManage,
    Permission::FindingView,
    Permission::FindingManage,
    Permission::EvidenceView,
    Permission::EvidenceUpload,
    Permission::ConnectorView,
    Permission::ReportView,
    Permission::ReportExport,
];

const AUDITOR_PERMISSIONS: &[Permission] = &[
    Permission::CaseView,
    Permission::InvestigationView,
    Permission::FindingView,
    Permission::EvidenceView,
    Permission::ConnectorView,
    Permission::ReportView,
    Permission::AuditLogView,
    Permission::InvestigatorView,
    Permission::SystemSettingsView,
];

/// Returns the explicit static permission slice assigned to a role.
pub const fn role_permissions(role: InvestigatorRole) -> &'static [Permission] {
    match role {
        InvestigatorRole::Admin => ADMIN_PERMISSIONS,
        InvestigatorRole::LeadInvestigator => LEAD_INVESTIGATOR_PERMISSIONS,
        InvestigatorRole::Analyst => ANALYST_PERMISSIONS,
        InvestigatorRole::Auditor => AUDITOR_PERMISSIONS,
    }
}

/// Evaluates whether `role` explicitly holds `permission` (default deny).
pub fn role_has_permission(role: InvestigatorRole, permission: Permission) -> bool {
    role_permissions(role).contains(&permission)
}
