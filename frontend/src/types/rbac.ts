import type { InvestigatorRole } from './api';

export type Permission =
  | 'CASE_VIEW'
  | 'CASE_CREATE'
  | 'CASE_UPDATE'
  | 'CASE_ASSIGN'
  | 'CASE_CLOSE'
  | 'INVESTIGATION_VIEW'
  | 'INVESTIGATION_MANAGE'
  | 'FINDING_VIEW'
  | 'FINDING_MANAGE'
  | 'EVIDENCE_VIEW'
  | 'EVIDENCE_UPLOAD'
  | 'EVIDENCE_EXPORT'
  | 'CONNECTOR_VIEW'
  | 'CONNECTOR_CONFIGURE'
  | 'REPORT_VIEW'
  | 'REPORT_EXPORT'
  | 'AUDIT_LOG_VIEW'
  | 'INVESTIGATOR_VIEW'
  | 'INVESTIGATOR_MANAGE'
  | 'SYSTEM_SETTINGS_VIEW'
  | 'SYSTEM_SETTINGS_MANAGE'
  | 'SECURITY_SETTINGS_MANAGE';

const ROLE_PERMISSIONS: Record<InvestigatorRole, readonly Permission[]> = {
  ADMIN: [
    'CASE_VIEW',
    'CASE_CREATE',
    'CASE_UPDATE',
    'CASE_ASSIGN',
    'CASE_CLOSE',
    'INVESTIGATION_VIEW',
    'INVESTIGATION_MANAGE',
    'FINDING_VIEW',
    'FINDING_MANAGE',
    'EVIDENCE_VIEW',
    'EVIDENCE_UPLOAD',
    'EVIDENCE_EXPORT',
    'CONNECTOR_VIEW',
    'CONNECTOR_CONFIGURE',
    'REPORT_VIEW',
    'REPORT_EXPORT',
    'AUDIT_LOG_VIEW',
    'INVESTIGATOR_VIEW',
    'INVESTIGATOR_MANAGE',
    'SYSTEM_SETTINGS_VIEW',
    'SYSTEM_SETTINGS_MANAGE',
    'SECURITY_SETTINGS_MANAGE',
  ],
  LEAD_INVESTIGATOR: [
    'CASE_VIEW',
    'CASE_CREATE',
    'CASE_UPDATE',
    'CASE_ASSIGN',
    'CASE_CLOSE',
    'INVESTIGATION_VIEW',
    'INVESTIGATION_MANAGE',
    'FINDING_VIEW',
    'FINDING_MANAGE',
    'EVIDENCE_VIEW',
    'EVIDENCE_UPLOAD',
    'EVIDENCE_EXPORT',
    'CONNECTOR_VIEW',
    'REPORT_VIEW',
    'REPORT_EXPORT',
    'INVESTIGATOR_VIEW',
  ],
  ANALYST: [
    'CASE_VIEW',
    'INVESTIGATION_VIEW',
    'INVESTIGATION_MANAGE',
    'FINDING_VIEW',
    'FINDING_MANAGE',
    'EVIDENCE_VIEW',
    'EVIDENCE_UPLOAD',
    'CONNECTOR_VIEW',
    'REPORT_VIEW',
    'REPORT_EXPORT',
  ],
  AUDITOR: [
    'CASE_VIEW',
    'INVESTIGATION_VIEW',
    'FINDING_VIEW',
    'EVIDENCE_VIEW',
    'CONNECTOR_VIEW',
    'REPORT_VIEW',
    'AUDIT_LOG_VIEW',
    'INVESTIGATOR_VIEW',
    'SYSTEM_SETTINGS_VIEW',
  ],
};

/**
 * UI-level permission helper mirroring `anviksha_security::rbac`.
 * All enforcement happens authoritatively in the Rust backend `PolicyEngine`.
 */
export function roleHasPermission(
  role: InvestigatorRole | undefined | null,
  permission: Permission,
): boolean {
  if (!role) return false;
  return ROLE_PERMISSIONS[role].includes(permission);
}

export function formatRoleLabel(role: InvestigatorRole): string {
  switch (role) {
    case 'ADMIN':
      return 'Administrator';
    case 'LEAD_INVESTIGATOR':
      return 'Lead Investigator';
    case 'ANALYST':
      return 'Analyst';
    case 'AUDITOR':
      return 'Auditor (Read-Only)';
  }
}
