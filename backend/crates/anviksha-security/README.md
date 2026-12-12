# `anviksha-security`

Authorization, Role-Based Access Control (RBAC), case-level isolation, and secret-safe audit-event models for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

## Purpose

`anviksha-security` defines the least-privilege, default-deny authorization boundary shared across ANVIKSHA subsystems. It reuses `InvestigatorRole`, `InvestigatorIdentity`, `InvestigatorId`, `CaseId`, and `Timestamp` from `anviksha-core` and `AppEnvironment` from `anviksha-config` without duplicating core identity models.

---

## Available Roles

| Role | Intended Responsibility |
|---|---|
| `Admin` | System, security, connector, and investigator administration; explicit permissions evaluated through the same RBAC + case-isolation rules as all other roles |
| `LeadInvestigator` | Case creation/lifecycle management, investigator case assignment, investigations, findings, and authorized evidence/report export |
| `Analyst` | Case investigation execution, finding curation, authorized evidence upload, and report export on assigned cases only |
| `Auditor` | Strictly read-only oversight across assigned cases, audit logs, connector metadata, and system settings view |

---

## Role-Permission Matrix

| Permission | Scope | Admin | LeadInvestigator | Analyst | Auditor |
|---|---|---|---|---|---|
| `CaseView` | Case | Yes | Yes | Yes | Yes |
| `CaseCreate` | Global | Yes | Yes | No | No |
| `CaseUpdate` | Case | Yes | Yes | No | No |
| `CaseAssign` | Case | Yes | Yes | No | No |
| `CaseClose` | Case | Yes | Yes | No | No |
| `InvestigationView` | Case | Yes | Yes | Yes | Yes |
| `InvestigationManage` | Case | Yes | Yes | Yes | No |
| `FindingView` | Case | Yes | Yes | Yes | Yes |
| `FindingManage` | Case | Yes | Yes | Yes | No |
| `EvidenceView` | Case | Yes | Yes | Yes | Yes |
| `EvidenceUpload` | Case | Yes | Yes | Yes | No |
| `EvidenceExport` | Case | Yes | Yes | No | No |
| `ConnectorView` | Global | Yes | Yes | Yes | Yes |
| `ConnectorConfigure` | Global | Yes | No | No | No |
| `ReportView` | Case | Yes | Yes | Yes | Yes |
| `ReportExport` | Case | Yes | Yes | Yes | No |
| `AuditLogView` | Global | Yes | No | No | Yes |
| `InvestigatorView` | Global | Yes | Yes | No | Yes |
| `InvestigatorManage` | Global | Yes | No | No | No |
| `SystemSettingsView` | Global | Yes | No | No | Yes |
| `SystemSettingsManage` | Global | Yes | No | No | No |
| `SecuritySettingsManage` | Global | Yes | No | No | No |

---

## Default-Deny & Case-Level Authorization Behavior

`PolicyEngine::evaluate` and `PolicyEngine::enforce` enforce four non-bypassable checks in sequence:
1. **Valid Access Context:** Missing (`None`), unauthenticated, expired, suspended, or inactive contexts are immediately rejected with `SecurityError`.
2. **Explicit RBAC Check (Default Deny):** Every role—including `Admin`—is checked against `role_has_permission`. Any permission not explicitly listed is denied.
3. **Scope Integrity:** Permissions governing case-isolated resources (`Permission::requires_case_scope()`) are denied if requested with `ResourceScope::Global`.
4. **Case Isolation:** Any `ResourceScope::Case(case_id)` request succeeds **only** when `case_id` exists inside the immutable `AccessContext::authorized_cases()` grant set. Supplying a target `CaseId` in a request never grants access to that case.

---

## Audit-Event Model Structure

`AuditEvent` records immutable security-sensitive events containing:
- `event_id` (`AuditEventId`)
- `actor_id` (`Option<InvestigatorId>`)
- `action` (`AuditAction`)
- `resource_type` (`AuditResourceType`) and optional `resource_id`
- `case_id` (`Option<CaseId>`)
- `decision` (`AuditDecision::Allowed` | `Denied`)
- `timestamp` (`anviksha_core::Timestamp`)
- `reason` (bounded, control-character-free explanation)
- `origin` (`RequestOrigin::Cli` | `Api` | `InternalSystem`)
- `metadata` (`AuditMetadata`, rejecting credential-like keys such as `password`, `secret`, `token`, `api_key`, `raw_evidence`, `raw_payload` and values over 256 bytes)

---

## Security Limitations & Deferred Features

- **In-Memory Audit Models Only:** `AuditEvent` models are **not yet persisted to a database** and are **not yet cryptographically hash-chained or tamper-proof**. Persistence and append-only custody/audit chaining belong to upcoming storage/evidence stages.
- **No Authentication Implementation Yet:** Password hashing/verification, user registration, login endpoints, JWT/session management, and OAuth flows are intentionally deferred to later prompts.
- **No Encrypted Secret Vault or SSRF Guards Yet:** Runtime encrypted key-vault persistence and outbound connector SSRF/rate guards will be built alongside storage and connector execution stages.
