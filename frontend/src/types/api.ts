export type InvestigatorRole =
  | 'ADMIN'
  | 'LEAD_INVESTIGATOR'
  | 'ANALYST'
  | 'AUDITOR';

export type FindingStatus =
  | 'VERIFIED'
  | 'OBSERVED'
  | 'NOT_FOUND'
  | 'RESTRICTED'
  | 'UNAVAILABLE';

export type ConfidenceLevel = 'UNKNOWN' | 'LOW' | 'MEDIUM' | 'HIGH';

export type SeverityLevel =
  | 'UNKNOWN'
  | 'INFORMATIONAL'
  | 'LOW'
  | 'MEDIUM'
  | 'HIGH'
  | 'CRITICAL';

export type OriginClassification = 'PUBLIC_OSINT' | 'AUTHORIZED_PRIVATE';

export type ConnectorStatus =
  | 'ACTIVE'
  | 'LIMITED'
  | 'API_REQUIRED'
  | 'EVIDENCE_IMPORT'
  | 'UNAVAILABLE';

export type NormalInputKind =
  | 'username'
  | 'email'
  | 'phone_number'
  | 'profile_url'
  | 'post_url';

export type AdvancedInputKind =
  | NormalInputKind
  | 'domain'
  | 'ip_address'
  | 'cve_id';

export type DeepInputKind =
  | 'username'
  | 'profile_url'
  | 'post_url'
  | 'evidence_reference';

export type DeepCapabilityId =
  | 'public_post_discovery'
  | 'public_comment_collection'
  | 'public_engagement_collection'
  | 'public_media_references'
  | 'historical_snapshots'
  | 'content_revision_comparison';

export type EntityType =
  | 'PERSON_REFERENCE'
  | 'USERNAME'
  | 'EMAIL'
  | 'PHONE_NUMBER'
  | 'SOCIAL_PROFILE'
  | 'DOMAIN'
  | 'IP_ADDRESS'
  | 'ORGANIZATION'
  | 'CONTENT_REFERENCE'
  | 'EVIDENCE_REFERENCE';

export type CorrelationClassification =
  | 'STRONG_EVIDENCE'
  | 'MODERATE_EVIDENCE'
  | 'WEAK_INDICATOR'
  | 'INSUFFICIENT_EVIDENCE'
  | 'CONFLICTING_EVIDENCE';

export type RelationshipReviewState =
  | 'SUGGESTED'
  | 'ACCEPTED'
  | 'REJECTED'
  | 'NEEDS_REVIEW';

export interface ApiSuccessEnvelope<T> {
  success: true;
  data: T;
  request_id: string;
}

export interface ApiErrorEnvelope {
  success: false;
  error_code: string;
  message: string;
  request_id: string;
}

export interface HealthResponseDto {
  status: 'healthy' | 'degraded' | string;
  service: string;
  version: string;
  database_status: 'healthy' | 'unavailable' | string;
}

export interface SessionIdentityResponseDto {
  investigator_id: string;
  username: string;
  role: InvestigatorRole;
  active: boolean;
  authorized_case_ids: string[];
}

export interface CreateCaseRequestDto {
  id: string;
  case_code: string;
  title: string;
}

export interface CaseResponseDto {
  id: string;
  case_code: string;
  title: string;
  lead_investigator_id: string;
  status: string;
  created_at: string;
}

export interface StartInvestigationRequestDto {
  investigation_id: string;
  mode: 'normal_search' | 'advanced_deep_search';
  input_kind: AdvancedInputKind;
  input_value: string;
  allowed_connectors?: string[] | null;
}

export interface InvestigationResponseDto {
  investigation_id: string;
  case_id: string;
  mode: string;
  initiated_by: string;
  status: string;
  created_at: string;
}

export interface ConnectorReportSummaryDto {
  connector_id: string;
  status_at_dispatch: ConnectorStatus | string;
  state: 'SUCCEEDED' | 'FAILED' | 'TIMED_OUT' | 'CANCELLED' | string;
  result_count: number | null;
}

export interface FindingResponseDto {
  finding_id: string;
  case_id: string;
  investigation_id: string;
  finding_type: string;
  status: FindingStatus;
  severity: SeverityLevel;
  source_id: string;
  source_name: string;
  source_locator: string;
  collected_at: string;
  source_timestamp_utc: string | null;
  source_timestamp_unavailable_reason: string | null;
  origin_classification: OriginClassification;
  confidence_level: ConfidenceLevel;
  evidence_id: string;
  evidence_sha256: string | null;
  summary_or_status_detail: string;
}

export interface InvestigationExecutionResponseDto {
  investigation: InvestigationResponseDto;
  connector_reports: ConnectorReportSummaryDto[];
  skipped_connectors: [string, string][];
  findings: FindingResponseDto[];
}

export interface InvestigationDetailResponseDto {
  investigation: InvestigationResponseDto;
  findings: FindingResponseDto[];
}

export interface StartDeepInvestigationRequestDto {
  investigation_id: string;
  capability: DeepCapabilityId;
  input_kind: DeepInputKind;
  input_value: string;
  allow_media_download: boolean;
  allowed_connectors?: string[] | null;
}

export interface DeepInvestigationExecutionResponseDto {
  capability: DeepCapabilityId;
  investigation: InvestigationResponseDto;
  connector_reports: ConnectorReportSummaryDto[];
  skipped_connectors: [string, string][];
  partial_collection: boolean;
  incomplete_reasons: string[];
  findings: FindingResponseDto[];
}

export interface DeepCapabilityItemDto {
  capability: DeepCapabilityId;
  supported: boolean;
  media_download_permitted: boolean;
  description: string;
  limitation_note: string | null;
}

export interface DeepConnectorDiagnosticsDto {
  status: ConnectorStatus | string;
  api_reachability: string;
  last_successful_health_check: string | null;
  last_collection_attempt: string | null;
  last_successful_collection: string | null;
  request_success_total: number;
  request_failure_total: number;
  rate_limit_total: number;
  timeout_total: number;
  partial_collection_total: number;
  capability_availability_note: string;
}

export interface DeepConnectorCapabilitiesDto {
  connector_id: string;
  connector_name: string;
  provider_id: string;
  status: ConnectorStatus | string;
  capabilities: DeepCapabilityItemDto[];
  diagnostics: DeepConnectorDiagnosticsDto | null;
}

export interface RunCorrelationResponseDto {
  case_id: string;
  entities_persisted: number;
  relationships_persisted: number;
  rejected_preserved_count: number;
  conflict_count: number;
  history_entries_recorded: number;
  timeline_event_count: number;
  assessed_at: string;
}

export interface IntelEntityDto {
  entity_id: string;
  case_id: string;
  entity_type: EntityType;
  redacted_label: string;
  source_platforms: string[];
  source_locators: string[];
  public_identifiers: string[];
  organizations: string[];
  origin_classification: OriginClassification;
  confidence_level: ConfidenceLevel;
  first_observed: string | null;
  last_observed: string | null;
  evidence_ids: string[];
}

export interface IntelSignalDto {
  kind: string;
  weight: number;
  rationale: string;
}

export interface IntelConflictDto {
  kind: string;
  detail: string;
}

export interface InvestigatorDecisionDto {
  decision_id: string;
  previous_state: RelationshipReviewState;
  new_state: RelationshipReviewState;
  investigator_id: string;
  decided_at: string;
  reason: string;
}

export interface CorrelationHistoryDto {
  history_id: string;
  assessed_at: string;
  score: number;
  classification: CorrelationClassification;
  independent_evidence_count: number;
  note: string;
}

export interface IntelRelationshipDto {
  relationship_id: string;
  case_id: string;
  relationship_type: string;
  source_entity_id: string;
  target_entity_id: string;
  classification: CorrelationClassification;
  score: number;
  review_state: RelationshipReviewState;
  version: number;
  confidence_level: ConfidenceLevel;
  origin_classification: OriginClassification;
  source_platforms: string[];
  source_references: string[];
  observed_at_utc: string | null;
  observed_at_unavailable_reason: string | null;
  collection_timestamp: string | null;
  evidence_ids: string[];
  signals: IntelSignalDto[];
  conflicts: IntelConflictDto[];
  explanation: string;
  decisions_count: number;
}

export interface UnifiedTimelineEventDto {
  event_id: string;
  case_id: string;
  kind: string;
  origin_category: 'SOURCE_ACTIVITY' | 'COLLECTION_CAPTURE' | 'INVESTIGATOR_ACTION' | string;
  platform: string;
  actor_ref: string | null;
  source_url: string | null;
  source_timestamp_utc: string | null;
  source_timestamp_unavailable_reason: string | null;
  collected_at: string;
  confirmed_deletion: boolean;
  historical_state: string | null;
  origin_classification: OriginClassification;
  evidence_ids: string[];
  related_entity_ids: string[];
  related_relationship_id: string | null;
  summary: string;
}

export interface UnifiedTimelineResponseDto {
  case_id: string;
  source_event_count: number;
  collection_event_count: number;
  investigator_action_count: number;
  unavailable_timestamp_count: number;
  confirmed_deletion_count: number;
  no_longer_visible_count: number;
  events: UnifiedTimelineEventDto[];
}

export interface IntelEntityDetailDto {
  entity: IntelEntityDto;
  relationships: IntelRelationshipDto[];
  timeline_events: UnifiedTimelineEventDto[];
}

export interface IntelRelationshipDetailDto {
  relationship: IntelRelationshipDto;
  source_entity: IntelEntityDto;
  target_entity: IntelEntityDto;
  decisions: InvestigatorDecisionDto[];
  history: CorrelationHistoryDto[];
}

export interface ReviewRelationshipRequestDto {
  review_state: RelationshipReviewState;
  expected_version: number;
  reason: string;
}

export type IntelQueryKind =
  | 'profiles_by_username'
  | 'relationship_evidence'
  | 'content_by_entity'
  | 'activity_timeline'
  | 'conflicting_evidence'
  | 'multi_source_entities';

export interface IntelQueryResponseDto {
  case_id: string;
  query_label: string;
  entities: IntelEntityDto[];
  relationships: IntelRelationshipDto[];
  timeline_events: UnifiedTimelineEventDto[];
  summary_notes: string[];
}

export type ReportFormat = 'json' | 'csv' | 'html';
export type RedactionPolicy = 'standard' | 'strict';

export interface GenerateReportRequestDto {
  report_id: string;
  investigation_id: string;
  format: ReportFormat;
  redaction_policy?: RedactionPolicy;
  report_version?: number;
  notes?: string[];
}

export interface GeneratedReportResponseDto {
  report_id: string;
  case_id: string;
  investigation_id: string;
  format: ReportFormat;
  schema_version: string;
  sha256: string;
  contains_public_osint: boolean;
  contains_authorized_private: boolean;
  integrity_disclaimer: string;
  content_type: string;
  body_text: string;
}
