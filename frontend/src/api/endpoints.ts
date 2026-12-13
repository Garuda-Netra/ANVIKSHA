import type {
  CaseResponseDto,
  CreateCaseRequestDto,
  DeepConnectorCapabilitiesDto,
  DeepInvestigationExecutionResponseDto,
  FindingResponseDto,
  GenerateReportRequestDto,
  GeneratedReportResponseDto,
  HealthResponseDto,
  IntelEntityDetailDto,
  IntelEntityDto,
  IntelQueryKind,
  IntelQueryResponseDto,
  IntelRelationshipDetailDto,
  IntelRelationshipDto,
  InvestigationDetailResponseDto,
  InvestigationExecutionResponseDto,
  InvestigationResponseDto,
  ReviewRelationshipRequestDto,
  RunCorrelationResponseDto,
  SessionIdentityResponseDto,
  StartDeepInvestigationRequestDto,
  StartInvestigationRequestDto,
  UnifiedTimelineResponseDto,
} from '../types/api';
import { AnvikshaApiClient, type RequestOptions } from './client';

function seg(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes('..') || trimmed.includes('/')) {
    throw new Error('Identifier contains invalid path segment characters.');
  }
  return encodeURIComponent(trimmed);
}

export class AnvikshaEndpoints {
  private readonly client: AnvikshaApiClient;

  constructor(client: AnvikshaApiClient) {
    this.client = client;
  }

  health(options?: RequestOptions) {
    return this.client.request<HealthResponseDto>('GET', '/api/v1/health', undefined, {
      ...options,
      requiresAuth: false,
    });
  }

  getSession(options?: RequestOptions) {
    return this.client.request<SessionIdentityResponseDto>(
      'GET',
      '/api/v1/auth/session',
      undefined,
      options,
    );
  }

  getDeepCapabilities(options?: RequestOptions) {
    return this.client.request<DeepConnectorCapabilitiesDto[]>(
      'GET',
      '/api/v1/deep-investigations/capabilities',
      undefined,
      options,
    );
  }

  listCases(options?: RequestOptions) {
    return this.client.request<CaseResponseDto[]>('GET', '/api/v1/cases', undefined, options);
  }

  getCase(caseId: string, options?: RequestOptions) {
    return this.client.request<CaseResponseDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}`,
      undefined,
      options,
    );
  }

  createCase(req: CreateCaseRequestDto, options?: RequestOptions) {
    return this.client.request<CaseResponseDto>('POST', '/api/v1/cases', req, options);
  }

  listInvestigations(caseId: string, options?: RequestOptions) {
    return this.client.request<InvestigationResponseDto[]>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/investigations`,
      undefined,
      options,
    );
  }

  getInvestigationDetail(
    caseId: string,
    investigationId: string,
    options?: RequestOptions,
  ) {
    return this.client.request<InvestigationDetailResponseDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/investigations/${seg(investigationId)}`,
      undefined,
      options,
    );
  }

  startInvestigation(
    caseId: string,
    req: StartInvestigationRequestDto,
    options?: RequestOptions,
  ) {
    return this.client.request<InvestigationExecutionResponseDto>(
      'POST',
      `/api/v1/cases/${seg(caseId)}/investigations`,
      req,
      options,
    );
  }

  startDeepInvestigation(
    caseId: string,
    req: StartDeepInvestigationRequestDto,
    options?: RequestOptions,
  ) {
    return this.client.request<DeepInvestigationExecutionResponseDto>(
      'POST',
      `/api/v1/cases/${seg(caseId)}/deep-investigations`,
      req,
      options,
    );
  }

  listFindings(caseId: string, options?: RequestOptions) {
    return this.client.request<FindingResponseDto[]>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/findings`,
      undefined,
      options,
    );
  }

  correlateCaseIntel(caseId: string, options?: RequestOptions) {
    return this.client.request<RunCorrelationResponseDto>(
      'POST',
      `/api/v1/cases/${seg(caseId)}/intel/correlate`,
      {},
      options,
    );
  }

  listEntities(
    caseId: string,
    params: { entity_type?: string; limit?: number; offset?: number } = {},
    options?: RequestOptions,
  ) {
    const qs = new URLSearchParams();
    if (params.entity_type) qs.set('entity_type', params.entity_type);
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.client.request<IntelEntityDto[]>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/intel/entities${suffix}`,
      undefined,
      options,
    );
  }

  getEntityDetail(caseId: string, entityId: string, options?: RequestOptions) {
    return this.client.request<IntelEntityDetailDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/intel/entities/${seg(entityId)}`,
      undefined,
      options,
    );
  }

  listRelationships(
    caseId: string,
    params: {
      review_state?: string;
      classification?: string;
      has_conflicts_only?: boolean;
      limit?: number;
      offset?: number;
    } = {},
    options?: RequestOptions,
  ) {
    const qs = new URLSearchParams();
    if (params.review_state) qs.set('review_state', params.review_state);
    if (params.classification) qs.set('classification', params.classification);
    if (params.has_conflicts_only) qs.set('has_conflicts_only', 'true');
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.client.request<IntelRelationshipDto[]>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/intel/relationships${suffix}`,
      undefined,
      options,
    );
  }

  getRelationshipDetail(
    caseId: string,
    relationshipId: string,
    options?: RequestOptions,
  ) {
    return this.client.request<IntelRelationshipDetailDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/intel/relationships/${seg(relationshipId)}`,
      undefined,
      options,
    );
  }

  reviewRelationship(
    caseId: string,
    relationshipId: string,
    req: ReviewRelationshipRequestDto,
    options?: RequestOptions,
  ) {
    return this.client.request<IntelRelationshipDto>(
      'POST',
      `/api/v1/cases/${seg(caseId)}/intel/relationships/${seg(relationshipId)}/review`,
      req,
      options,
    );
  }

  queryIntel(
    caseId: string,
    params: {
      kind: IntelQueryKind;
      username?: string;
      relationship_id?: string;
      entity_id?: string;
      platform?: string;
      min_sources?: number;
      limit?: number;
    },
    options?: RequestOptions,
  ) {
    const qs = new URLSearchParams();
    qs.set('kind', params.kind);
    if (params.username) qs.set('username', params.username);
    if (params.relationship_id) qs.set('relationship_id', params.relationship_id);
    if (params.entity_id) qs.set('entity_id', params.entity_id);
    if (params.platform) qs.set('platform', params.platform);
    if (params.min_sources !== undefined) {
      qs.set('min_sources', String(params.min_sources));
    }
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    return this.client.request<IntelQueryResponseDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/intel/query?${qs.toString()}`,
      undefined,
      options,
    );
  }

  getTimeline(caseId: string, options?: RequestOptions) {
    return this.client.request<UnifiedTimelineResponseDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/timeline`,
      undefined,
      options,
    );
  }

  generateReport(
    caseId: string,
    req: GenerateReportRequestDto,
    options?: RequestOptions,
  ) {
    return this.client.request<GeneratedReportResponseDto>(
      'POST',
      `/api/v1/cases/${seg(caseId)}/reports`,
      req,
      options,
    );
  }

  getReport(caseId: string, reportId: string, options?: RequestOptions) {
    return this.client.request<GeneratedReportResponseDto>(
      'GET',
      `/api/v1/cases/${seg(caseId)}/reports/${seg(reportId)}`,
      undefined,
      options,
    );
  }
}
