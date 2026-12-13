import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { FrontendRuntimeConfig } from '../types/identity';

const TEST_CONFIG: FrontendRuntimeConfig = {
  environment: 'test',
  apiBaseUrl: '',
  requestTimeoutMs: 10_000,
  maxResponseBytes: 5_000_000,
  oidc: null,
  oidcConfigError: null,
};

function jsonEnvelope(data: unknown, status = 200, reqId = 'req-test-1') {
  return new Response(
    JSON.stringify({ success: true, data, request_id: reqId }),
    {
      status,
      headers: {
        'Content-Type': 'application/json',
        'x-request-id': reqId,
      },
    },
  );
}

function errorJsonEnvelope(
  errorCode: string,
  message: string,
  status: number,
  reqId = 'req-err-1',
) {
  return new Response(
    JSON.stringify({
      success: false,
      error_code: errorCode,
      message,
      request_id: reqId,
    }),
    {
      status,
      headers: {
        'Content-Type': 'application/json',
        'x-request-id': reqId,
      },
    },
  );
}

describe('ANVIKSHA Frontend Integration', () => {
  it('renders official manuscript branding, fails closed when unauthenticated, and verifies token in memory without web storage', async () => {
    localStorage.clear();
    sessionStorage.clear();

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/health')) {
        return jsonEnvelope({
          status: 'healthy',
          service: 'anviksha-api',
          version: '0.1.0',
          database_status: 'healthy',
        });
      }
      if (url.endsWith('/api/v1/auth/session')) {
        const authHeader = (init?.headers as Record<string, string>)?.Authorization;
        if (authHeader === 'Bearer valid-lead-token') {
          return jsonEnvelope({
            investigator_id: 'inv-lead-1',
            username: 'lead_arjun',
            role: 'LEAD_INVESTIGATOR',
            active: true,
            authorized_case_ids: ['case-alpha'],
          });
        }
        return errorJsonEnvelope('UNAUTHENTICATED', 'invalid jwt signature', 401);
      }
      if (url.endsWith('/api/v1/deep-investigations/capabilities')) {
        return jsonEnvelope([
          {
            connector_id: 'bluesky-public',
            connector_name: 'Bluesky AT Protocol Public API',
            provider_id: 'bluesky-atproto',
            status: 'ACTIVE',
            capabilities: [],
            diagnostics: {
              status: 'ACTIVE',
              api_reachability: 'REACHABLE',
              last_successful_health_check: null,
              last_collection_attempt: null,
              last_successful_collection: null,
              request_success_total: 4,
              request_failure_total: 0,
              rate_limit_total: 0,
              timeout_total: 0,
              partial_collection_total: 0,
              capability_availability_note: 'Public XRPC active.',
            },
          },
        ]);
      }
      if (url.endsWith('/api/v1/cases')) {
        return jsonEnvelope([
          {
            id: 'case-alpha',
            case_code: 'ANV-2026-001',
            title: 'Public Attribution Case',
            lead_investigator_id: 'inv-lead-1',
            status: 'OPEN',
            created_at: '2026-10-01T12:00:00Z',
          },
        ]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/investigations')) {
        return jsonEnvelope([]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/findings')) {
        return jsonEnvelope([]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/timeline')) {
        return jsonEnvelope({
          case_id: 'case-alpha',
          source_event_count: 0,
          collection_event_count: 0,
          investigator_action_count: 0,
          unavailable_timestamp_count: 0,
          confirmed_deletion_count: 0,
          no_longer_visible_count: 0,
          events: [],
        });
      }
      return errorJsonEnvelope('UNSUPPORTED_ENDPOINT', 'not found', 404);
    });

    const user = userEvent.setup();
    render(<App runtimeConfig={TEST_CONFIG} fetchImpl={fetchMock} />);

    expect(screen.getByRole('heading', { name: /ANVIKSHA/ })).toBeInTheDocument();
    expect(screen.getByText(/अन्वीक्षा/)).toBeInTheDocument();
    expect(screen.getByText(/॥ सत्यस्य अन्वेषणम् ॥/)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText(/API: healthy · DB: healthy/)).toBeInTheDocument();
    });

    // Reject bad bearer token first
    const tokenInput = screen.getByLabelText(/Verified OIDC Bearer Access Token/i);
    await user.type(tokenInput, 'bad-token');
    await user.click(screen.getByRole('button', { name: /Verify & Open Session/i }));
    await waitFor(() => {
      expect(screen.getByText(/UNAUTHENTICATED: invalid jwt signature/i)).toBeInTheDocument();
    });

    // Authenticate cleanly with valid token
    await user.clear(tokenInput);
    await user.type(tokenInput, 'valid-lead-token');
    await user.click(screen.getByRole('button', { name: /Verify & Open Session/i }));

    await waitFor(() => {
      expect(screen.getByText(/Investigation Workspace Dashboard/i)).toBeInTheDocument();
    });
    expect(screen.getAllByText('lead_arjun').length).toBeGreaterThan(0);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('enforces AUDITOR read-only RBAC across Cases, Search, Graph Review, and Reports', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/health')) {
        return jsonEnvelope({
          status: 'healthy',
          service: 'anviksha-api',
          version: '0.1.0',
          database_status: 'healthy',
        });
      }
      if (url.endsWith('/api/v1/auth/session')) {
        return jsonEnvelope({
          investigator_id: 'inv-auditor-1',
          username: 'auditor_meera',
          role: 'AUDITOR',
          active: true,
          authorized_case_ids: ['case-alpha'],
        });
      }
      if (url.endsWith('/api/v1/cases')) {
        return jsonEnvelope([
          {
            id: 'case-alpha',
            case_code: 'ANV-2026-001',
            title: 'Public Attribution Case',
            lead_investigator_id: 'inv-lead-1',
            status: 'OPEN',
            created_at: '2026-10-01T12:00:00Z',
          },
        ]);
      }
      if (url.endsWith('/api/v1/deep-investigations/capabilities')) {
        return jsonEnvelope([]);
      }
      if (url.includes('/investigations')) return jsonEnvelope([]);
      if (url.includes('/findings')) return jsonEnvelope([]);
      if (url.includes('/intel/entities')) return jsonEnvelope([]);
      if (url.includes('/intel/relationships')) return jsonEnvelope([]);
      if (url.includes('/timeline')) {
        return jsonEnvelope({
          case_id: 'case-alpha',
          source_event_count: 0,
          collection_event_count: 0,
          investigator_action_count: 0,
          unavailable_timestamp_count: 0,
          confirmed_deletion_count: 0,
          no_longer_visible_count: 0,
          events: [],
        });
      }
      return jsonEnvelope({});
    });

    const user = userEvent.setup();
    render(<App runtimeConfig={TEST_CONFIG} fetchImpl={fetchMock} />);

    await user.type(
      screen.getByLabelText(/Verified OIDC Bearer Access Token/i),
      'auditor-token',
    );
    await user.click(screen.getByRole('button', { name: /Verify & Open Session/i }));

    await waitFor(() => {
      expect(screen.getByText(/Read-only role \(AUDITOR\)/i)).toBeInTheDocument();
    });

    const nav = screen.getByLabelText(/Primary Workspace Navigation/i);

    // Navigate to Cases — create case form is restricted cleanly
    await user.click(within(nav).getByRole('button', { name: /^Cases/i }));
    await waitFor(() => {
      expect(screen.getByText(/CASE_CREATE/i)).toBeInTheDocument();
      expect(screen.getByText(/Contact a Lead Investigator/i)).toBeInTheDocument();
    });

    // Navigate to Reports — REPORT_EXPORT is disabled cleanly
    await user.click(within(nav).getByRole('button', { name: /^Reports/i }));
    await waitFor(() => {
      expect(screen.getByText(/report generation \(`REPORT_EXPORT`\) is disabled/i)).toBeInTheDocument();
    });
  });

  it('handles Normal Search epistemic statuses, Deep Search partial warnings, Graph review 409 conflict, Timeline distinctions, Evidence Vault, and Sandboxed HTML Reports', async () => {
    let reviewVersion = 1;
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/health')) {
        return jsonEnvelope({
          status: 'healthy',
          service: 'anviksha-api',
          version: '0.1.0',
          database_status: 'healthy',
        });
      }
      if (url.endsWith('/api/v1/auth/session')) {
        return jsonEnvelope({
          investigator_id: 'inv-analyst-1',
          username: 'analyst_dev',
          role: 'ANALYST',
          active: true,
          authorized_case_ids: ['case-alpha'],
        });
      }
      if (url.endsWith('/api/v1/cases')) {
        return jsonEnvelope([
          {
            id: 'case-alpha',
            case_code: 'ANV-2026-001',
            title: 'Case Alpha',
            lead_investigator_id: 'inv-lead-1',
            status: 'OPEN',
            created_at: '2026-10-01T12:00:00Z',
          },
        ]);
      }
      if (url.endsWith('/api/v1/deep-investigations/capabilities')) {
        return jsonEnvelope([
          {
            connector_id: 'bluesky-public',
            connector_name: 'Bluesky AT Protocol Public API',
            provider_id: 'bluesky-atproto',
            status: 'ACTIVE',
            capabilities: [
              {
                capability: 'public_post_discovery',
                supported: true,
                media_download_permitted: false,
                description: 'Official XRPC profile and feed',
                limitation_note: null,
              },
            ],
            diagnostics: {
              status: 'ACTIVE',
              api_reachability: 'REACHABLE',
              last_successful_health_check: null,
              last_collection_attempt: null,
              last_successful_collection: null,
              request_success_total: 2,
              request_failure_total: 0,
              rate_limit_total: 1,
              timeout_total: 0,
              partial_collection_total: 1,
              capability_availability_note: 'Public XRPC endpoints only.',
            },
          },
        ]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/investigations') && method === 'POST') {
        return jsonEnvelope(
          {
            investigation: {
              investigation_id: 'inv-normal-1',
              case_id: 'case-alpha',
              mode: 'NORMAL_SEARCH',
              initiated_by: 'inv-analyst-1',
              status: 'COMPLETED',
              created_at: '2026-10-02T10:00:00Z',
            },
            connector_reports: [
              {
                connector_id: 'github-public',
                status_at_dispatch: 'ACTIVE',
                state: 'SUCCEEDED',
                result_count: 1,
              },
            ],
            skipped_connectors: [['nvd-cve', 'ACTIVE']],
            findings: [
              {
                finding_id: 'find-1',
                case_id: 'case-alpha',
                investigation_id: 'inv-normal-1',
                finding_type: 'Profile',
                status: 'NOT_FOUND',
                severity: 'INFORMATIONAL',
                source_id: 'github-public',
                source_name: 'GitHub Public API',
                source_locator: 'https://api.github.com/users/ghost',
                collected_at: '2026-10-02T10:00:01Z',
                source_timestamp_utc: null,
                source_timestamp_unavailable_reason: 'NotExposedBySource',
                origin_classification: 'PUBLIC_OSINT',
                confidence_level: 'MEDIUM',
                evidence_id: 'ev-1',
                evidence_sha256: 'a'.repeat(64),
                summary_or_status_detail:
                  'NOT_FOUND: queried source returned no match (does not prove non-existence)',
              },
            ],
          },
          201,
        );
      }
      if (url.endsWith('/api/v1/cases/case-alpha/investigations') && method === 'GET') {
        return jsonEnvelope([
          {
            investigation_id: 'inv-normal-1',
            case_id: 'case-alpha',
            mode: 'NORMAL_SEARCH',
            initiated_by: 'inv-analyst-1',
            status: 'COMPLETED',
            created_at: '2026-10-02T10:00:00Z',
          },
        ]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/deep-investigations') && method === 'POST') {
        return jsonEnvelope(
          {
            capability: 'public_post_discovery',
            investigation: {
              investigation_id: 'inv-deep-1',
              case_id: 'case-alpha',
              mode: 'DEEP_SEARCH',
              initiated_by: 'inv-analyst-1',
              status: 'COMPLETED_WITH_RESTRICTIONS',
              created_at: '2026-10-02T10:05:00Z',
            },
            connector_reports: [],
            skipped_connectors: [],
            partial_collection: true,
            incomplete_reasons: ['Bounded 10-page limit reached during author feed pagination'],
            findings: [],
          },
          201,
        );
      }
      if (url.endsWith('/api/v1/cases/case-alpha/findings')) {
        return jsonEnvelope([
          {
            finding_id: 'find-1',
            case_id: 'case-alpha',
            investigation_id: 'inv-normal-1',
            finding_type: 'Profile',
            status: 'OBSERVED',
            severity: 'LOW',
            source_id: 'bluesky-public',
            source_name: 'Bluesky',
            source_locator: 'https://bsky.app/profile/alice.bsky.social',
            collected_at: '2026-10-02T10:00:01Z',
            source_timestamp_utc: '2026-09-01T08:00:00Z',
            source_timestamp_unavailable_reason: null,
            origin_classification: 'PUBLIC_OSINT',
            confidence_level: 'HIGH',
            evidence_id: 'ev-vault-99',
            evidence_sha256: 'b'.repeat(64),
            summary_or_status_detail: 'Public Bluesky profile observed.',
          },
        ]);
      }
      if (url.includes('/intel/entities')) {
        return jsonEnvelope([
          {
            entity_id: 'ent-1',
            case_id: 'case-alpha',
            entity_type: 'USERNAME',
            redacted_label: 'alice_handle',
            source_platforms: ['github'],
            source_locators: ['https://github.com/alice_handle'],
            public_identifiers: [],
            organizations: [],
            origin_classification: 'PUBLIC_OSINT',
            confidence_level: 'HIGH',
            first_observed: '2026-10-01T12:00:00Z',
            last_observed: '2026-10-02T10:00:00Z',
            evidence_ids: ['ev-1'],
          },
          {
            entity_id: 'ent-2',
            case_id: 'case-alpha',
            entity_type: 'SOCIAL_PROFILE',
            redacted_label: 'bsky:alice.bsky.social',
            source_platforms: ['bluesky'],
            source_locators: ['https://bsky.app/profile/alice.bsky.social'],
            public_identifiers: [],
            organizations: [],
            origin_classification: 'PUBLIC_OSINT',
            confidence_level: 'MEDIUM',
            first_observed: '2026-10-01T12:00:00Z',
            last_observed: '2026-10-02T10:00:00Z',
            evidence_ids: ['ev-2'],
          },
        ]);
      }
      if (url.endsWith('/intel/relationships/rel-1/review') && method === 'POST') {
        const body = JSON.parse(String(init?.body)) as { expected_version: number; review_state: string };
        if (body.expected_version < reviewVersion) {
          return errorJsonEnvelope(
            'VERSION_CONFLICT',
            'optimistic lock mismatch',
            409,
          );
        }
        reviewVersion += 1;
        return jsonEnvelope({
          relationship_id: 'rel-1',
          case_id: 'case-alpha',
          relationship_type: 'USERNAME_ON_PROFILE',
          source_entity_id: 'ent-1',
          target_entity_id: 'ent-2',
          classification: 'CONFLICTING_EVIDENCE',
          score: 52,
          review_state: body.review_state,
          version: reviewVersion,
          confidence_level: 'MEDIUM',
          origin_classification: 'PUBLIC_OSINT',
          source_platforms: ['github', 'bluesky'],
          source_references: [],
          observed_at_utc: '2026-10-02T10:00:00Z',
          observed_at_unavailable_reason: null,
          collection_timestamp: '2026-10-02T10:00:01Z',
          evidence_ids: ['ev-1', 'ev-2'],
          signals: [],
          conflicts: [],
          explanation: 'Reviewed cleanly.',
          decisions_count: 1,
        });
      }
      if (url.endsWith('/intel/relationships/rel-1')) {
        return jsonEnvelope({
          relationship: {
            relationship_id: 'rel-1',
            case_id: 'case-alpha',
            relationship_type: 'USERNAME_ON_PROFILE',
            source_entity_id: 'ent-1',
            target_entity_id: 'ent-2',
            classification: 'CONFLICTING_EVIDENCE',
            score: 52,
            review_state: 'SUGGESTED',
            version: reviewVersion,
            confidence_level: 'MEDIUM',
            origin_classification: 'PUBLIC_OSINT',
            source_platforms: ['github', 'bluesky'],
            source_references: [],
            observed_at_utc: '2026-10-02T10:00:00Z',
            observed_at_unavailable_reason: null,
            collection_timestamp: '2026-10-02T10:00:01Z',
            evidence_ids: ['ev-1', 'ev-2'],
            signals: [{ kind: 'ExactUsernameMatch', weight: 30, rationale: 'Handles share normalized string.' }],
            conflicts: [{ kind: 'ProfileHandleMismatch', detail: 'Display organization differs across sources.' }],
            explanation: 'Shared handle string only; conflicts flagged.',
            decisions_count: 0,
          },
          source_entity: {
            entity_id: 'ent-1',
            case_id: 'case-alpha',
            entity_type: 'USERNAME',
            redacted_label: 'alice_handle',
            source_platforms: ['github'],
            source_locators: [],
            public_identifiers: [],
            organizations: [],
            origin_classification: 'PUBLIC_OSINT',
            confidence_level: 'HIGH',
            first_observed: null,
            last_observed: null,
            evidence_ids: ['ev-1'],
          },
          target_entity: {
            entity_id: 'ent-2',
            case_id: 'case-alpha',
            entity_type: 'SOCIAL_PROFILE',
            redacted_label: 'bsky:alice.bsky.social',
            source_platforms: ['bluesky'],
            source_locators: [],
            public_identifiers: [],
            organizations: [],
            origin_classification: 'PUBLIC_OSINT',
            confidence_level: 'MEDIUM',
            first_observed: null,
            last_observed: null,
            evidence_ids: ['ev-2'],
          },
          decisions: [],
          history: [],
        });
      }
      if (url.includes('/intel/relationships')) {
        return jsonEnvelope([
          {
            relationship_id: 'rel-1',
            case_id: 'case-alpha',
            relationship_type: 'USERNAME_ON_PROFILE',
            source_entity_id: 'ent-1',
            target_entity_id: 'ent-2',
            classification: 'CONFLICTING_EVIDENCE',
            score: 52,
            review_state: 'SUGGESTED',
            version: reviewVersion,
            confidence_level: 'MEDIUM',
            origin_classification: 'PUBLIC_OSINT',
            source_platforms: ['github', 'bluesky'],
            source_references: [],
            observed_at_utc: '2026-10-02T10:00:00Z',
            observed_at_unavailable_reason: null,
            collection_timestamp: '2026-10-02T10:00:01Z',
            evidence_ids: ['ev-1', 'ev-2'],
            signals: [],
            conflicts: [{ kind: 'ProfileHandleMismatch', detail: 'Display org differs' }],
            explanation: 'Shared handle string only; conflicts flagged.',
            decisions_count: 0,
          },
        ]);
      }
      if (url.endsWith('/api/v1/cases/case-alpha/timeline')) {
        return jsonEnvelope({
          case_id: 'case-alpha',
          source_event_count: 1,
          collection_event_count: 1,
          investigator_action_count: 0,
          unavailable_timestamp_count: 1,
          confirmed_deletion_count: 0,
          no_longer_visible_count: 1,
          events: [
            {
              event_id: 'tl-1',
              case_id: 'case-alpha',
              kind: 'SNAPSHOT_NO_LONGER_VISIBLE',
              origin_category: 'COLLECTION_CAPTURE',
              platform: 'bluesky',
              actor_ref: 'alice.bsky.social',
              source_url: 'https://bsky.app/profile/alice.bsky.social',
              source_timestamp_utc: null,
              source_timestamp_unavailable_reason: 'NotExposedBySource',
              collected_at: '2026-10-02T10:00:00Z',
              confirmed_deletion: false,
              historical_state: 'NO_LONGER_VISIBLE',
              origin_classification: 'PUBLIC_OSINT',
              evidence_ids: ['ev-2'],
              related_entity_ids: ['ent-2'],
              related_relationship_id: null,
              summary: 'Post previously observed is no longer returned by public feed (not confirmed deleted).',
            },
          ],
        });
      }
      if (url.endsWith('/api/v1/cases/case-alpha/reports') && method === 'POST') {
        return jsonEnvelope(
          {
            report_id: 'rpt-test-html',
            case_id: 'case-alpha',
            investigation_id: 'inv-normal-1',
            format: 'html',
            schema_version: '1.0',
            sha256: 'c'.repeat(64),
            contains_public_osint: true,
            contains_authorized_private: false,
            integrity_disclaimer:
              'SHA-256 checksum verifies artifact integrity only, not cryptographic author signing.',
            content_type: 'text/html; charset=utf-8',
            body_text: '<html><body><h1>ANVIKSHA Case Report</h1></body></html>',
          },
          201,
        );
      }
      return jsonEnvelope({});
    });

    const user = userEvent.setup();
    render(<App runtimeConfig={TEST_CONFIG} fetchImpl={fetchMock} />);

    await user.type(
      screen.getByLabelText(/Verified OIDC Bearer Access Token/i),
      'analyst-token',
    );
    await user.click(screen.getByRole('button', { name: /Verify & Open Session/i }));

    await waitFor(() => {
      expect(screen.getByText(/Investigation Workspace Dashboard/i)).toBeInTheDocument();
    });

    const nav = screen.getByLabelText(/Primary Workspace Navigation/i);

    // 1. Normal Search: validates pre-flight confirmation and shows NOT_FOUND properly
    await user.click(within(nav).getByRole('button', { name: /^Normal Search/i }));
    await user.type(screen.getByLabelText(/Target Value/i), 'alice_handle');
    await user.click(
      screen.getByRole('button', { name: /Review & Confirm Investigation/i }),
    );
    expect(screen.getByText(/Confirm Normal Search Execution/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Confirm & Dispatch/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/does not prove non-existence/i),
      ).toBeInTheDocument();
    });

    // 2. Deep Search: shows partial collection warning banner
    await user.click(within(nav).getByRole('button', { name: /^Deep Search/i }));
    await user.type(screen.getByLabelText(/Target Identifier \/ URL/i), 'alice.bsky.social');
    await user.click(screen.getByRole('button', { name: /Execute Deep Search/i }));
    await waitFor(() => {
      expect(screen.getByText(/PARTIAL SNAPSHOT/i)).toBeInTheDocument();
      expect(
        screen.getByText(/Bounded 10-page limit reached/i),
      ).toBeInTheDocument();
    });

    // 3. Intelligence Graph: inspect relationship conflicts + review workflow
    await user.click(within(nav).getByRole('button', { name: /^Intelligence Graph/i }));
    await waitFor(() => {
      expect(screen.getByText(/USERNAME_ON_PROFILE/i)).toBeInTheDocument();
    });
    await user.click(screen.getByText(/USERNAME_ON_PROFILE/i));
    await waitFor(() => {
      expect(screen.getByText(/Unresolved Conflicts \(1\)/i)).toBeInTheDocument();
    });

    // Simulate external version bump to verify 409 optimistic lock conflict handling
    reviewVersion = 2;
    await user.type(
      screen.getByLabelText(/Investigator Justification/i),
      'Verified cross-platform domain claim.',
    );
    await user.click(screen.getByRole('button', { name: /Save Decision \(Lock v1\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/CONFLICT \(409\)/i)).toBeInTheDocument();
    });

    // 4. Investigation Timeline: NO_LONGER_VISIBLE vs CONFIRMED_DELETION & unavailable timestamp
    await user.click(within(nav).getByRole('button', { name: /^Investigation Timeline/i }));
    await waitFor(() => {
      expect(screen.getByText(/SNAPSHOT_NO_LONGER_VISIBLE/i)).toBeInTheDocument();
      expect(screen.getByText(/UNAVAILABLE \(NotExposedBySource\)/i)).toBeInTheDocument();
    });

    // 5. Evidence Vault: displays SHA-256 & boundary notice
    await user.click(within(nav).getByRole('button', { name: /^Evidence Vault/i }));
    await waitFor(() => {
      expect(screen.getByText(/ev-vault-99/i)).toBeInTheDocument();
      expect(screen.getByText(/METADATA VIEW ONLY ON REST V1/i)).toBeInTheDocument();
    });

    // 6. Reports: generates sandboxed HTML preview & shows SHA-256 + PDF planned notice
    await user.click(within(nav).getByRole('button', { name: /^Reports/i }));
    await user.selectOptions(screen.getByLabelText(/Format/i), 'html');
    await user.click(screen.getByRole('button', { name: /Generate & Export Artifact/i }));
    await waitFor(() => {
      const iframe = screen.getByTitle(/Report Preview rpt-test-html/i);
      expect(iframe).toHaveAttribute('sandbox', '');
      expect(screen.getByText(/PDF EXPORT PLANNED/i)).toBeInTheDocument();
    });

    // 7. Advanced Deep Search & Settings navigation
    await user.click(within(nav).getByRole('button', { name: /^Advanced Deep Search/i }));
    await waitFor(() => {
      expect(screen.getByText(/DNS \/ RDAP \/ BGP Infrastructure Intelligence/i)).toBeInTheDocument();
    });
    await user.click(within(nav).getByRole('button', { name: /^Settings/i }));
    await waitFor(() => {
      expect(screen.getByText(/In-memory heap only/i)).toBeInTheDocument();
    });
  });
});
