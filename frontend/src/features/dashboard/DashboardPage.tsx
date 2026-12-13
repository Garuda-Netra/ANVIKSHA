import { useCallback, useEffect, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  CapabilityBoundaryNotice,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import {
  ConnectorStatusBadge,
  FindingStatusBadge,
} from '../../design-system/EpistemicBadges';
import { ManuscriptButton } from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  DeepConnectorCapabilitiesDto,
  FindingResponseDto,
  HealthResponseDto,
  InvestigationResponseDto,
  UnifiedTimelineResponseDto,
} from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { formatRoleLabel, roleHasPermission } from '../../types/rbac';
import { formatUtcDate } from '../shared/validation';

export function DashboardPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { cases, activeCase } = useActiveCase();

  const [health, setHealth] = useState<HealthResponseDto | null>(null);
  const [connectors, setConnectors] = useState<DeepConnectorCapabilitiesDto[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationResponseDto[]>([]);
  const [findings, setFindings] = useState<FindingResponseDto[]>([]);
  const [timeline, setTimeline] = useState<UnifiedTimelineResponseDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ message: string; code?: string; requestId?: string | null } | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthRes, capRes] = await Promise.all([
        api.health().catch((e) => {
          if (e instanceof ApiClientError && e.status === 503) {
            return {
              data: {
                status: 'degraded',
                service: 'anviksha-api',
                version: 'unknown',
                database_status: 'unavailable',
              } satisfies HealthResponseDto,
              requestId: e.requestId,
              status: 503,
            };
          }
          throw e;
        }),
        api.getDeepCapabilities(),
      ]);

      setHealth(healthRes.data);
      setConnectors(capRes.data);

      if (activeCase) {
        const [invRes, findRes, tlRes] = await Promise.all([
          api.listInvestigations(activeCase.id),
          api.listFindings(activeCase.id),
          api.getTimeline(activeCase.id).catch(() => null),
        ]);
        setInvestigations(invRes.data);
        setFindings(findRes.data);
        setTimeline(tlRes ? tlRes.data : null);
      } else {
        setInvestigations([]);
        setFindings([]);
        setTimeline(null);
      }
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError({
          message: err.message,
          code: err.errorCode,
          requestId: err.requestId,
        });
      } else {
        setError({ message: 'Unable to load dashboard metrics from ANVIKSHA API.' });
      }
    } finally {
      setLoading(false);
    }
  }, [activeCase, api]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const canInvestigate = roleHasPermission(auth.session?.role, 'INVESTIGATION_MANAGE');

  const statusCounts = findings.reduce<Record<string, number>>((acc, item) => {
    acc[item.status] = (acc[item.status] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div>
      <PageHeader
        sanskritLabel="अन्वीक्षा · Operational Overview"
        title="Investigation Workspace Dashboard"
        subtitle="Real-time view of authenticated session authority, API & database health, authorized case scope, and connector readiness. No synthetic counts are generated."
        actions={
          <ManuscriptButton variant="secondary" onClick={() => void loadDashboard()}>
            Refresh Telemetry
          </ManuscriptButton>
        }
      />

      {error ? (
        <div className="mb-5">
          <ErrorAlert
            message={error.message}
            code={error.code}
            requestId={error.requestId}
            onRetry={() => void loadDashboard()}
          />
        </div>
      ) : null}

      {loading ? <LoadingState label="Synchronizing live backend status and case telemetry..." /> : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <ManuscriptCard
          title="Backend Health"
          badge={
            <ManuscriptSeal
              label={health?.status ?? 'UNKNOWN'}
              tone={health?.status === 'healthy' ? 'verified' : 'restricted'}
            />
          }
        >
          <p className="text-xs text-[#5C4838]">Database backend status</p>
          <p className="font-forensic-mono mt-1 text-lg font-semibold text-[#231914]">
            {health?.database_status ?? 'Unavailable'}
          </p>
          <p className="mt-2 text-xs text-[#5C4838]">
            Service: <span className="font-forensic-mono">{health?.service ?? 'anviksha-api'}</span>
            {health?.version ? ` v${health.version}` : ''}
          </p>
        </ManuscriptCard>

        <ManuscriptCard
          title="Authenticated Investigator"
          badge={
            <ManuscriptSeal
              label={auth.session ? formatRoleLabel(auth.session.role) : 'UNAUTHENTICATED'}
              tone="gold"
            />
          }
        >
          <p className="text-xs text-[#5C4838]">Principal</p>
          <p className="mt-1 truncate text-lg font-semibold text-[#231914]">
            {auth.session?.username ?? '—'}
          </p>
          <p className="font-forensic-mono mt-2 truncate text-xs text-[#5C4838]">
            {auth.session?.investigator_id ?? '—'}
          </p>
        </ManuscriptCard>

        <ManuscriptCard
          title="Authorized Cases"
          badge={<ManuscriptSeal label={`${cases.length} LOADED`} tone="neutral" />}
        >
          <p className="text-xs text-[#5C4838]">Selected active boundary</p>
          <p className="mt-1 truncate text-base font-semibold text-[#231914]">
            {activeCase ? `${activeCase.case_code} — ${activeCase.title}` : 'None selected'}
          </p>
          <div className="mt-2">
            <ManuscriptButton
              size="sm"
              variant="secondary"
              onClick={() => onNavigate('cases')}
            >
              {activeCase ? 'Switch / Inspect Cases' : 'Select Active Case'}
            </ManuscriptButton>
          </div>
        </ManuscriptCard>

        <ManuscriptCard
          title="Active Case Telemetry"
          badge={
            <ManuscriptSeal
              label={activeCase ? `${findings.length} FINDINGS` : 'NO CASE'}
              tone={activeCase ? 'gold' : 'unavailable'}
            />
          }
        >
          {activeCase ? (
            <>
              <p className="text-xs text-[#5C4838]">
                Investigations recorded:{' '}
                <strong className="text-[#231914]">{investigations.length}</strong>
              </p>
              <p className="mt-1 text-xs text-[#5C4838]">
                Timeline events:{' '}
                <strong className="text-[#231914]">
                  {timeline ? timeline.events.length : 'Unavailable'}
                </strong>
              </p>
              <p className="mt-1 text-xs text-[#5C4838]">
                Unavailable source timestamps:{' '}
                <strong className="text-[#231914]">
                  {timeline ? timeline.unavailable_timestamp_count : 0}
                </strong>
              </p>
            </>
          ) : (
            <p className="text-xs leading-relaxed text-[#5C4838]">
              Select an active case in the header bar or Cases view to load findings, timeline, and relationship metrics.
            </p>
          )}
        </ManuscriptCard>
      </div>

      <div className="mt-6 grid gap-5 lg:grid-cols-2">
        <ManuscriptCard
          title="Quick Investigator Actions"
          subtitle="Workflows enforce backend PolicyEngine RBAC and case membership boundaries"
        >
          <div className="grid gap-2.5 sm:grid-cols-2">
            <ManuscriptButton
              disabled={!activeCase || !canInvestigate}
              onClick={() => onNavigate('normal-search')}
            >
              Run Normal Search
            </ManuscriptButton>
            <ManuscriptButton
              disabled={!activeCase || !canInvestigate}
              onClick={() => onNavigate('deep-search')}
            >
              Run Deep Search
            </ManuscriptButton>
            <ManuscriptButton
              disabled={!activeCase || !canInvestigate}
              variant="secondary"
              onClick={() => onNavigate('advanced-search')}
            >
              Advanced Search & Correlation
            </ManuscriptButton>
            <ManuscriptButton
              disabled={!activeCase}
              variant="secondary"
              onClick={() => onNavigate('intel-graph')}
            >
              Inspect Intelligence Graph
            </ManuscriptButton>
          </div>
          {!canInvestigate ? (
            <p className="mt-3 text-xs text-[#8B261D]">
              Read-only role ({auth.session?.role}): investigation dispatch and case creation are disabled by PolicyEngine. Viewing findings, graph, timeline, and cached reports remains permitted within authorized cases.
            </p>
          ) : null}
        </ManuscriptCard>

        <ManuscriptCard
          title="Connector Capability Matrix"
          subtitle="Live provider registration reported by /api/v1/deep-investigations/capabilities"
        >
          {connectors.length === 0 ? (
            <p className="text-xs text-[#5C4838]">
              No Deep Search providers reported or capabilities endpoint pending.
            </p>
          ) : (
            <ul className="space-y-2.5">
              {connectors.map((conn) => (
                <li
                  key={conn.connector_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#C2AC84]/70 bg-[#FFFDF8] px-3 py-2"
                >
                  <div>
                    <p className="text-sm font-medium text-[#231914]">
                      {conn.connector_name}
                    </p>
                    <p className="font-forensic-mono text-xs text-[#5C4838]">
                      {conn.connector_id} · {conn.diagnostics?.api_reachability ?? 'not queried'}
                    </p>
                  </div>
                  <ConnectorStatusBadge status={conn.status} />
                </li>
              ))}
            </ul>
          )}
        </ManuscriptCard>
      </div>

      {activeCase && findings.length > 0 ? (
        <ManuscriptCard
          className="mt-6"
          title={`Finding Epistemic Breakdown — ${activeCase.case_code}`}
          subtitle="Latest recorded statuses in active case"
        >
          <div className="flex flex-wrap gap-3">
            {(['VERIFIED', 'OBSERVED', 'NOT_FOUND', 'RESTRICTED', 'UNAVAILABLE'] as const).map(
              (st) => (
                <div
                  key={st}
                  className="flex items-center gap-2 rounded border border-[#C2AC84] bg-[#FFFDF8] px-3 py-2"
                >
                  <FindingStatusBadge status={st} />
                  <span className="font-forensic-mono text-sm font-semibold text-[#231914]">
                    {statusCounts[st] ?? 0}
                  </span>
                </div>
              ),
            )}
          </div>
          {investigations[0] ? (
            <p className="mt-3 text-xs text-[#5C4838]">
              Most recent job: <span className="font-forensic-mono">{investigations[0].investigation_id}</span> ({investigations[0].mode}, {investigations[0].status}) at {formatUtcDate(investigations[0].created_at)}
            </p>
          ) : null}
        </ManuscriptCard>
      ) : null}

      <div className="mt-6">
        <CapabilityBoundaryNotice
          title="Server Audit Trail & Admin Provisioning Scope"
          summary="ANVIKSHA persists immutable audit records in SQLite/PostgreSQL for authentication, case grants, investigations, and relationship reviews. A dedicated HTTP /api/v1/audit query endpoint and web user-provisioning UI are not exposed on REST API v1 and remain managed on the backend CLI/database layer."
          statusLabel="SERVER-SIDE AUDIT PERSISTENCE"
        />
      </div>
    </div>
  );
}
