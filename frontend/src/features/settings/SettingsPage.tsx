import { useCallback, useEffect, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  CapabilityBoundaryNotice,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import { ConnectorStatusBadge } from '../../design-system/EpistemicBadges';
import { ManuscriptButton } from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useAuthSession } from '../../hooks';
import type {
  DeepConnectorCapabilitiesDto,
  HealthResponseDto,
} from '../../types/api';
import { formatRoleLabel } from '../../types/rbac';
import { formatUtcDate } from '../shared/validation';

export function SettingsPage() {
  const { config, auth, api, refreshSession, logout } = useAuthSession();

  const [health, setHealth] = useState<HealthResponseDto | null>(null);
  const [connectors, setConnectors] = useState<DeepConnectorCapabilitiesDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSettingsStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [hRes, capRes] = await Promise.all([
        api.health().catch((e) => {
          if (e instanceof ApiClientError && e.status === 503) {
            return {
              data: {
                status: 'degraded',
                service: 'anviksha-api',
                version: 'unknown',
                database_status: 'unavailable',
              } satisfies HealthResponseDto,
            };
          }
          throw e;
        }),
        api.getDeepCapabilities(),
      ]);
      setHealth(hRes.data);
      setConnectors(capRes.data);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to load runtime diagnostics.',
      );
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void loadSettingsStatus();
  }, [loadSettingsStatus]);

  return (
    <div className="space-y-6">
      <PageHeader
        sanskritLabel="विन्यास एवं स्थिति · Option 4"
        title="System Settings & Diagnostics"
        subtitle="Inspects live backend health, connector statuses, OIDC session state, and runtime boundaries. API secrets, passwords, and bearer tokens are strictly redacted or omitted."
        actions={
          <ManuscriptButton
            variant="secondary"
            onClick={() => void loadSettingsStatus()}
          >
            Re-check Health & Connectors
          </ManuscriptButton>
        }
      />

      {error ? <ErrorAlert message={error} /> : null}
      {loading ? <LoadingState label="Checking server health and connector diagnostics..." /> : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <ManuscriptCard
          title="Authenticated Investigator Session"
          badge={
            <ManuscriptSeal
              label={auth.session ? formatRoleLabel(auth.session.role) : 'UNAUTHENTICATED'}
              tone="gold"
            />
          }
        >
          <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Investigator ID</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {auth.session?.investigator_id ?? '—'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Username</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {auth.session?.username ?? '—'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Session Mode</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {auth.mode ?? 'None'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Token Storage</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#265C4B]">
                In-memory heap only (0 storage keys)
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Observed Token Expiry</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {auth.expiresAtMs
                  ? formatUtcDate(new Date(auth.expiresAtMs).toISOString())
                  : 'Verified per request by server JWKS'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Authorized Cases</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {auth.session?.authorized_case_ids.length ?? 0} case(s)
              </dd>
            </div>
          </dl>

          <div className="mt-4 flex flex-wrap gap-2">
            <ManuscriptButton
              size="sm"
              variant="secondary"
              onClick={() => void refreshSession()}
            >
              Re-verify Session
            </ManuscriptButton>
            <ManuscriptButton size="sm" variant="danger" onClick={() => logout()}>
              Clear Local Session
            </ManuscriptButton>
          </div>
          <p className="mt-2 text-[11px] text-[#5C4838]">
            Clearing local session wipes the in-memory bearer token cleanly. Because `anvikshad` validates stateless JWT expiration, upstream IdP session revocation is not performed unless the IdP provides end-session support.
          </p>
        </ManuscriptCard>

        <ManuscriptCard
          title="Backend & Frontend Runtime Configuration"
          badge={
            <ManuscriptSeal
              label={health?.status ?? 'UNKNOWN'}
              tone={health?.status === 'healthy' ? 'verified' : 'restricted'}
            />
          }
        >
          <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">API Service</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {health ? `${health.service} v${health.version}` : 'Unavailable'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Database Status</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {health?.database_status ?? 'Unavailable'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">API Transport Base</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {config.apiBaseUrl || 'Same-Origin Proxy (/api/v1/*)'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Request Timeout / Max Body</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                {Math.round(config.requestTimeoutMs / 1000)}s /{' '}
                {Math.round(config.maxResponseBytes / (1024 * 1024))} MiB
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">OIDC PKCE Issuer</dt>
              <dd className="font-forensic-mono mt-0.5 truncate text-[#231914]">
                {config.oidc ? config.oidc.issuerUrl : 'Not configured on build'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-[#5C4838] uppercase">Secrets / Keys Shown</dt>
              <dd className="font-forensic-mono mt-0.5 text-[#265C4B]">
                REDACTED (Never sent to browser)
              </dd>
            </div>
          </dl>
        </ManuscriptCard>
      </div>

      <ManuscriptCard
        title="Connector Telemetry & Diagnostic Counters"
        subtitle="Non-secret operational telemetry from GET /api/v1/deep-investigations/capabilities"
      >
        {connectors.length === 0 ? (
          <p className="text-xs text-[#5C4838]">No connector telemetry reported.</p>
        ) : (
          <div className="space-y-3">
            {connectors.map((c) => (
              <div
                key={c.connector_id}
                className="rounded border border-[#C2AC84] bg-[#FFFDF8] p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-semibold text-sm text-[#231914]">
                      {c.connector_name}
                    </span>{' '}
                    <span className="font-forensic-mono text-[#5C4838]">
                      ({c.connector_id} · {c.provider_id})
                    </span>
                  </div>
                  <ConnectorStatusBadge status={c.status} />
                </div>

                {c.diagnostics ? (
                  <dl className="font-forensic-mono mt-2.5 grid grid-cols-2 gap-2 border-t border-[#C2AC84]/50 pt-2 text-[11px] sm:grid-cols-6">
                    <div>
                      <dt className="text-[#5C4838]">Reachability</dt>
                      <dd>{c.diagnostics.api_reachability}</dd>
                    </div>
                    <div>
                      <dt className="text-[#5C4838]">Success</dt>
                      <dd>{c.diagnostics.request_success_total}</dd>
                    </div>
                    <div>
                      <dt className="text-[#5C4838]">Failures</dt>
                      <dd>{c.diagnostics.request_failure_total}</dd>
                    </div>
                    <div>
                      <dt className="text-[#5C4838]">429 Limits</dt>
                      <dd>{c.diagnostics.rate_limit_total}</dd>
                    </div>
                    <div>
                      <dt className="text-[#5C4838]">Timeouts</dt>
                      <dd>{c.diagnostics.timeout_total}</dd>
                    </div>
                    <div>
                      <dt className="text-[#5C4838]">Partial Runs</dt>
                      <dd>{c.diagnostics.partial_collection_total}</dd>
                    </div>
                  </dl>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </ManuscriptCard>

      <CapabilityBoundaryNotice
        title="Backend Configuration Mutation Scope"
        summary="Connector API keys, Mastodon allowlists, Reddit OAuth2 secrets, PostgreSQL/SQLite DSNs, Evidence Vault paths, and outbound proxies are intentionally configured exclusively via ANVIKSHA_* runtime environment variables on the host executing `anvikshad`, never exposed or modified through unauthenticated web requests."
        statusLabel="READ-ONLY DIAGNOSTICS"
      />
    </div>
  );
}
