import { useEffect, useRef, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import { ConnectorStatusBadge } from '../../design-system/EpistemicBadges';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  DeepCapabilityId,
  DeepConnectorCapabilitiesDto,
  DeepInputKind,
  DeepInvestigationExecutionResponseDto,
} from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { roleHasPermission } from '../../types/rbac';
import { FindingsTable } from '../shared/FindingsTable';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import {
  generateSafeId,
  validateDomainIdentifier,
  validateSearchInput,
} from '../shared/validation';

const DEEP_CAPABILITIES: { value: DeepCapabilityId; label: string; description: string }[] = [
  {
    value: 'public_post_discovery',
    label: 'Public Post Discovery',
    description: 'Fetch public profile & posts across Bluesky, Mastodon, or Reddit OAuth2.',
  },
  {
    value: 'public_comment_collection',
    label: 'Public Comment Collection',
    description: 'Retrieve public replies/comments bound to a post permalink.',
  },
  {
    value: 'public_engagement_collection',
    label: 'Public Engagement Collection',
    description: 'Aggregate scores/likes/reposts & public actor citations when exposed by official API.',
  },
  {
    value: 'public_media_references',
    label: 'Public Media References',
    description: 'Record public image/video URLs & metadata (downloads stay disabled by OSINT policy).',
  },
  {
    value: 'historical_snapshots',
    label: 'Historical Snapshots',
    description: 'Capture timestamped public snapshot or load vaulted Evidence Import snapshot.',
  },
  {
    value: 'content_revision_comparison',
    label: 'Content Revision Comparison',
    description: 'Compare captured snapshots to detect edited or newly non-visible items.',
  },
];

const DEEP_INPUT_KINDS: { value: DeepInputKind; label: string }[] = [
  { value: 'username', label: 'Username / Handle' },
  { value: 'profile_url', label: 'Profile URL' },
  { value: 'post_url', label: 'Post URL' },
  { value: 'evidence_reference', label: 'Vaulted Evidence Reference ID' },
];

export function DeepSearchPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { activeCase } = useActiveCase();
  const canManage = roleHasPermission(auth.session?.role, 'INVESTIGATION_MANAGE');

  const [capabilities, setCapabilities] = useState<DeepConnectorCapabilitiesDto[]>([]);
  const [selectedConnector, setSelectedConnector] = useState<string>('');
  const [capability, setCapability] = useState<DeepCapabilityId>('public_post_discovery');
  const [inputKind, setInputKind] = useState<DeepInputKind>('username');
  const [inputValue, setInputValue] = useState('');
  const [investigationId, setInvestigationId] = useState(() =>
    generateSafeId('inv-deep'),
  );

  const [validationError, setValidationError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [apiError, setApiError] = useState<{
    message: string;
    code?: string;
    requestId?: string | null;
  } | null>(null);
  const [result, setResult] =
    useState<DeepInvestigationExecutionResponseDto | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let active = true;
    api
      .getDeepCapabilities()
      .then((res) => {
        if (active) setCapabilities(res.data);
      })
      .catch(() => {
        /* Ignored if initial capabilities check fails; surface cleanly during search. */
      });
    return () => {
      active = false;
      abortRef.current?.abort();
    };
  }, [api]);

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="गहन अन्वेषण · Option 2"
          title="Deep Search"
          subtitle="Public posts, comments, aggregate engagement, public media URLs, and historical snapshot inspection."
        />
        <RequireActiveCase featureName="Deep Search" onNavigate={onNavigate} />
      </div>
    );
  }

  const handleRun = async () => {
    setValidationError(null);
    setApiError(null);

    const idErr = validateDomainIdentifier(investigationId, 'Investigation ID');
    if (idErr) {
      setValidationError(idErr);
      return;
    }
    const valErr = validateSearchInput(inputKind, inputValue);
    if (valErr) {
      setValidationError(valErr);
      return;
    }

    setRunning(true);
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await api.startDeepInvestigation(
        activeCase.id,
        {
          investigation_id: investigationId.trim(),
          capability,
          input_kind: inputKind,
          input_value: inputValue.trim(),
          allow_media_download: false,
          allowed_connectors: selectedConnector ? [selectedConnector] : undefined,
        },
        { signal: controller.signal },
      );
      setResult(res.data);
      setInvestigationId(generateSafeId('inv-deep'));
    } catch (err) {
      if (err instanceof ApiClientError) {
        setApiError({
          message: err.message,
          code: err.errorCode,
          requestId: err.requestId,
        });
      } else {
        setApiError({ message: 'Deep Search dispatch failed.' });
      }
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <PageHeader
        sanskritLabel="गहन अन्वेषण · Option 2"
        title="Deep Search"
        subtitle="Inspects public posts, thread comments, aggregate engagement, media links, and snapshots across supported official APIs. Deleted or private items never previously archived cannot be recovered."
      />

      <ManuscriptCard
        title="Supported Deep Search Providers & Live Status"
        subtitle="Capability truth directly from /api/v1/deep-investigations/capabilities"
        className="mb-6"
      >
        {capabilities.length === 0 ? (
          <p className="text-xs text-[#5C4838]">Loading connector capability matrix...</p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {capabilities.map((c) => {
              const supportedCaps = c.capabilities.filter((x) => x.supported);
              return (
                <article
                  key={c.connector_id}
                  className="rounded border border-[#C2AC84] bg-[#FFFDF8] p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h4 className="font-semibold text-[#231914]">{c.connector_name}</h4>
                      <p className="font-forensic-mono text-[11px] text-[#5C4838]">
                        {c.connector_id} · reachability: {c.diagnostics?.api_reachability ?? 'unknown'}
                      </p>
                    </div>
                    <ConnectorStatusBadge status={c.status} />
                  </div>
                  <p className="mt-2 text-xs text-[#5C4838]">
                    {c.diagnostics?.capability_availability_note ??
                      `${supportedCaps.length} deep capability modes declared.`}
                  </p>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {supportedCaps.map((cap) => (
                      <ManuscriptSeal
                        key={cap.capability}
                        label={cap.capability.replaceAll('_', ' ')}
                        tone="neutral"
                      />
                    ))}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </ManuscriptCard>

      <ManuscriptCard
        title="Execute Capability-Checked Deep Search"
        badge={<ManuscriptSeal label={`CASE: ${activeCase.case_code}`} tone="gold" />}
      >
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          <FormField id="deep-capability" label="Capability Mode" required>
            <ManuscriptSelect
              id="deep-capability"
              value={capability}
              onChange={(e) => setCapability(e.target.value as DeepCapabilityId)}
            >
              {DEEP_CAPABILITIES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </ManuscriptSelect>
          </FormField>

          <FormField id="deep-input-kind" label="Target Input Kind" required>
            <ManuscriptSelect
              id="deep-input-kind"
              value={inputKind}
              onChange={(e) => setInputKind(e.target.value as DeepInputKind)}
            >
              {DEEP_INPUT_KINDS.map((k) => (
                <option key={k.value} value={k.value}>
                  {k.label}
                </option>
              ))}
            </ManuscriptSelect>
          </FormField>

          <FormField
            id="deep-connector-select"
            label="Connector Scope"
            hint="Select one provider or leave automatic"
          >
            <ManuscriptSelect
              id="deep-connector-select"
              value={selectedConnector}
              onChange={(e) => setSelectedConnector(e.target.value)}
            >
              <option value="">All compatible providers</option>
              {capabilities.map((c) => (
                <option key={c.connector_id} value={c.connector_id}>
                  {c.connector_id} ({c.status})
                </option>
              ))}
            </ManuscriptSelect>
          </FormField>

          <FormField id="deep-inv-id" label="Investigation ID" required>
            <ManuscriptInput
              id="deep-inv-id"
              value={investigationId}
              onChange={(e) => setInvestigationId(e.target.value)}
            />
          </FormField>
        </div>

        <div className="mt-4">
          <FormField
            id="deep-input-value"
            label="Target Identifier / URL"
            hint={
              DEEP_CAPABILITIES.find((c) => c.value === capability)?.description
            }
            error={validationError}
            required
          >
            <ManuscriptInput
              id="deep-input-value"
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              placeholder={
                inputKind === 'username'
                  ? 'bsky.app or username'
                  : inputKind === 'evidence_reference'
                    ? 'ev-snapshot-001'
                    : 'https://bsky.app/profile/...'
              }
            />
          </FormField>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          {!running ? (
            <ManuscriptButton
              disabled={!canManage}
              onClick={() => void handleRun()}
            >
              Execute Deep Search
            </ManuscriptButton>
          ) : (
            <ManuscriptButton
              variant="danger"
              onClick={() => {
                abortRef.current?.abort();
                setRunning(false);
              }}
            >
              Cancel Deep Search
            </ManuscriptButton>
          )}
          <span className="text-xs text-[#5C4838]">
            Media downloads remain disabled on OSINT API calls; permitted public media URLs are recorded as references only.
          </span>
        </div>
      </ManuscriptCard>

      {running ? (
        <div className="mt-5">
          <LoadingState label="Executing bounded paginated Deep Search..." />
        </div>
      ) : null}

      {apiError ? (
        <div className="mt-5">
          <ErrorAlert
            message={apiError.message}
            code={apiError.code}
            requestId={apiError.requestId}
          />
        </div>
      ) : null}

      {result ? (
        <div className="mt-6 space-y-5">
          {result.partial_collection ? (
            <div
              role="status"
              className="rounded-md border border-[#9E731D] bg-[#F3E5C2]/70 p-4 text-sm text-[#4F3708]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="font-semibold">
                  Partial Collection Notice ({result.investigation.status})
                </h4>
                <ManuscriptSeal label="PARTIAL SNAPSHOT" tone="observed" />
              </div>
              <p className="mt-1 text-xs leading-relaxed">
                Pagination caps, API rate limits, or upstream visibility limits prevented full enumeration. ANVIKSHA never treats a partial feed as a complete history.
              </p>
              {result.incomplete_reasons.length > 0 ? (
                <ul className="mt-2 list-disc pl-5 text-xs">
                  {result.incomplete_reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}

          <FindingsTable
            title={`Deep Search Findings — ${result.capability.replaceAll('_', ' ')}`}
            findings={result.findings}
          />
        </div>
      ) : null}
    </div>
  );
}
