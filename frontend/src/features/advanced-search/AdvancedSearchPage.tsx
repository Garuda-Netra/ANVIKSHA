import { useRef, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  CapabilityBoundaryNotice,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import { CorrelationBadge } from '../../design-system/EpistemicBadges';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  AdvancedInputKind,
  IntelQueryKind,
  IntelQueryResponseDto,
  InvestigationExecutionResponseDto,
  RunCorrelationResponseDto,
} from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { roleHasPermission } from '../../types/rbac';
import { FindingsTable } from '../shared/FindingsTable';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import {
  formatUtcDate,
  generateSafeId,
  validateDomainIdentifier,
  validateSearchInput,
} from '../shared/validation';

const ADVANCED_INPUT_KINDS: { value: AdvancedInputKind; label: string; hint: string }[] = [
  { value: 'cve_id', label: 'CVE Identifier (NVD)', hint: 'Active via nvd-cve connector (e.g., CVE-2024-3094)' },
  { value: 'username', label: 'Cross-Platform Username', hint: 'Runs compatible connectors (e.g., github-public)' },
  { value: 'domain', label: 'Domain Name', hint: 'Requires registered DNS/RDAP connector (UNAVAILABLE if unregistered)' },
  { value: 'ip_address', label: 'IPv4 / IPv6 Address', hint: 'Requires registered infrastructure connector (UNAVAILABLE if unregistered)' },
  { value: 'email', label: 'Email Address', hint: 'Evaluated against compatible connectors only' },
  { value: 'profile_url', label: 'Profile URL', hint: 'Evaluated against compatible connectors' },
];

export function AdvancedSearchPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { activeCase } = useActiveCase();
  const canManage = roleHasPermission(auth.session?.role, 'INVESTIGATION_MANAGE');

  const [inputKind, setInputKind] = useState<AdvancedInputKind>('cve_id');
  const [inputValue, setInputValue] = useState('');
  const [investigationId, setInvestigationId] = useState(() =>
    generateSafeId('inv-adv'),
  );
  const [validationError, setValidationError] = useState<string | null>(null);
  const [runningSearch, setRunningSearch] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [searchResult, setSearchResult] =
    useState<InvestigationExecutionResponseDto | null>(null);

  const [correlating, setCorrelating] = useState(false);
  const [corrSummary, setCorrSummary] =
    useState<RunCorrelationResponseDto | null>(null);
  const [corrError, setCorrError] = useState<string | null>(null);

  const [queryKind, setQueryKind] = useState<IntelQueryKind>('multi_source_entities');
  const [queryUsername, setQueryUsername] = useState('');
  const [queryResult, setQueryResult] = useState<IntelQueryResponseDto | null>(null);
  const [queryLoading, setQueryLoading] = useState(false);

  const abortRef = useRef<AbortController | null>(null);

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="उच्च गहन अन्वेषण · Option 3"
          title="Advanced Deep Search"
          subtitle="Cross-platform entity correlation, CVE intelligence, and evidence-backed analysis."
        />
        <RequireActiveCase
          featureName="Advanced Deep Search"
          onNavigate={onNavigate}
        />
      </div>
    );
  }

  const handleRunAdvancedSearch = async () => {
    setValidationError(null);
    setSearchError(null);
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

    setRunningSearch(true);
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await api.startInvestigation(
        activeCase.id,
        {
          investigation_id: investigationId.trim(),
          mode: 'advanced_deep_search',
          input_kind: inputKind,
          input_value: inputValue.trim(),
        },
        { signal: controller.signal },
      );
      setSearchResult(res.data);
      setInvestigationId(generateSafeId('inv-adv'));
    } catch (err) {
      setSearchError(
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Advanced investigation dispatch failed.',
      );
    } finally {
      setRunningSearch(false);
    }
  };

  const handleCorrelate = async () => {
    setCorrelating(true);
    setCorrError(null);
    try {
      const res = await api.correlateCaseIntel(activeCase.id);
      setCorrSummary(res.data);
    } catch (err) {
      setCorrError(
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Correlation run failed.',
      );
    } finally {
      setCorrelating(false);
    }
  };

  const handleIntelQuery = async () => {
    setQueryLoading(true);
    setCorrError(null);
    try {
      const res = await api.queryIntel(activeCase.id, {
        kind: queryKind,
        username: queryKind === 'profiles_by_username' ? queryUsername.trim() : undefined,
        min_sources: queryKind === 'multi_source_entities' ? 2 : undefined,
        limit: 50,
      });
      setQueryResult(res.data);
    } catch (err) {
      setCorrError(
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Cross-platform intel query failed.',
      );
    } finally {
      setQueryLoading(false);
    }
  };

  const activeHint =
    ADVANCED_INPUT_KINDS.find((k) => k.value === inputKind)?.hint ?? '';

  return (
    <div className="space-y-6">
      <PageHeader
        sanskritLabel="उच्च गहन अन्वेषण · Option 3"
        title="Advanced Deep Search & Cross-Platform Intelligence"
        subtitle={`Case ${activeCase.case_code}: CVE lookup, conservative cross-platform correlation, conflict detection, and multi-source entity queries. Heuristic correlation never auto-merges people.`}
      />

      <ManuscriptCard
        title="Known CVE & Multi-Connector Intelligence Dispatch"
        badge={<ManuscriptSeal label="MODE: advanced_deep_search" tone="gold" />}
      >
        <div className="grid gap-4 md:grid-cols-3">
          <FormField id="adv-input-kind" label="Intelligence Input Kind" required>
            <ManuscriptSelect
              id="adv-input-kind"
              value={inputKind}
              onChange={(e) => {
                setInputKind(e.target.value as AdvancedInputKind);
                setValidationError(null);
              }}
            >
              {ADVANCED_INPUT_KINDS.map((k) => (
                <option key={k.value} value={k.value}>
                  {k.label}
                </option>
              ))}
            </ManuscriptSelect>
          </FormField>

          <FormField
            id="adv-input-value"
            label="Target Identifier"
            hint={activeHint}
            error={validationError}
            required
          >
            <ManuscriptInput
              id="adv-input-value"
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              placeholder={inputKind === 'cve_id' ? 'CVE-2024-3094' : 'identifier'}
            />
          </FormField>

          <FormField id="adv-inv-id" label="Investigation ID" required>
            <ManuscriptInput
              id="adv-inv-id"
              value={investigationId}
              onChange={(e) => setInvestigationId(e.target.value)}
            />
          </FormField>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          {!runningSearch ? (
            <ManuscriptButton
              disabled={!canManage}
              onClick={() => void handleRunAdvancedSearch()}
            >
              Run Advanced Lookup
            </ManuscriptButton>
          ) : (
            <ManuscriptButton
              variant="danger"
              onClick={() => {
                abortRef.current?.abort();
                setRunningSearch(false);
              }}
            >
              Cancel Lookup
            </ManuscriptButton>
          )}
          <span className="text-xs text-[#5C4838]">
            NVD CVE lookups use the registered official NVD API connector (`nvd-cve`).
          </span>
        </div>

        {runningSearch ? (
          <div className="mt-4">
            <LoadingState label="Querying advanced intelligence providers..." />
          </div>
        ) : null}
        {searchError ? (
          <div className="mt-4">
            <ErrorAlert message={searchError} />
          </div>
        ) : null}
      </ManuscriptCard>

      {searchResult ? <FindingsTable findings={searchResult.findings} /> : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <ManuscriptCard
          title="Cross-Platform Entity Correlation Engine"
          subtitle="Persists case-scoped entities and suggested relationships in SQLite/PostgreSQL; preserves REJECTED human decisions"
        >
          <p className="text-xs leading-relaxed text-[#5C4838]">
            Runs conservative matching over all findings captured inside case{' '}
            <span className="font-forensic-mono">{activeCase.case_code}</span>. Matching usernames or avatars alone produce{' '}
            <span className="font-forensic-mono">WEAK_INDICATOR</span>; <span className="font-forensic-mono">STRONG_EVIDENCE</span> requires 2+ independent non-conflicting sources.
          </p>

          <div className="mt-4 flex flex-wrap gap-2">
            <ManuscriptButton
              disabled={!canManage || correlating}
              onClick={() => void handleCorrelate()}
            >
              {correlating ? 'Running Correlation...' : 'Run Case Correlation'}
            </ManuscriptButton>
            <ManuscriptButton
              variant="secondary"
              onClick={() => onNavigate('intel-graph')}
            >
              Open Intelligence Graph & Review
            </ManuscriptButton>
          </div>

          {corrSummary ? (
            <dl className="mt-4 grid grid-cols-2 gap-2 rounded border border-[#C2AC84] bg-[#FFFDF8] p-3 text-xs sm:grid-cols-3">
              <div>
                <dt className="text-[#5C4838]">Entities Persisted</dt>
                <dd className="font-forensic-mono font-semibold">{corrSummary.entities_persisted}</dd>
              </div>
              <div>
                <dt className="text-[#5C4838]">Relationships</dt>
                <dd className="font-forensic-mono font-semibold">{corrSummary.relationships_persisted}</dd>
              </div>
              <div>
                <dt className="text-[#5C4838]">Rejected Preserved</dt>
                <dd className="font-forensic-mono font-semibold">{corrSummary.rejected_preserved_count}</dd>
              </div>
              <div>
                <dt className="text-[#5C4838]">Conflicts Flagged</dt>
                <dd className="font-forensic-mono font-semibold">{corrSummary.conflict_count}</dd>
              </div>
              <div>
                <dt className="text-[#5C4838]">Timeline Events</dt>
                <dd className="font-forensic-mono font-semibold">{corrSummary.timeline_event_count}</dd>
              </div>
              <div>
                <dt className="text-[#5C4838]">Assessed At</dt>
                <dd className="font-forensic-mono text-[11px]">{formatUtcDate(corrSummary.assessed_at)}</dd>
              </div>
            </dl>
          ) : null}
        </ManuscriptCard>

        <ManuscriptCard
          title="Cross-Platform Intelligence Query"
          subtitle="Query persisted entities, unresolved conflicts, or cross-platform usernames"
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField id="intel-q-kind" label="Query Type">
              <ManuscriptSelect
                id="intel-q-kind"
                value={queryKind}
                onChange={(e) => setQueryKind(e.target.value as IntelQueryKind)}
              >
                <option value="multi_source_entities">Multi-Source Entities (&gt;= 2)</option>
                <option value="conflicting_evidence">Conflicting Evidence</option>
                <option value="profiles_by_username">Profiles by Username</option>
                <option value="activity_timeline">Activity Timeline Slice</option>
              </ManuscriptSelect>
            </FormField>

            {queryKind === 'profiles_by_username' ? (
              <FormField id="intel-q-user" label="Username">
                <ManuscriptInput
                  id="intel-q-user"
                  value={queryUsername}
                  onChange={(e) => setQueryUsername(e.target.value)}
                  placeholder="handle"
                />
              </FormField>
            ) : null}
          </div>

          <div className="mt-4">
            <ManuscriptButton
              variant="secondary"
              disabled={queryLoading}
              onClick={() => void handleIntelQuery()}
            >
              {queryLoading ? 'Querying Graph...' : 'Run Intelligence Query'}
            </ManuscriptButton>
          </div>

          {queryResult ? (
            <div className="mt-4 space-y-2 border-t border-[#C2AC84]/60 pt-3 text-xs">
              <p className="font-semibold text-[#231914]">
                {queryResult.query_label}: {queryResult.entities.length} entities ·{' '}
                {queryResult.relationships.length} relationships
              </p>
              {queryResult.relationships.slice(0, 5).map((rel) => (
                <div
                  key={rel.relationship_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#C2AC84]/60 bg-[#FFFDF8] p-2"
                >
                  <span className="font-forensic-mono text-[#231914]">
                    {rel.relationship_type} ({rel.source_platforms.join(', ')})
                  </span>
                  <CorrelationBadge
                    classification={rel.classification}
                    score={rel.score}
                  />
                </div>
              ))}
            </div>
          ) : null}
        </ManuscriptCard>
      </div>

      {corrError ? <ErrorAlert message={corrError} /> : null}

      <div className="grid gap-4 md:grid-cols-2">
        <CapabilityBoundaryNotice
          title="DNS / RDAP / BGP Infrastructure Intelligence"
          summary="Domain and IP SearchInput validation and SSRF policy guards are active in the Rust backend, while dedicated live DNS, WHOIS/RDAP, Shodan, and Censys provider implementations are not yet registered in anvikshad."
          statusLabel="PLANNED CONNECTOR"
        />
        <CapabilityBoundaryNotice
          title="Passive Attack-Surface & Misconfiguration Probes"
          summary="ANVIKSHA restricts CVE intelligence strictly to official NVD lookup (`nvd-cve`). Active exploitation or unauthorized scanning is outside ANVIKSHA's legal OSINT boundary; passive external host probes await dedicated safe connector modules."
          statusLabel="NOT IMPLEMENTED"
        />
      </div>
    </div>
  );
}
