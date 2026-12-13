import { useState, type FormEvent } from 'react';
import { ApiClientError } from '../../api';
import {
  CapabilityBoundaryNotice,
  EmptyState,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type { CaseResponseDto, InvestigationResponseDto } from '../../types/api';
import { roleHasPermission } from '../../types/rbac';
import {
  formatUtcDate,
  generateSafeId,
  validateDomainIdentifier,
} from '../shared/validation';

export function CasesPage() {
  const { auth, api } = useAuthSession();
  const {
    cases,
    activeCaseId,
    loading,
    error: caseListError,
    selectCase,
    reloadCases,
    addOrUpdateCase,
  } = useActiveCase();

  const canCreateCase = roleHasPermission(auth.session?.role, 'CASE_CREATE');

  const [caseIdInput, setCaseIdInput] = useState(() => generateSafeId('case'));
  const [caseCodeInput, setCaseCodeInput] = useState('');
  const [titleInput, setTitleInput] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createSuccess, setCreateSuccess] = useState<string | null>(null);

  const [inspectedCase, setInspectedCase] = useState<CaseResponseDto | null>(null);
  const [inspectedInvestigations, setInspectedInvestigations] = useState<
    InvestigationResponseDto[]
  >([]);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setCreateSuccess(null);

    const idErr = validateDomainIdentifier(caseIdInput, 'Case ID');
    if (idErr) {
      setCreateError(idErr);
      return;
    }
    if (!caseCodeInput.trim() || caseCodeInput.trim().length > 64) {
      setCreateError('Case code is required (1..=64 characters).');
      return;
    }
    if (!titleInput.trim() || titleInput.trim().length > 200) {
      setCreateError('Case title is required (1..=200 characters).');
      return;
    }

    setCreating(true);
    try {
      const res = await api.createCase({
        id: caseIdInput.trim(),
        case_code: caseCodeInput.trim(),
        title: titleInput.trim(),
      });
      addOrUpdateCase(res.data, true);
      setCreateSuccess(
        `Created and selected case ${res.data.case_code} (${res.data.id}).`,
      );
      setCaseIdInput(generateSafeId('case'));
      setCaseCodeInput('');
      setTitleInput('');
    } catch (err) {
      if (err instanceof ApiClientError) {
        setCreateError(`${err.errorCode}: ${err.message}`);
      } else {
        setCreateError('Unable to create case.');
      }
    } finally {
      setCreating(false);
    }
  };

  const inspectCase = async (caseId: string) => {
    setInspectLoading(true);
    setInspectError(null);
    try {
      const [caseRes, invRes] = await Promise.all([
        api.getCase(caseId),
        api.listInvestigations(caseId),
      ]);
      setInspectedCase(caseRes.data);
      setInspectedInvestigations(invRes.data);
      selectCase(caseId);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setInspectError(`${err.errorCode}: ${err.message}`);
      } else {
        setInspectError('Failed to retrieve case detail.');
      }
    } finally {
      setInspectLoading(false);
    }
  };

  return (
    <div>
      <PageHeader
        sanskritLabel="प्रकरण प्रबन्धन · Case Boundaries"
        title="Authorized Investigation Cases"
        subtitle="ANVIKSHA isolates every investigation, finding, graph entity, and evidence artifact inside an explicit case boundary authorized in PostgreSQL/SQLite."
        actions={
          <ManuscriptButton variant="secondary" onClick={() => void reloadCases()}>
            Reload Accessible Cases
          </ManuscriptButton>
        }
      />

      {caseListError ? (
        <div className="mb-4">
          <ErrorAlert message={caseListError} onRetry={() => void reloadCases()} />
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          {loading ? (
            <LoadingState label="Loading authorized cases..." />
          ) : cases.length === 0 ? (
            <EmptyState
              title="No Authorized Cases Accessible"
              description="Either no cases exist yet or your authenticated investigator account has not been granted membership in an existing case."
            />
          ) : (
            <ManuscriptCard
              title={`Authorized Case Ledger (${cases.length})`}
              subtitle="Select an active case to scope Search, Graph, Timeline, Evidence, and Report panels"
            >
              <div className="space-y-3">
                {cases.map((c) => {
                  const isActive = c.id === activeCaseId;
                  return (
                    <article
                      key={c.id}
                      className={`rounded border p-4 transition-colors ${
                        isActive
                          ? 'border-[#8C6239] bg-[#F3E5C2]/45'
                          : 'border-[#C2AC84] bg-[#FFFDF8]'
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-forensic-mono text-xs font-semibold text-[#8C6239]">
                              {c.case_code}
                            </span>
                            <ManuscriptSeal label={c.status} tone="neutral" />
                            {isActive ? (
                              <ManuscriptSeal label="ACTIVE CASE" tone="verified" />
                            ) : null}
                          </div>
                          <h4 className="mt-1 font-semibold text-[#231914]">
                            {c.title}
                          </h4>
                          <p className="font-forensic-mono mt-1 text-xs text-[#5C4838]">
                            ID: {c.id} · Lead: {c.lead_investigator_id} · Created:{' '}
                            {formatUtcDate(c.created_at)}
                          </p>
                        </div>

                        <div className="flex flex-wrap gap-2">
                          <ManuscriptButton
                            size="sm"
                            variant={isActive ? 'primary' : 'secondary'}
                            onClick={() => selectCase(c.id)}
                          >
                            {isActive ? 'Selected' : 'Set Active'}
                          </ManuscriptButton>
                          <ManuscriptButton
                            size="sm"
                            variant="ghost"
                            onClick={() => void inspectCase(c.id)}
                          >
                            Inspect Details
                          </ManuscriptButton>
                        </div>
                      </div>
                    </article>
                  );
                })}
              </div>
            </ManuscriptCard>
          )}

          {inspectLoading ? <LoadingState label="Loading case investigations..." /> : null}
          {inspectError ? <ErrorAlert message={inspectError} /> : null}

          {inspectedCase ? (
            <ManuscriptCard
              title={`Case Record — ${inspectedCase.case_code}`}
              badge={<ManuscriptSeal label={inspectedCase.status} tone="gold" />}
            >
              <dl className="grid gap-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="font-semibold text-[#5C4838] uppercase">Case ID</dt>
                  <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                    {inspectedCase.id}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-[#5C4838] uppercase">Lead Investigator</dt>
                  <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                    {inspectedCase.lead_investigator_id}
                  </dd>
                </div>
              </dl>

              <div className="mt-4 border-t border-[#C2AC84]/60 pt-3">
                <h4 className="text-xs font-semibold text-[#5C4838] uppercase">
                  Recorded Investigations ({inspectedInvestigations.length})
                </h4>
                {inspectedInvestigations.length === 0 ? (
                  <p className="mt-1.5 text-xs text-[#5C4838]">
                    No investigations executed under this case yet.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-1.5 text-xs">
                    {inspectedInvestigations.map((inv) => (
                      <li
                        key={inv.investigation_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#C2AC84]/50 bg-[#FFFDF8] px-2.5 py-1.5"
                      >
                        <span className="font-forensic-mono text-[#231914]">
                          {inv.investigation_id} · {inv.mode}
                        </span>
                        <ManuscriptSeal label={inv.status} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </ManuscriptCard>
          ) : null}
        </div>

        <div className="space-y-4">
          <ManuscriptCard
            title="Create New Case"
            subtitle="Requires ADMIN or LEAD_INVESTIGATOR role"
          >
            {canCreateCase ? (
              <form onSubmit={(e) => void handleCreate(e)} className="space-y-3">
                <FormField
                  id="new-case-id"
                  label="Case ID"
                  hint="Valid characters: A-Z, 0-9, -, _, ., :"
                  required
                >
                  <ManuscriptInput
                    id="new-case-id"
                    value={caseIdInput}
                    onChange={(e) => setCaseIdInput(e.target.value)}
                    placeholder="case-2026-001"
                  />
                </FormField>

                <FormField id="new-case-code" label="Case Code" required>
                  <ManuscriptInput
                    id="new-case-code"
                    value={caseCodeInput}
                    onChange={(e) => setCaseCodeInput(e.target.value)}
                    placeholder="ANV-2026-001"
                  />
                </FormField>

                <FormField id="new-case-title" label="Case Title" required>
                  <ManuscriptInput
                    id="new-case-title"
                    value={titleInput}
                    onChange={(e) => setTitleInput(e.target.value)}
                    placeholder="Public Handle Attribution Review"
                  />
                </FormField>

                {createError ? <ErrorAlert message={createError} /> : null}
                {createSuccess ? (
                  <p className="rounded border border-[#265C4B]/45 bg-[#265C4B]/10 p-2.5 text-xs text-[#1B4538]">
                    {createSuccess}
                  </p>
                ) : null}

                <ManuscriptButton
                  type="submit"
                  className="w-full"
                  disabled={creating}
                >
                  {creating ? 'Creating Case...' : 'Create Authorized Case'}
                </ManuscriptButton>
              </form>
            ) : (
              <p className="text-xs leading-relaxed text-[#5C4838]">
                Your current role (<strong>{auth.session?.role ?? 'UNKNOWN'}</strong>) does not hold <span className="font-forensic-mono">CASE_CREATE</span> permission. Contact a Lead Investigator or Administrator to provision a new case.
              </p>
            )}
          </ManuscriptCard>

          <CapabilityBoundaryNotice
            title="Case Assignment & Lifecycle Mutations"
            summary="Case closure, membership assignment, and investigator provisioning happen via backend policy-audited storage/CLI utilities; PATCH /cases/{id} and membership routes are not exposed on HTTP API v1."
            statusLabel="BACKEND ADMIN ONLY"
          />
        </div>
      </div>
    </div>
  );
}
