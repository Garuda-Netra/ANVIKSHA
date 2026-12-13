import { useEffect, useRef, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  DeepConnectorCapabilitiesDto,
  InvestigationExecutionResponseDto,
  NormalInputKind,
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

const NORMAL_INPUT_OPTIONS: { value: NormalInputKind; label: string; example: string }[] = [
  { value: 'username', label: 'Username', example: 'octocat or alice.bsky.social' },
  { value: 'email', label: 'Email Address', example: 'researcher@example.org' },
  { value: 'phone_number', label: 'Phone Number', example: '+1 202 555 0140' },
  { value: 'profile_url', label: 'Profile URL', example: 'https://github.com/octocat' },
  { value: 'post_url', label: 'Post URL', example: 'https://bsky.app/profile/bsky.app/post/...' },
];

export function NormalSearchPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { activeCase } = useActiveCase();
  const canManage = roleHasPermission(auth.session?.role, 'INVESTIGATION_MANAGE');

  const [inputKind, setInputKind] = useState<NormalInputKind>('username');
  const [inputValue, setInputValue] = useState('');
  const [investigationId, setInvestigationId] = useState(() =>
    generateSafeId('inv-normal'),
  );
  const [connectors, setConnectors] = useState<DeepConnectorCapabilitiesDto[]>([]);
  const [selectedConnectors, setSelectedConnectors] = useState<string[]>([]);
  const [awaitingConfirm, setAwaitingConfirm] = useState(false);

  const [running, setRunning] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<{
    message: string;
    code?: string;
    requestId?: string | null;
  } | null>(null);
  const [result, setResult] = useState<InvestigationExecutionResponseDto | null>(
    null,
  );
  const [lastReqId, setLastReqId] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let active = true;
    api
      .getDeepCapabilities()
      .then((res) => {
        if (active) setConnectors(res.data);
      })
      .catch(() => {
        /* Capabilities summary is supplemental here. */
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
          sanskritLabel="सामान्य अन्वेषण · Option 1"
          title="Normal Search"
          subtitle="Basic public entity and profile discovery across registered connectors."
        />
        <RequireActiveCase featureName="Normal Search" onNavigate={onNavigate} />
      </div>
    );
  }

  const toggleConnector = (id: string) => {
    setSelectedConnectors((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handlePrepareConfirm = () => {
    setValidationError(null);
    setApiError(null);
    const idErr = validateDomainIdentifier(investigationId, 'Investigation ID');
    if (idErr) {
      setValidationError(idErr);
      return;
    }
    const inputErr = validateSearchInput(inputKind, inputValue);
    if (inputErr) {
      setValidationError(inputErr);
      return;
    }
    setAwaitingConfirm(true);
  };

  const handleExecute = async () => {
    if (!canManage) return;
    setAwaitingConfirm(false);
    setRunning(true);
    setApiError(null);
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await api.startInvestigation(
        activeCase.id,
        {
          investigation_id: investigationId.trim(),
          mode: 'normal_search',
          input_kind: inputKind,
          input_value: inputValue.trim(),
          allowed_connectors:
            selectedConnectors.length > 0 ? selectedConnectors : undefined,
        },
        { signal: controller.signal },
      );
      setResult(res.data);
      setLastReqId(res.requestId);
      setInvestigationId(generateSafeId('inv-normal'));
    } catch (err) {
      if (err instanceof ApiClientError) {
        setApiError({
          message: err.message,
          code: err.errorCode,
          requestId: err.requestId,
        });
      } else {
        setApiError({ message: 'Investigation execution failed unexpectedly.' });
      }
    } finally {
      setRunning(false);
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    setRunning(false);
  };

  const activeExample =
    NORMAL_INPUT_OPTIONS.find((o) => o.value === inputKind)?.example ?? '';

  return (
    <div>
      <PageHeader
        sanskritLabel="सामान्य अन्वेषण · Option 1"
        title="Normal Search"
        subtitle={`Scoped to active case ${activeCase.case_code}. Executes bounded public discovery across compatible connectors without inventing unavailable profile fields.`}
      />

      <ManuscriptCard
        title="Query Parameters & Confirmation"
        subtitle="Supported inputs match Option 1 CLI rules (username, email, phone_number, profile_url, post_url)"
        badge={<ManuscriptSeal label={`CASE: ${activeCase.case_code}`} tone="gold" />}
      >
        <div className="grid gap-4 md:grid-cols-3">
          <FormField id="normal-input-kind" label="Input Type" required>
            <ManuscriptSelect
              id="normal-input-kind"
              value={inputKind}
              onChange={(e) => {
                setInputKind(e.target.value as NormalInputKind);
                setAwaitingConfirm(false);
                setValidationError(null);
              }}
            >
              {NORMAL_INPUT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </ManuscriptSelect>
          </FormField>

          <FormField
            id="normal-input-value"
            label="Target Value"
            hint={`Example: ${activeExample}`}
            error={validationError}
            required
          >
            <ManuscriptInput
              id="normal-input-value"
              value={inputValue}
              onChange={(e) => {
                setInputValue(e.target.value);
                setAwaitingConfirm(false);
              }}
              placeholder={activeExample}
            />
          </FormField>

          <FormField
            id="normal-inv-id"
            label="Investigation ID"
            hint="Unique case investigation identifier"
            required
          >
            <ManuscriptInput
              id="normal-inv-id"
              value={investigationId}
              onChange={(e) => setInvestigationId(e.target.value)}
            />
          </FormField>
        </div>

        {connectors.length > 0 ? (
          <div className="mt-4 border-t border-[#C2AC84]/60 pt-3">
            <p className="text-xs font-semibold tracking-wide text-[#5C4838] uppercase">
              Optional Connector Allowlist (leave unchecked to run all compatible registered connectors)
            </p>
            <div className="mt-2 flex flex-wrap gap-2">
              {connectors.map((c) => (
                <label
                  key={c.connector_id}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-[#C2AC84] bg-[#FFFDF8] px-2.5 py-1 text-xs text-[#231914]"
                >
                  <input
                    type="checkbox"
                    checked={selectedConnectors.includes(c.connector_id)}
                    onChange={() => toggleConnector(c.connector_id)}
                  />
                  <span className="font-forensic-mono">{c.connector_id}</span>
                  <span className="text-[#5C4838]">({c.status})</span>
                </label>
              ))}
            </div>
          </div>
        ) : null}

        <div className="mt-4 flex flex-wrap items-center gap-3">
          {!running ? (
            <ManuscriptButton
              disabled={!canManage}
              onClick={handlePrepareConfirm}
            >
              Review & Confirm Investigation
            </ManuscriptButton>
          ) : (
            <ManuscriptButton variant="danger" onClick={handleCancel}>
              Cancel In-Flight Request
            </ManuscriptButton>
          )}
          {!canManage ? (
            <span className="text-xs font-medium text-[#8B261D]">
              Permission INVESTIGATION_MANAGE required ({auth.session?.role} is read-only).
            </span>
          ) : null}
        </div>

        {awaitingConfirm ? (
          <div
            role="region"
            aria-label="Pre-flight confirmation"
            className="mt-4 rounded border border-[#8C6239] bg-[#EADEC4]/60 p-4"
          >
            <h4 className="font-semibold text-[#231914]">
              Confirm Normal Search Execution
            </h4>
            <p className="mt-1 text-xs text-[#5C4838]">
              Case: <span className="font-forensic-mono">{activeCase.case_code}</span> · Mode:{' '}
              <span className="font-forensic-mono">normal_search</span> · Input Kind:{' '}
              <span className="font-forensic-mono">{inputKind}</span>
            </p>
            <p className="mt-1 text-xs text-[#5C4838]">
              Target input validated locally (value omitted from confirmation summary to limit visual exposure). Execution records audit events and vaulted evidence inside this case boundary.
            </p>
            <div className="mt-3 flex gap-2">
              <ManuscriptButton onClick={() => void handleExecute()}>
                Confirm & Dispatch
              </ManuscriptButton>
              <ManuscriptButton
                variant="secondary"
                onClick={() => setAwaitingConfirm(false)}
              >
                Edit Query
              </ManuscriptButton>
            </div>
          </div>
        ) : null}
      </ManuscriptCard>

      {running ? (
        <div className="mt-5">
          <LoadingState label="Dispatching investigation engine across authorized connectors..." />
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
          <ManuscriptCard
            title={`Execution Summary — ${result.investigation.investigation_id}`}
            badge={
              <div className="flex items-center gap-2">
                <ManuscriptSeal label={result.investigation.status} tone="gold" />
                {lastReqId ? (
                  <span className="font-forensic-mono text-xs text-[#5C4838]">
                    req: {lastReqId}
                  </span>
                ) : null}
              </div>
            }
          >
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <h4 className="text-xs font-semibold text-[#5C4838] uppercase">
                  Executed Connectors ({result.connector_reports.length})
                </h4>
                {result.connector_reports.length === 0 ? (
                  <p className="mt-1 text-xs text-[#5C4838]">No connectors executed.</p>
                ) : (
                  <ul className="mt-2 space-y-1.5 text-xs">
                    {result.connector_reports.map((r) => (
                      <li
                        key={r.connector_id}
                        className="flex items-center justify-between rounded border border-[#C2AC84]/60 bg-[#FFFDF8] px-3 py-1.5"
                      >
                        <span className="font-forensic-mono text-[#231914]">
                          {r.connector_id}
                        </span>
                        <span>
                          {r.state} ({r.result_count ?? 0} records)
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold text-[#5C4838] uppercase">
                  Skipped / Incompatible Connectors ({result.skipped_connectors.length})
                </h4>
                {result.skipped_connectors.length === 0 ? (
                  <p className="mt-1 text-xs text-[#5C4838]">None skipped.</p>
                ) : (
                  <ul className="mt-2 space-y-1.5 text-xs">
                    {result.skipped_connectors.map(([id, status]) => (
                      <li
                        key={id}
                        className="flex items-center justify-between rounded border border-[#C2AC84]/60 bg-[#FFFDF8] px-3 py-1.5"
                      >
                        <span className="font-forensic-mono text-[#231914]">{id}</span>
                        <ManuscriptSeal label={status} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </ManuscriptCard>

          <FindingsTable findings={result.findings} />
        </div>
      ) : null}
    </div>
  );
}
