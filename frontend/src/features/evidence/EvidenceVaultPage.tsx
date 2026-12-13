import { useCallback, useEffect, useMemo, useState } from 'react';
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
  FindingStatusBadge,
  OriginClassificationBadge,
} from '../../design-system/EpistemicBadges';
import {
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type { FindingResponseDto } from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import { formatUtcDate, safeExternalHref } from '../shared/validation';

export function EvidenceVaultPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { api } = useAuthSession();
  const { activeCase } = useActiveCase();

  const [findings, setFindings] = useState<FindingResponseDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [queryText, setQueryText] = useState('');
  const [originFilter, setOriginFilter] = useState<string>('ALL');
  const [capturedOnly, setCapturedOnly] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadEvidenceIndex = useCallback(async () => {
    if (!activeCase) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.listFindings(activeCase.id);
      setFindings(res.data);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to load case evidence metadata.',
      );
    } finally {
      setLoading(false);
    }
  }, [activeCase, api]);

  useEffect(() => {
    if (activeCase) {
      void loadEvidenceIndex();
    } else {
      setFindings([]);
    }
  }, [activeCase?.id, loadEvidenceIndex]);

  const evidenceRows = useMemo(() => {
    const q = queryText.trim().toLowerCase();
    return findings.filter((item) => {
      if (originFilter !== 'ALL' && item.origin_classification !== originFilter) {
        return false;
      }
      if (capturedOnly && !item.evidence_sha256) return false;
      if (!q) return true;
      return (
        item.evidence_id.toLowerCase().includes(q) ||
        (item.evidence_sha256?.toLowerCase().includes(q) ?? false) ||
        item.source_id.toLowerCase().includes(q) ||
        item.source_locator.toLowerCase().includes(q)
      );
    });
  }, [capturedOnly, findings, originFilter, queryText]);

  const handleCopySha = async (evidenceId: string, sha256: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(sha256);
      setCopiedId(evidenceId);
      window.setTimeout(() => setCopiedId(null), 2000);
    }
  };

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="प्रमाण कोष · Evidence & Integrity"
          title="Evidence Vault"
          subtitle="SHA-256 evidentiary digests, provenance separation, and capture status."
        />
        <RequireActiveCase featureName="Evidence Vault" onNavigate={onNavigate} />
      </div>
    );
  }

  const capturedCount = findings.filter((f) => Boolean(f.evidence_sha256)).length;

  return (
    <div className="space-y-5">
      <PageHeader
        sanskritLabel="प्रमाण कोष · Evidence & Integrity"
        title="Evidence Vault & SHA-256 Provenance Index"
        subtitle={`Tracks vaulted SHA-256 digests and provenance metadata recorded for findings in case ${activeCase.case_code}.`}
        actions={
          <ManuscriptButton
            variant="secondary"
            onClick={() => void loadEvidenceIndex()}
          >
            Refresh Evidence Index
          </ManuscriptButton>
        }
      />

      {error ? (
        <ErrorAlert message={error} onRetry={() => void loadEvidenceIndex()} />
      ) : null}

      <div className="grid gap-4 sm:grid-cols-3">
        <ManuscriptCard>
          <p className="text-xs font-semibold text-[#5C4838] uppercase">
            Evidence Records
          </p>
          <p className="font-forensic-mono mt-1 text-xl font-semibold">
            {findings.length}
          </p>
        </ManuscriptCard>
        <ManuscriptCard>
          <p className="text-xs font-semibold text-[#5C4838] uppercase">
            Captured Payload Digests (SHA-256)
          </p>
          <p className="font-forensic-mono mt-1 text-xl font-semibold text-[#265C4B]">
            {capturedCount}
          </p>
        </ManuscriptCard>
        <ManuscriptCard>
          <p className="text-xs font-semibold text-[#5C4838] uppercase">
            No-Payload Metadata Records
          </p>
          <p className="font-forensic-mono mt-1 text-xl font-semibold text-[#6E6359]">
            {findings.length - capturedCount}
          </p>
        </ManuscriptCard>
      </div>

      <ManuscriptCard title="Filter Case Evidence Metadata">
        <div className="grid gap-3 md:grid-cols-3">
          <ManuscriptInput
            aria-label="Search evidence ID, SHA-256, or source"
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder="Filter by ev-..., sha256 prefix, or source..."
          />
          <ManuscriptSelect
            aria-label="Filter evidence by origin"
            value={originFilter}
            onChange={(e) => setOriginFilter(e.target.value)}
          >
            <option value="ALL">All origins</option>
            <option value="PUBLIC_OSINT">PUBLIC_OSINT</option>
            <option value="AUTHORIZED_PRIVATE">AUTHORIZED_PRIVATE</option>
          </ManuscriptSelect>
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[#231914]">
            <input
              type="checkbox"
              checked={capturedOnly}
              onChange={(e) => setCapturedOnly(e.target.checked)}
            />
            Captured SHA-256 payloads only
          </label>
        </div>
      </ManuscriptCard>

      {loading ? <LoadingState label="Loading evidence metadata from case findings..." /> : null}

      {!loading && evidenceRows.length === 0 ? (
        <EmptyState
          title="No Evidence Metadata Indexed"
          description="Execute an investigation or import evidence into this case to populate vaulted provenance records."
        />
      ) : (
        <div className="space-y-3">
          {evidenceRows.map((ev) => {
            const href = safeExternalHref(ev.source_locator);
            return (
              <article
                key={`${ev.evidence_id}-${ev.finding_id}`}
                className="manuscript-panel rounded-md p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <ManuscriptSeal label={ev.evidence_id} tone="gold" />
                    <OriginClassificationBadge origin={ev.origin_classification} />
                    <FindingStatusBadge status={ev.status} />
                  </div>
                  <span className="font-forensic-mono text-xs text-[#5C4838]">
                    Finding: {ev.finding_id} · Job: {ev.investigation_id}
                  </span>
                </div>

                <div className="mt-3 rounded border border-[#C2AC84] bg-[#FFFDF8] p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-[#5C4838] uppercase">
                      SHA-256 Digest
                    </span>
                    {ev.evidence_sha256 ? (
                      <ManuscriptButton
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void handleCopySha(ev.evidence_id, ev.evidence_sha256!)
                        }
                      >
                        {copiedId === ev.evidence_id ? 'Copied!' : 'Copy SHA-256'}
                      </ManuscriptButton>
                    ) : null}
                  </div>
                  <p className="font-forensic-mono mt-1 break-all text-xs text-[#231914]">
                    {ev.evidence_sha256 ??
                      'NO_PAYLOAD_CAPTURED (metadata/status-only observation)'}
                  </p>
                </div>

                <dl className="mt-2.5 grid gap-2 text-xs text-[#5C4838] sm:grid-cols-3">
                  <div>
                    <dt className="font-semibold uppercase">Source</dt>
                    <dd className="text-[#231914]">
                      {ev.source_name} ({ev.source_id})
                    </dd>
                    {href ? (
                      <dd className="truncate">
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-forensic-mono text-[#8C6239] underline"
                        >
                          {ev.source_locator}
                        </a>
                      </dd>
                    ) : null}
                  </div>
                  <div>
                    <dt className="font-semibold uppercase">Collected UTC</dt>
                    <dd className="font-forensic-mono text-[#231914]">
                      {formatUtcDate(ev.collected_at)}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold uppercase">Source UTC</dt>
                    <dd className="font-forensic-mono text-[#231914]">
                      {ev.source_timestamp_utc
                        ? formatUtcDate(ev.source_timestamp_utc)
                        : `Unavailable (${ev.source_timestamp_unavailable_reason ?? 'not exposed'})`}
                    </dd>
                  </div>
                </dl>
              </article>
            );
          })}
        </div>
      )}

      <CapabilityBoundaryNotice
        title="Raw Vault Binary Transfers & Custody Ledger API Status"
        summary="The backend `anviksha-evidence::EvidenceVault` hashes raw payloads on disk inside isolated case directories using streaming SHA-256 and tracks CustodyLedger events internally. Dedicated HTTP endpoints for raw evidence upload, binary vault download, and remote custody-event export are not yet exposed on REST API v1."
        statusLabel="METADATA VIEW ONLY ON REST V1"
      />
    </div>
  );
}
