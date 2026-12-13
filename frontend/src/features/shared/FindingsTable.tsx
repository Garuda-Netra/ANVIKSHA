import { useMemo, useState } from 'react';
import {
  ConfidenceBadge,
  FindingStatusBadge,
  OriginClassificationBadge,
  SeverityBadge,
} from '../../design-system/EpistemicBadges';
import { ManuscriptSelect } from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import type { FindingResponseDto, FindingStatus } from '../../types/api';
import { formatUtcDate, safeExternalHref } from './validation';

const ALL_STATUSES: FindingStatus[] = [
  'VERIFIED',
  'OBSERVED',
  'NOT_FOUND',
  'RESTRICTED',
  'UNAVAILABLE',
];

export function FindingsTable({
  findings,
  title = 'Evidentiary Findings',
}: {
  findings: FindingResponseDto[];
  title?: string;
}) {
  const [statusFilter, setStatusFilter] = useState<'ALL' | FindingStatus>('ALL');
  const [originFilter, setOriginFilter] = useState<
    'ALL' | 'PUBLIC_OSINT' | 'AUTHORIZED_PRIVATE'
  >('ALL');

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (originFilter !== 'ALL' && f.origin_classification !== originFilter) {
        return false;
      }
      return true;
    });
  }, [findings, originFilter, statusFilter]);

  return (
    <div className="manuscript-panel rounded-md p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-[#C2AC84]/70 pb-3">
        <div>
          <h3 className="font-display-serif text-base font-semibold text-[#231914]">
            {title} ({filtered.length}
            {filtered.length !== findings.length ? ` of ${findings.length}` : ''})
          </h3>
          <p className="mt-0.5 text-xs text-[#5C4838]">
            Epistemic separation preserved: NOT FOUND never implies non-existence; Public OSINT and Authorized Private records remain distinct.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="finding-status-filter">
            Filter findings by status
          </label>
          <ManuscriptSelect
            id="finding-status-filter"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'ALL' | FindingStatus)}
            className="w-40 py-1.5 text-xs"
          >
            <option value="ALL">All statuses</option>
            {ALL_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </ManuscriptSelect>

          <label className="sr-only" htmlFor="finding-origin-filter">
            Filter findings by origin
          </label>
          <ManuscriptSelect
            id="finding-origin-filter"
            value={originFilter}
            onChange={(e) =>
              setOriginFilter(
                e.target.value as 'ALL' | 'PUBLIC_OSINT' | 'AUTHORIZED_PRIVATE',
              )
            }
            className="w-44 py-1.5 text-xs"
          >
            <option value="ALL">All origins</option>
            <option value="PUBLIC_OSINT">Public OSINT</option>
            <option value="AUTHORIZED_PRIVATE">Authorized Private</option>
          </ManuscriptSelect>
        </div>
      </div>

      {filtered.length === 0 ? (
        <p className="py-6 text-center text-sm text-[#5C4838]">
          No findings match the current status or origin filter.
        </p>
      ) : (
        <div className="space-y-3">
          {filtered.map((finding) => {
            const href = safeExternalHref(finding.source_locator);
            return (
              <article
                key={finding.finding_id}
                className="rounded border border-[#C2AC84] bg-[#FFFDF8] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <FindingStatusBadge status={finding.status} />
                    <OriginClassificationBadge origin={finding.origin_classification} />
                    <ConfidenceBadge level={finding.confidence_level} />
                    <SeverityBadge severity={finding.severity} />
                    <ManuscriptSeal label={finding.finding_type} />
                  </div>
                  <span className="font-forensic-mono text-xs text-[#5C4838]">
                    {finding.finding_id}
                  </span>
                </div>

                <p className="mt-2.5 text-sm leading-relaxed text-[#231914]">
                  {finding.summary_or_status_detail}
                </p>

                <dl className="mt-3 grid gap-2 border-t border-[#C2AC84]/50 pt-2.5 text-xs text-[#5C4838] sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <dt className="font-semibold uppercase">Source</dt>
                    <dd className="mt-0.5 text-[#231914]">
                      {finding.source_name}{' '}
                      <span className="font-forensic-mono text-[#5C4838]">
                        ({finding.source_id})
                      </span>
                    </dd>
                    {href ? (
                      <dd className="mt-0.5 truncate">
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-forensic-mono text-[#8C6239] underline hover:text-[#231914]"
                        >
                          {finding.source_locator}
                        </a>
                      </dd>
                    ) : (
                      <dd className="font-forensic-mono mt-0.5 truncate">
                        {finding.source_locator}
                      </dd>
                    )}
                  </div>

                  <div>
                    <dt className="font-semibold uppercase">Collection UTC</dt>
                    <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                      {formatUtcDate(finding.collected_at)}
                    </dd>
                  </div>

                  <div>
                    <dt className="font-semibold uppercase">Source Timestamp UTC</dt>
                    <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                      {finding.source_timestamp_utc
                        ? formatUtcDate(finding.source_timestamp_utc)
                        : `Unavailable (${finding.source_timestamp_unavailable_reason ?? 'not exposed'})`}
                    </dd>
                  </div>

                  <div>
                    <dt className="font-semibold uppercase">Evidence & SHA-256</dt>
                    <dd className="font-forensic-mono mt-0.5 text-[#231914]">
                      {finding.evidence_id}
                    </dd>
                    <dd className="font-forensic-mono mt-0.5 truncate text-[11px]">
                      {finding.evidence_sha256
                        ? `sha256:${finding.evidence_sha256}`
                        : 'No binary/payload captured'}
                    </dd>
                  </div>
                </dl>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
