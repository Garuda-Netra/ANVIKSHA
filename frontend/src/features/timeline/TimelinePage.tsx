import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApiClientError } from '../../api';
import {
  EmptyState,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import { OriginClassificationBadge } from '../../design-system/EpistemicBadges';
import { ManuscriptButton, ManuscriptSelect } from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type { UnifiedTimelineResponseDto } from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import { formatUtcDate, safeExternalHref } from '../shared/validation';

export function TimelinePage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { api } = useAuthSession();
  const { activeCase } = useActiveCase();

  const [timeline, setTimeline] = useState<UnifiedTimelineResponseDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [platformFilter, setPlatformFilter] = useState<string>('ALL');

  const loadTimeline = useCallback(async () => {
    if (!activeCase) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getTimeline(activeCase.id);
      setTimeline(res.data);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to fetch timeline.',
      );
    } finally {
      setLoading(false);
    }
  }, [activeCase, api]);

  useEffect(() => {
    if (activeCase) {
      void loadTimeline();
    } else {
      setTimeline(null);
    }
  }, [activeCase?.id, loadTimeline]);

  const platforms = useMemo(() => {
    if (!timeline) return [];
    return Array.from(new Set(timeline.events.map((e) => e.platform))).sort();
  }, [timeline]);

  const filteredEvents = useMemo(() => {
    if (!timeline) return [];
    return timeline.events.filter((ev) => {
      if (categoryFilter !== 'ALL' && ev.origin_category !== categoryFilter) {
        return false;
      }
      if (platformFilter !== 'ALL' && ev.platform !== platformFilter) {
        return false;
      }
      return true;
    });
  }, [categoryFilter, platformFilter, timeline]);

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="कालानुक्रम · Chronological Ledger"
          title="Investigation Timeline"
          subtitle="Unified chronological timeline separating source publication time, collection time, and investigator decisions."
        />
        <RequireActiveCase
          featureName="Investigation Timeline"
          onNavigate={onNavigate}
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        sanskritLabel="कालानुक्रम · Chronological Ledger"
        title="Unified Investigation Timeline"
        subtitle="Preserves source UTC timestamps separately from collection capture timestamps, marks unavailable timestamps honestly, and never equates NO_LONGER_VISIBLE with confirmed deletion."
        actions={
          <ManuscriptButton variant="secondary" onClick={() => void loadTimeline()}>
            Reload Timeline
          </ManuscriptButton>
        }
      />

      {error ? <ErrorAlert message={error} onRetry={() => void loadTimeline()} /> : null}
      {loading ? <LoadingState label="Reconstructing case timeline..." /> : null}

      {timeline ? (
        <>
          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">Source Activity</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold">
                {timeline.source_event_count}
              </p>
            </ManuscriptCard>
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">Collection Capture</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold">
                {timeline.collection_event_count}
              </p>
            </ManuscriptCard>
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">Investigator Reviews</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold">
                {timeline.investigator_action_count}
              </p>
            </ManuscriptCard>
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">Unavailable TS</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold text-[#6E6359]">
                {timeline.unavailable_timestamp_count}
              </p>
            </ManuscriptCard>
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">No Longer Visible</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold text-[#9E731D]">
                {timeline.no_longer_visible_count}
              </p>
            </ManuscriptCard>
            <ManuscriptCard>
              <p className="text-[11px] font-semibold text-[#5C4838] uppercase">Confirmed Deletion</p>
              <p className="font-forensic-mono mt-1 text-xl font-semibold text-[#8B261D]">
                {timeline.confirmed_deletion_count}
              </p>
            </ManuscriptCard>
          </div>

          <ManuscriptCard
            title={`Chronological Events (${filteredEvents.length})`}
            badge={
              <div className="flex flex-wrap gap-2">
                <ManuscriptSelect
                  aria-label="Filter timeline by category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="w-48 py-1 text-xs"
                >
                  <option value="ALL">All categories</option>
                  <option value="SOURCE_ACTIVITY">Source Activity</option>
                  <option value="COLLECTION_CAPTURE">Collection Capture</option>
                  <option value="INVESTIGATOR_ACTION">Investigator Actions</option>
                </ManuscriptSelect>
                <ManuscriptSelect
                  aria-label="Filter timeline by platform"
                  value={platformFilter}
                  onChange={(e) => setPlatformFilter(e.target.value)}
                  className="w-40 py-1 text-xs"
                >
                  <option value="ALL">All platforms</option>
                  {platforms.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </ManuscriptSelect>
              </div>
            }
          >
            {filteredEvents.length === 0 ? (
              <EmptyState
                title="No Timeline Events Recorded"
                description="Run investigations or correlation in this case to populate chronological entries."
              />
            ) : (
              <ol className="space-y-3 border-l-2 border-[#C2AC84] pl-4">
                {filteredEvents.map((ev) => {
                  const href = safeExternalHref(ev.source_url);
                  return (
                    <li
                      key={ev.event_id}
                      className="rounded border border-[#C2AC84] bg-[#FFFDF8] p-3.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <ManuscriptSeal label={ev.origin_category} tone="gold" />
                          <ManuscriptSeal label={ev.kind} />
                          <OriginClassificationBadge origin={ev.origin_classification} />
                          {ev.confirmed_deletion ? (
                            <ManuscriptSeal label="CONFIRMED DELETED" tone="restricted" />
                          ) : ev.historical_state ? (
                            <ManuscriptSeal label={ev.historical_state} tone="observed" />
                          ) : null}
                        </div>
                        <span className="font-forensic-mono text-xs text-[#5C4838]">
                          {ev.platform}
                        </span>
                      </div>

                      <p className="mt-2 text-sm text-[#231914]">{ev.summary}</p>

                      <dl className="mt-2.5 grid gap-2 border-t border-[#C2AC84]/50 pt-2 text-xs text-[#5C4838] sm:grid-cols-3">
                        <div>
                          <dt className="font-semibold uppercase">Source Time UTC</dt>
                          <dd className="font-forensic-mono text-[#231914]">
                            {ev.source_timestamp_utc
                              ? formatUtcDate(ev.source_timestamp_utc)
                              : `UNAVAILABLE (${ev.source_timestamp_unavailable_reason ?? 'not exposed'})`}
                          </dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase">Collected Time UTC</dt>
                          <dd className="font-forensic-mono text-[#231914]">
                            {formatUtcDate(ev.collected_at)}
                          </dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase">Evidence Refs</dt>
                          <dd className="font-forensic-mono truncate text-[#231914]">
                            {ev.evidence_ids.join(', ') || 'None'}
                          </dd>
                        </div>
                      </dl>

                      {href ? (
                        <p className="mt-1.5 truncate text-xs">
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-forensic-mono text-[#8C6239] underline"
                          >
                            {ev.source_url}
                          </a>
                        </p>
                      ) : null}
                    </li>
                  );
                })}
              </ol>
            )}
          </ManuscriptCard>
        </>
      ) : null}
    </div>
  );
}
