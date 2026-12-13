import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { ApiClientError } from '../../api';
import {
  EmptyState,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import {
  ConfidenceBadge,
  CorrelationBadge,
  OriginClassificationBadge,
  ReviewStateBadge,
} from '../../design-system/EpistemicBadges';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  CorrelationClassification,
  EntityType,
  IntelEntityDetailDto,
  IntelEntityDto,
  IntelRelationshipDetailDto,
  IntelRelationshipDto,
  RelationshipReviewState,
} from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { roleHasPermission } from '../../types/rbac';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import { formatUtcDate } from '../shared/validation';

interface PositionedNode {
  entity: IntelEntityDto;
  x: number;
  y: number;
}

const TYPE_COLUMN_ORDER: EntityType[] = [
  'PERSON_REFERENCE',
  'USERNAME',
  'EMAIL',
  'PHONE_NUMBER',
  'SOCIAL_PROFILE',
  'DOMAIN',
  'IP_ADDRESS',
  'ORGANIZATION',
  'CONTENT_REFERENCE',
  'EVIDENCE_REFERENCE',
];

function computeDeterministicLayout(entities: IntelEntityDto[]): {
  nodes: PositionedNode[];
  width: number;
  height: number;
} {
  if (entities.length === 0) {
    return { nodes: [], width: 760, height: 340 };
  }

  const buckets = new Map<EntityType, IntelEntityDto[]>();
  for (const ent of entities) {
    const arr = buckets.get(ent.entity_type) ?? [];
    arr.push(ent);
    buckets.set(ent.entity_type, arr);
  }

  const presentColumns = TYPE_COLUMN_ORDER.filter((t) => (buckets.get(t)?.length ?? 0) > 0);
  const colSpacing = 190;
  const rowSpacing = 92;
  const maxRows = Math.max(
    1,
    ...presentColumns.map((t) => buckets.get(t)?.length ?? 1),
  );

  const width = Math.max(760, presentColumns.length * colSpacing + 80);
  const height = Math.max(360, maxRows * rowSpacing + 100);

  const nodes: PositionedNode[] = [];
  presentColumns.forEach((type, colIdx) => {
    const list = buckets.get(type) ?? [];
    const x = 110 + colIdx * colSpacing;
    list.forEach((entity, rowIdx) => {
      const y = 70 + rowIdx * rowSpacing;
      nodes.push({ entity, x, y });
    });
  });

  return { nodes, width, height };
}

function edgeStrokeColor(classification: CorrelationClassification): string {
  switch (classification) {
    case 'STRONG_EVIDENCE':
      return '#265C4B';
    case 'MODERATE_EVIDENCE':
      return '#B6892B';
    case 'CONFLICTING_EVIDENCE':
      return '#8B261D';
    case 'WEAK_INDICATOR':
      return '#9E731D';
    default:
      return '#6E6359';
  }
}

export function IntelGraphPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { activeCase } = useActiveCase();
  const canReview = roleHasPermission(auth.session?.role, 'FINDING_MANAGE');

  const [entities, setEntities] = useState<IntelEntityDto[]>([]);
  const [relationships, setRelationships] = useState<IntelRelationshipDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [correlating, setCorrelating] = useState(false);
  const [error, setError] = useState<{ message: string; code?: string; requestId?: string | null } | null>(null);

  const [reviewFilter, setReviewFilter] = useState<'ALL' | RelationshipReviewState>('ALL');
  const [classFilter, setClassFilter] = useState<'ALL' | CorrelationClassification>('ALL');
  const [conflictsOnly, setConflictsOnly] = useState(false);
  const [viewMode, setViewMode] = useState<'graph' | 'table'>('graph');

  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [entityDetail, setEntityDetail] = useState<IntelEntityDetailDto | null>(null);
  const [selectedRelId, setSelectedRelId] = useState<string | null>(null);
  const [relDetail, setRelDetail] = useState<IntelRelationshipDetailDto | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [reviewStateInput, setReviewStateInput] =
    useState<RelationshipReviewState>('ACCEPTED');
  const [reviewReasonInput, setReviewReasonInput] = useState('');
  const [submittingReview, setSubmittingReview] = useState(false);
  const [reviewFeedback, setReviewFeedback] = useState<string | null>(null);

  const loadGraph = useCallback(async () => {
    if (!activeCase) return;
    setLoading(true);
    setError(null);
    try {
      const [entRes, relRes] = await Promise.all([
        api.listEntities(activeCase.id, { limit: 100 }),
        api.listRelationships(activeCase.id, {
          review_state: reviewFilter === 'ALL' ? undefined : reviewFilter,
          classification: classFilter === 'ALL' ? undefined : classFilter,
          has_conflicts_only: conflictsOnly,
          limit: 100,
        }),
      ]);
      setEntities(entRes.data);
      setRelationships(relRes.data);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError({ message: err.message, code: err.errorCode, requestId: err.requestId });
      } else {
        setError({ message: 'Failed to load intelligence graph.' });
      }
    } finally {
      setLoading(false);
    }
  }, [activeCase, api, classFilter, conflictsOnly, reviewFilter]);

  useEffect(() => {
    setSelectedEntityId(null);
    setEntityDetail(null);
    setSelectedRelId(null);
    setRelDetail(null);
    if (activeCase) {
      void loadGraph();
    }
  }, [activeCase?.id, loadGraph]);

  const inspectEntity = async (entityId: string) => {
    if (!activeCase) return;
    setSelectedEntityId(entityId);
    setSelectedRelId(null);
    setRelDetail(null);
    setDetailLoading(true);
    setReviewFeedback(null);
    try {
      const res = await api.getEntityDetail(activeCase.id, entityId);
      setEntityDetail(res.data);
    } catch (err) {
      setError({
        message:
          err instanceof ApiClientError
            ? err.message
            : 'Unable to load entity detail.',
      });
    } finally {
      setDetailLoading(false);
    }
  };

  const inspectRelationship = async (
    relationshipId: string,
    preserveFeedback = false,
  ) => {
    if (!activeCase) return;
    setSelectedRelId(relationshipId);
    setSelectedEntityId(null);
    setEntityDetail(null);
    setDetailLoading(true);
    if (!preserveFeedback) {
      setReviewFeedback(null);
    }
    try {
      const res = await api.getRelationshipDetail(activeCase.id, relationshipId);
      setRelDetail(res.data);
      setReviewStateInput(res.data.relationship.review_state);
    } catch (err) {
      setError({
        message:
          err instanceof ApiClientError
            ? err.message
            : 'Unable to load relationship detail.',
      });
    } finally {
      setDetailLoading(false);
    }
  };

  const handleRunCorrelation = async () => {
    if (!activeCase) return;
    setCorrelating(true);
    setError(null);
    try {
      await api.correlateCaseIntel(activeCase.id);
      await loadGraph();
    } catch (err) {
      setError({
        message:
          err instanceof ApiClientError ? err.message : 'Correlation run failed.',
        code: err instanceof ApiClientError ? err.errorCode : undefined,
      });
    } finally {
      setCorrelating(false);
    }
  };

  const handleSubmitReview = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeCase || !relDetail || !canReview) return;
    const reason = reviewReasonInput.trim();
    if (!reason) {
      setReviewFeedback('Provide an investigator review rationale before submitting.');
      return;
    }

    setSubmittingReview(true);
    setReviewFeedback(null);
    try {
      await api.reviewRelationship(activeCase.id, relDetail.relationship.relationship_id, {
        review_state: reviewStateInput,
        expected_version: relDetail.relationship.version,
        reason,
      });
      setReviewReasonInput('');
      setReviewFeedback('Review decision saved with optimistic lock verification.');
      await Promise.all([
        loadGraph(),
        inspectRelationship(relDetail.relationship.relationship_id, true),
      ]);
    } catch (err) {
      if (err instanceof ApiClientError && err.isConflict) {
        setReviewFeedback(
          'CONFLICT (409): Another investigator updated this relationship version. Reloaded latest version cleanly.',
        );
        await inspectRelationship(relDetail.relationship.relationship_id, true);
      } else if (err instanceof ApiClientError) {
        setReviewFeedback(`${err.errorCode}: ${err.message}`);
      } else {
        setReviewFeedback('Failed to submit relationship review.');
      }
    } finally {
      setSubmittingReview(false);
    }
  };

  const layout = useMemo(() => computeDeterministicLayout(entities), [entities]);
  const nodeById = useMemo(
    () => new Map(layout.nodes.map((n) => [n.entity.entity_id, n])),
    [layout.nodes],
  );

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="सम्बन्ध चित्र · Entity Correlation Graph"
          title="Intelligence Graph"
          subtitle="Evidence-backed relationships, conflict visibility, and optimistic-locked human review."
        />
        <RequireActiveCase
          featureName="Intelligence Graph"
          onNavigate={onNavigate}
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        sanskritLabel="सम्बन्ध चित्र · Entity Correlation Graph"
        title="Cross-Platform Intelligence Graph & Review"
        subtitle="Scores reflect heuristic evidence accumulation (0–100 index), NEVER calibrated statistical probabilities. Human acceptance is explicit and never automatic."
        actions={
          <>
            <ManuscriptButton
              variant="secondary"
              disabled={correlating || !canReview}
              onClick={() => void handleRunCorrelation()}
            >
              {correlating ? 'Correlating...' : 'Re-run Correlation'}
            </ManuscriptButton>
            <ManuscriptButton
              variant="secondary"
              onClick={() =>
                setViewMode((m) => (m === 'graph' ? 'table' : 'graph'))
              }
            >
              {viewMode === 'graph' ? 'Switch to Table View' : 'Switch to Graph View'}
            </ManuscriptButton>
          </>
        }
      />

      {error ? (
        <ErrorAlert
          message={error.message}
          code={error.code}
          requestId={error.requestId}
          onRetry={() => void loadGraph()}
        />
      ) : null}

      <ManuscriptCard title="Graph Filters & Controls">
        <div className="grid gap-3 md:grid-cols-4">
          <FormField id="graph-review-filter" label="Review State">
            <ManuscriptSelect
              id="graph-review-filter"
              value={reviewFilter}
              onChange={(e) =>
                setReviewFilter(e.target.value as 'ALL' | RelationshipReviewState)
              }
            >
              <option value="ALL">All review states</option>
              <option value="SUGGESTED">SUGGESTED</option>
              <option value="ACCEPTED">ACCEPTED</option>
              <option value="REJECTED">REJECTED</option>
              <option value="NEEDS_REVIEW">NEEDS_REVIEW</option>
            </ManuscriptSelect>
          </FormField>

          <FormField id="graph-class-filter" label="Correlation Tier">
            <ManuscriptSelect
              id="graph-class-filter"
              value={classFilter}
              onChange={(e) =>
                setClassFilter(
                  e.target.value as 'ALL' | CorrelationClassification,
                )
              }
            >
              <option value="ALL">All tiers</option>
              <option value="STRONG_EVIDENCE">STRONG_EVIDENCE</option>
              <option value="MODERATE_EVIDENCE">MODERATE_EVIDENCE</option>
              <option value="WEAK_INDICATOR">WEAK_INDICATOR</option>
              <option value="CONFLICTING_EVIDENCE">CONFLICTING_EVIDENCE</option>
              <option value="INSUFFICIENT_EVIDENCE">INSUFFICIENT_EVIDENCE</option>
            </ManuscriptSelect>
          </FormField>

          <div className="flex items-end pb-1.5">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[#231914]">
              <input
                type="checkbox"
                checked={conflictsOnly}
                onChange={(e) => setConflictsOnly(e.target.checked)}
              />
              Show conflicting evidence only
            </label>
          </div>

          <div className="flex items-end justify-end">
            <ManuscriptButton variant="secondary" onClick={() => void loadGraph()}>
              Refresh Graph ({entities.length} nodes / {relationships.length} edges)
            </ManuscriptButton>
          </div>
        </div>
      </ManuscriptCard>

      {loading ? <LoadingState label="Loading intelligence entities and relationships..." /> : null}

      {!loading && entities.length === 0 ? (
        <EmptyState
          title="No Correlated Entities Persisted Yet"
          description="Collect findings via Normal, Deep, or Advanced Deep Search, then run correlation to construct the case intelligence graph."
          action={
            canReview ? (
              <ManuscriptButton onClick={() => void handleRunCorrelation()}>
                Run Case Correlation Now
              </ManuscriptButton>
            ) : undefined
          }
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-3">
          <div className="lg:col-span-2">
            {viewMode === 'graph' ? (
              <ManuscriptCard
                title={`Interactive Entity-Relationship Canvas (${entities.length} Entities · ${relationships.length} Edges)`}
                subtitle="Click any entity node or relationship edge to inspect full evidence references and submit a review decision"
              >
                <div className="overflow-auto rounded border border-[#C2AC84] bg-[#FFFDF8]">
                  <svg
                    role="img"
                    aria-label="Case intelligence relationship graph"
                    viewBox={`0 0 ${layout.width} ${layout.height}`}
                    className="min-w-[700px] w-full"
                  >
                    {relationships.map((rel) => {
                      const src = nodeById.get(rel.source_entity_id);
                      const dst = nodeById.get(rel.target_entity_id);
                      if (!src || !dst) return null;
                      const stroke = edgeStrokeColor(rel.classification);
                      const midX = (src.x + dst.x) / 2;
                      const midY = (src.y + dst.y) / 2;
                      const isSelected = selectedRelId === rel.relationship_id;

                      return (
                        <g
                          key={rel.relationship_id}
                          className="cursor-pointer"
                          onClick={() => void inspectRelationship(rel.relationship_id)}
                        >
                          <line
                            x1={src.x}
                            y1={src.y}
                            x2={dst.x}
                            y2={dst.y}
                            stroke={stroke}
                            strokeWidth={isSelected ? 3.5 : 2}
                            strokeDasharray={
                              rel.review_state === 'REJECTED' ? '4 4' : undefined
                            }
                            opacity={rel.review_state === 'REJECTED' ? 0.5 : 0.9}
                          />
                          <circle
                            cx={midX}
                            cy={midY}
                            r={isSelected ? 12 : 9}
                            fill="#FAF4E6"
                            stroke={stroke}
                            strokeWidth={1.75}
                          />
                          <text
                            x={midX}
                            y={midY + 3}
                            textAnchor="middle"
                            fontSize="9"
                            fontWeight="700"
                            fill="#231914"
                          >
                            {rel.conflicts.length > 0 ? '!' : rel.score}
                          </text>
                        </g>
                      );
                    })}

                    {layout.nodes.map(({ entity, x, y }) => {
                      const isSelected = selectedEntityId === entity.entity_id;
                      return (
                        <g
                          key={entity.entity_id}
                          className="cursor-pointer"
                          onClick={() => void inspectEntity(entity.entity_id)}
                        >
                          <rect
                            x={x - 74}
                            y={y - 24}
                            width={148}
                            height={48}
                            rx={6}
                            fill={isSelected ? '#F3E5C2' : '#FAF4E6'}
                            stroke={isSelected ? '#8C6239' : '#C2AC84'}
                            strokeWidth={isSelected ? 2.5 : 1.5}
                          />
                          <text
                            x={x}
                            y={y - 5}
                            textAnchor="middle"
                            fontSize="9"
                            fontWeight="700"
                            fill="#8C6239"
                          >
                            {entity.entity_type}
                          </text>
                          <text
                            x={x}
                            y={y + 11}
                            textAnchor="middle"
                            fontSize="10"
                            fontWeight="600"
                            fill="#231914"
                          >
                            {entity.redacted_label.slice(0, 22)}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>

                <div className="mt-3 flex flex-wrap gap-3 text-[11px] text-[#5C4838]">
                  <span>Green edge: STRONG_EVIDENCE</span>
                  <span>Gold edge: MODERATE_EVIDENCE</span>
                  <span>Amber edge: WEAK_INDICATOR</span>
                  <span>Crimson edge (!): CONFLICTING_EVIDENCE</span>
                  <span>Dashed: REJECTED</span>
                </div>
              </ManuscriptCard>
            ) : null}

            <ManuscriptCard
              className={viewMode === 'graph' ? 'mt-5' : ''}
              title={`Relationships List (${relationships.length})`}
              subtitle="Accessible linear index with review state and optimistic-lock version"
            >
              {relationships.length === 0 ? (
                <p className="text-xs text-[#5C4838]">
                  No relationships match the active filters.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {relationships.map((rel) => (
                    <button
                      key={rel.relationship_id}
                      type="button"
                      onClick={() => void inspectRelationship(rel.relationship_id)}
                      className={`w-full cursor-pointer rounded border p-3 text-left transition-colors ${
                        selectedRelId === rel.relationship_id
                          ? 'border-[#8C6239] bg-[#F3E5C2]/45'
                          : 'border-[#C2AC84] bg-[#FFFDF8] hover:bg-[#EADEC4]/40'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-forensic-mono text-xs font-semibold text-[#231914]">
                          {rel.relationship_type} ({rel.relationship_id})
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          <ReviewStateBadge state={rel.review_state} />
                          <CorrelationBadge
                            classification={rel.classification}
                            score={rel.score}
                          />
                        </div>
                      </div>
                      <p className="mt-1 text-xs text-[#5C4838]">
                        {rel.explanation}
                      </p>
                      <p className="font-forensic-mono mt-1 text-[11px] text-[#5C4838]">
                        Platforms: {rel.source_platforms.join(', ') || 'none'} · Evidence refs:{' '}
                        {rel.evidence_ids.length} · Version v{rel.version}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </ManuscriptCard>
          </div>

          <div className="space-y-4">
            <ManuscriptCard title="Inspector & Review Panel">
              {detailLoading ? <LoadingState label="Fetching detail record..." /> : null}

              {!detailLoading && !entityDetail && !relDetail ? (
                <p className="text-xs leading-relaxed text-[#5C4838]">
                  Select any node in the SVG canvas or a relationship row to inspect evidence provenance, conflicting indicators, correlation history, and investigator review controls.
                </p>
              ) : null}

              {entityDetail ? (
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <ManuscriptSeal label={entityDetail.entity.entity_type} tone="gold" />
                    <OriginClassificationBadge
                      origin={entityDetail.entity.origin_classification}
                    />
                  </div>
                  <h4 className="font-semibold text-sm text-[#231914]">
                    {entityDetail.entity.redacted_label}
                  </h4>
                  <p className="font-forensic-mono text-[#5C4838]">
                    ID: {entityDetail.entity.entity_id}
                  </p>
                  <p className="text-[#5C4838]">
                    Platforms: {entityDetail.entity.source_platforms.join(', ') || 'None'}
                  </p>
                  <p className="text-[#5C4838]">
                    First observed: {formatUtcDate(entityDetail.entity.first_observed)}
                  </p>
                  <p className="text-[#5C4838]">
                    Evidence IDs:{' '}
                    <span className="font-forensic-mono">
                      {entityDetail.entity.evidence_ids.join(', ')}
                    </span>
                  </p>
                  <div className="border-t border-[#C2AC84]/60 pt-2">
                    <p className="font-semibold uppercase text-[#5C4838]">
                      Connected Relationships ({entityDetail.relationships.length})
                    </p>
                    <ul className="mt-1 space-y-1">
                      {entityDetail.relationships.map((r) => (
                        <li key={r.relationship_id}>
                          <button
                            type="button"
                            onClick={() => void inspectRelationship(r.relationship_id)}
                            className="cursor-pointer text-left text-[#8C6239] underline hover:text-[#231914]"
                          >
                            {r.relationship_type} ({r.review_state})
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : null}

              {relDetail ? (
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <ReviewStateBadge state={relDetail.relationship.review_state} />
                    <ConfidenceBadge level={relDetail.relationship.confidence_level} />
                    <ManuscriptSeal label={`v${relDetail.relationship.version}`} />
                  </div>

                  <div>
                    <p className="font-semibold text-[#231914]">
                      {relDetail.source_entity.redacted_label} →{' '}
                      {relDetail.target_entity.redacted_label}
                    </p>
                    <p className="mt-1 text-[#5C4838]">
                      {relDetail.relationship.explanation}
                    </p>
                  </div>

                  <div className="rounded border border-[#C2AC84]/70 bg-[#FFFDF8] p-2.5">
                    <p className="font-semibold text-[#5C4838] uppercase">
                      Signals ({relDetail.relationship.signals.length})
                    </p>
                    <ul className="mt-1 space-y-1">
                      {relDetail.relationship.signals.map((s, idx) => (
                        <li key={idx}>
                          <span className="font-semibold">{s.kind} (+{s.weight}):</span>{' '}
                          {s.rationale}
                        </li>
                      ))}
                    </ul>
                  </div>

                  {relDetail.relationship.conflicts.length > 0 ? (
                    <div className="rounded border border-[#8B261D]/50 bg-[#8B261D]/8 p-2.5 text-[#5D1912]">
                      <p className="font-semibold uppercase">
                        Unresolved Conflicts ({relDetail.relationship.conflicts.length})
                      </p>
                      <ul className="mt-1 space-y-1">
                        {relDetail.relationship.conflicts.map((c, idx) => (
                          <li key={idx}>
                            <strong>{c.kind}:</strong> {c.detail}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  <div className="border-t border-[#C2AC84]/60 pt-2">
                    <p className="font-semibold text-[#5C4838] uppercase">
                      Supporting Evidence IDs ({relDetail.relationship.evidence_ids.length})
                    </p>
                    <p className="font-forensic-mono mt-0.5 break-all">
                      {relDetail.relationship.evidence_ids.join(', ')}
                    </p>
                  </div>

                  {canReview ? (
                    <form
                      onSubmit={(e) => void handleSubmitReview(e)}
                      className="space-y-2.5 border-t border-[#C2AC84] pt-3"
                    >
                      <FormField id="rel-review-state" label="Record Review Decision">
                        <ManuscriptSelect
                          id="rel-review-state"
                          value={reviewStateInput}
                          onChange={(e) =>
                            setReviewStateInput(
                              e.target.value as RelationshipReviewState,
                            )
                          }
                        >
                          <option value="SUGGESTED">SUGGESTED</option>
                          <option value="ACCEPTED">ACCEPTED</option>
                          <option value="REJECTED">REJECTED</option>
                          <option value="NEEDS_REVIEW">NEEDS_REVIEW</option>
                        </ManuscriptSelect>
                      </FormField>

                      <FormField
                        id="rel-review-reason"
                        label="Investigator Justification"
                        required
                      >
                        <ManuscriptInput
                          id="rel-review-reason"
                          value={reviewReasonInput}
                          onChange={(e) => setReviewReasonInput(e.target.value)}
                          placeholder="Verified corroborating domain proof..."
                        />
                      </FormField>

                      {reviewFeedback ? (
                        <p className="rounded border border-[#C2AC84] bg-[#EADEC4]/65 p-2 text-xs text-[#231914]">
                          {reviewFeedback}
                        </p>
                      ) : null}

                      <ManuscriptButton
                        type="submit"
                        className="w-full"
                        disabled={submittingReview}
                      >
                        {submittingReview
                          ? 'Saving Review...'
                          : `Save Decision (Lock v${relDetail.relationship.version})`}
                      </ManuscriptButton>
                    </form>
                  ) : (
                    <p className="rounded border border-[#C2AC84] bg-[#EADEC4]/60 p-2 text-xs text-[#5C4838]">
                      Read-only role ({auth.session?.role}): relationship review mutations are disabled by PolicyEngine.
                    </p>
                  )}

                  {relDetail.decisions.length > 0 ? (
                    <div className="border-t border-[#C2AC84]/60 pt-2">
                      <p className="font-semibold text-[#5C4838] uppercase">
                        Audit Decision History ({relDetail.decisions.length})
                      </p>
                      <ul className="mt-1 space-y-1">
                        {relDetail.decisions.map((d) => (
                          <li
                            key={d.decision_id}
                            className="rounded border border-[#C2AC84]/50 bg-[#FFFDF8] p-1.5"
                          >
                            <strong>
                              {d.previous_state} → {d.new_state}
                            </strong>{' '}
                            by <span className="font-forensic-mono">{d.investigator_id}</span>
                            <br />
                            <span className="text-[#5C4838]">{d.reason}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </ManuscriptCard>
          </div>
        </div>
      )}
    </div>
  );
}
