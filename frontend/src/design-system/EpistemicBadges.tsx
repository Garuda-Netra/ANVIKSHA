import type {
  ConfidenceLevel,
  ConnectorStatus,
  CorrelationClassification,
  FindingStatus,
  OriginClassification,
  RelationshipReviewState,
  SeverityLevel,
} from '../types/api';
import { ManuscriptSeal } from './ManuscriptSeal';

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  switch (status) {
    case 'VERIFIED':
      return (
        <ManuscriptSeal
          label="VERIFIED"
          tone="verified"
          title="Authoritatively corroborated by evidence"
        />
      );
    case 'OBSERVED':
      return (
        <ManuscriptSeal
          label="OBSERVED"
          tone="observed"
          title="Directly observed from an accessible source"
        />
      );
    case 'NOT_FOUND':
      return (
        <ManuscriptSeal
          label="NOT FOUND"
          tone="notFound"
          title="Source returned no match — does NOT prove non-existence"
        />
      );
    case 'RESTRICTED':
      return (
        <ManuscriptSeal
          label="RESTRICTED"
          tone="restricted"
          title="Access restricted by authentication, privacy controls, or provider policy"
        />
      );
    case 'UNAVAILABLE':
      return (
        <ManuscriptSeal
          label="UNAVAILABLE"
          tone="unavailable"
          title="Source unreachable, timed out, or unconfigured"
        />
      );
  }
}

export function OriginClassificationBadge({
  origin,
}: {
  origin: OriginClassification;
}) {
  if (origin === 'AUTHORIZED_PRIVATE') {
    return (
      <ManuscriptSeal
        label="AUTHORIZED PRIVATE"
        tone="restricted"
        title="Lawful investigator-supplied or authorized private record — kept separate from Public OSINT"
      />
    );
  }
  return (
    <ManuscriptSeal
      label="PUBLIC OSINT"
      tone="neutral"
      title="Collected from publicly accessible open-source endpoint"
    />
  );
}

export function ConfidenceBadge({ level }: { level: ConfidenceLevel }) {
  const tone =
    level === 'HIGH'
      ? 'verified'
      : level === 'MEDIUM'
        ? 'gold'
        : level === 'LOW'
          ? 'observed'
          : 'unavailable';
  return <ManuscriptSeal label={`CONF: ${level}`} tone={tone} />;
}

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const tone =
    severity === 'CRITICAL' || severity === 'HIGH'
      ? 'restricted'
      : severity === 'MEDIUM'
        ? 'observed'
        : severity === 'LOW' || severity === 'INFORMATIONAL'
          ? 'neutral'
          : 'unavailable';
  return <ManuscriptSeal label={`SEV: ${severity}`} tone={tone} />;
}

export function ConnectorStatusBadge({ status }: { status: ConnectorStatus | string }) {
  switch (status) {
    case 'ACTIVE':
      return <ManuscriptSeal label="ACTIVE" tone="verified" />;
    case 'LIMITED':
      return <ManuscriptSeal label="LIMITED" tone="observed" />;
    case 'API_REQUIRED':
      return <ManuscriptSeal label="API REQUIRED" tone="gold" />;
    case 'EVIDENCE_IMPORT':
      return <ManuscriptSeal label="EVIDENCE IMPORT" tone="neutral" />;
    default:
      return <ManuscriptSeal label={status || 'UNAVAILABLE'} tone="unavailable" />;
  }
}

export function CorrelationBadge({
  classification,
  score,
}: {
  classification: CorrelationClassification;
  score: number;
}) {
  const tone =
    classification === 'STRONG_EVIDENCE'
      ? 'verified'
      : classification === 'MODERATE_EVIDENCE'
        ? 'gold'
        : classification === 'CONFLICTING_EVIDENCE'
          ? 'restricted'
          : classification === 'WEAK_INDICATOR'
            ? 'observed'
            : 'unavailable';
  return (
    <ManuscriptSeal
      label={`${classification.replaceAll('_', ' ')} · Index ${score}/100`}
      tone={tone}
      title="Heuristic analytical index (not a calibrated statistical probability)"
    />
  );
}

export function ReviewStateBadge({ state }: { state: RelationshipReviewState }) {
  const tone =
    state === 'ACCEPTED'
      ? 'verified'
      : state === 'REJECTED'
        ? 'restricted'
        : state === 'NEEDS_REVIEW'
          ? 'observed'
          : 'gold';
  return <ManuscriptSeal label={state.replaceAll('_', ' ')} tone={tone} />;
}
