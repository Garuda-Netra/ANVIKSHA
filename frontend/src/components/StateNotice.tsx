import type { ReactNode } from 'react';
import { ManuscriptSeal } from '../design-system/ManuscriptSeal';

export function PageHeader({
  title,
  subtitle,
  sanskritLabel,
  actions,
}: {
  title: string;
  subtitle: string;
  sanskritLabel?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4 border-b border-[#C2AC84] pb-4">
      <div>
        {sanskritLabel ? (
          <p className="text-[11px] font-semibold tracking-[0.18em] text-[#8C6239] uppercase">
            {sanskritLabel}
          </p>
        ) : null}
        <h2 className="font-display-serif text-2xl font-semibold text-[#231914]">
          {title}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-[#5C4838]">{subtitle}</p>
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function ManuscriptCard({
  title,
  subtitle,
  badge,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  badge?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`manuscript-panel rounded-md p-5 ${className}`}>
      {title || badge ? (
        <header className="mb-4 flex flex-wrap items-start justify-between gap-2 border-b border-[#C2AC84]/60 pb-3">
          <div>
            {title ? (
              <h3 className="font-display-serif text-base font-semibold text-[#231914]">
                {title}
              </h3>
            ) : null}
            {subtitle ? (
              <p className="mt-0.5 text-xs text-[#5C4838]">{subtitle}</p>
            ) : null}
          </div>
          {badge}
        </header>
      ) : null}
      {children}
    </section>
  );
}

export function LoadingState({ label = 'Querying investigation backend...' }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="manuscript-panel flex items-center gap-3 rounded-md p-5 text-sm text-[#5C4838]"
    >
      <span
        aria-hidden="true"
        className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-[#8C6239] border-t-transparent"
      />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-md border border-dashed border-[#C2AC84] bg-[#FAF4E6]/80 p-8 text-center">
      <h3 className="font-display-serif text-base font-semibold text-[#231914]">
        {title}
      </h3>
      <p className="mx-auto mt-1.5 max-w-xl text-sm text-[#5C4838]">
        {description}
      </p>
      {action ? <div className="mt-4 flex justify-center">{action}</div> : null}
    </div>
  );
}

export function ErrorAlert({
  title = 'Operation could not complete',
  message,
  requestId,
  code,
  onRetry,
}: {
  title?: string;
  message: string;
  requestId?: string | null;
  code?: string | null;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-md border border-[#8B261D]/55 bg-[#8B261D]/8 p-4 text-sm text-[#4F1510]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold">
          <span>{title}</span>
          {code ? <ManuscriptSeal label={code} tone="restricted" /> : null}
        </div>
        {requestId ? (
          <span className="font-forensic-mono text-xs text-[#6F1E16]">
            req: {requestId}
          </span>
        ) : null}
      </div>
      <p className="mt-1.5 text-sm leading-relaxed">{message}</p>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="mt-2 cursor-pointer text-xs font-semibold underline hover:text-[#231914]"
        >
          Retry request
        </button>
      ) : null}
    </div>
  );
}

export function CapabilityBoundaryNotice({
  title,
  summary,
  statusLabel = 'UNAVAILABLE ON API V1',
}: {
  title: string;
  summary: string;
  statusLabel?: string;
}) {
  return (
    <div className="rounded-md border border-[#9E731D]/45 bg-[#EADEC4]/65 p-4 text-sm text-[#231914]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-[#231914]">{title}</h4>
        <ManuscriptSeal label={statusLabel} tone="unavailable" />
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-[#5C4838]">{summary}</p>
    </div>
  );
}
