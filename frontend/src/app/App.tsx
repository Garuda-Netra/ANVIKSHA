import { FoundationFrame } from '../components/FoundationFrame';
import { ManuscriptSeal } from '../design-system/ManuscriptSeal';
import type { PlannedModuleSummary } from '../types/identity';

const PLANNED_MODULES: PlannedModuleSummary[] = [
  {
    id: 'normal-search',
    title: 'Normal Search',
    summary:
      'Basic public profile and entity discovery from username, email, phone, profile URL, or post URL.',
    status: 'Planned',
  },
  {
    id: 'deep-search',
    title: 'Deep Search',
    summary:
      'Post authorship, comment content, timestamps, media evidence, and historical change inspection.',
    status: 'Planned',
  },
  {
    id: 'advanced-deep-search',
    title: 'Advanced Deep Search',
    summary:
      'Cross-platform correlation, infrastructure intelligence, CVE matching, and safe misconfiguration checks.',
    status: 'Planned',
  },
  {
    id: 'settings',
    title: 'Settings',
    summary:
      'API keys, connector toggles, database configuration, evidence vault, proxies, RBAC, and audit logging.',
    status: 'Planned',
  },
];

export function App() {
  return (
    <FoundationFrame>
      <section className="rounded-md border border-[#C2AC84] bg-[#FAF4E6] p-6 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#C2AC84]/70 pb-4">
          <h2
            className="text-xl font-semibold text-[#231914]"
            style={{ fontFamily: 'var(--font-serif-display)' }}
          >
            Frontend Foundation Initialized
          </h2>
          <ManuscriptSeal label="Stage 0 · Foundation" />
        </div>

        <p className="mt-4 text-sm leading-relaxed text-[#5C4838]">
          The React, TypeScript, Vite, and Tailwind CSS workspace is configured
          with the ancient Indian manuscript palette. Investigation dashboards,
          API clients, and interactive workflows will be implemented in upcoming
          stages.
        </p>

        <div className="mt-6 grid gap-4 sm:grid-cols-2">
          {PLANNED_MODULES.map((mod) => (
            <article
              key={mod.id}
              className="rounded border border-[#C2AC84] bg-[#F4ECD8]/60 p-4"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-semibold text-[#231914]">{mod.title}</h3>
                <ManuscriptSeal label={mod.status} />
              </div>
              <p className="mt-2 text-xs leading-relaxed text-[#5C4838]">
                {mod.summary}
              </p>
            </article>
          ))}
        </div>
      </section>
    </FoundationFrame>
  );
}

export default App;
