import { useState, type ReactNode } from 'react';
import emblemUrl from '../assets/manuscript-emblem.svg';
import { NavIcon } from '../components/NavIcons';
import { ManuscriptButton } from '../design-system/FormControls';
import { ManuscriptSeal } from '../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../hooks';
import {
  ANVIKSHA_IDENTITY,
  NAV_ITEMS,
  type NavSectionId,
} from '../types/identity';
import { formatRoleLabel } from '../types/rbac';

export function AppShell({
  activePage,
  onNavigate,
  children,
}: {
  activePage: NavSectionId;
  onNavigate: (page: NavSectionId) => void;
  children: ReactNode;
}) {
  const { auth, logout } = useAuthSession();
  const { cases, activeCaseId, selectCase } = useActiveCase();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleSelectNav = (id: NavSectionId) => {
    onNavigate(id);
    setMobileMenuOpen(false);
  };

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      {/* Sidebar navigation */}
      <aside
        aria-label="Primary Workspace Navigation"
        className={`border-b border-[#C2AC84] bg-[#FAF4E6] lg:flex lg:w-72 lg:shrink-0 lg:flex-col lg:border-r lg:border-b-0 ${
          mobileMenuOpen ? 'block' : 'hidden lg:flex'
        }`}
      >
        <div className="border-b border-[#C2AC84] px-5 py-5">
          <div className="flex items-center gap-3">
            <img
              src={emblemUrl}
              alt="ANVIKSHA Seal"
              className="h-11 w-11 shrink-0"
            />
            <div>
              <p className="text-[10px] font-semibold tracking-[0.18em] text-[#8C6239] uppercase">
                {ANVIKSHA_IDENTITY.tagline}
              </p>
              <h1 className="font-display-serif text-xl font-semibold text-[#231914]">
                {ANVIKSHA_IDENTITY.name}{' '}
                <span className="font-normal text-[#5C4838]">
                  ({ANVIKSHA_IDENTITY.devanagariName})
                </span>
              </h1>
            </div>
          </div>
          <p className="mt-2 text-[11px] text-[#5C4838]">
            {ANVIKSHA_IDENTITY.motto}{' '}
            <span className="italic">— {ANVIKSHA_IDENTITY.mottoEnglish}</span>
          </p>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => handleSelectNav(item.id)}
                className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded border px-3 py-2 text-left transition-colors ${
                  isActive
                    ? 'border-[#8C6239] bg-[#F3E5C2]/75 text-[#231914]'
                    : 'border-transparent text-[#5C4838] hover:border-[#C2AC84]/70 hover:bg-[#EADEC4]/50 hover:text-[#231914]'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <NavIcon id={item.id} />
                  <span>
                    <span className="block text-sm font-medium leading-tight">
                      {item.label}
                    </span>
                    <span className="block text-[11px] opacity-85">
                      {item.subtitle}
                    </span>
                  </span>
                </span>
                <span className="font-display-serif text-xs text-[#8C6239]">
                  {item.sanskritNumeral}
                </span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#C2AC84] bg-[#EADEC4]/50 p-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-[#231914]">
              {auth.session?.username ?? 'Investigator'}
            </span>
            {auth.session ? (
              <ManuscriptSeal label={formatRoleLabel(auth.session.role)} tone="gold" />
            ) : null}
          </div>
          <p className="font-forensic-mono mt-1 truncate text-[11px] text-[#5C4838]">
            ID: {auth.session?.investigator_id ?? '—'}
          </p>
          <div className="mt-3">
            <ManuscriptButton
              size="sm"
              variant="secondary"
              className="w-full"
              onClick={() => logout('Signed out. In-memory session token cleared.')}
            >
              Sign Out
            </ManuscriptButton>
          </div>
        </div>
      </aside>

      {/* Top utility header + active page */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#C2AC84] bg-[#FAF4E6]/90 px-4 py-3 lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
              className="rounded border border-[#C2AC84] bg-[#F4ECD8] px-2.5 py-1.5 text-xs font-semibold text-[#231914] lg:hidden"
            >
              {mobileMenuOpen ? 'Close Menu' : 'Navigation'}
            </button>

            <div className="flex flex-wrap items-center gap-2">
              <label
                htmlFor="active-case-selector"
                className="text-xs font-semibold tracking-wide text-[#5C4838] uppercase"
              >
                Active Case:
              </label>
              <select
                id="active-case-selector"
                value={activeCaseId ?? ''}
                onChange={(e) => selectCase(e.target.value || null)}
                className="rounded border border-[#C2AC84] bg-[#FFFDF8] px-2.5 py-1.5 text-xs font-medium text-[#231914] focus:border-[#8C6239]"
              >
                <option value="">
                  {cases.length > 0
                    ? '-- Select Authorized Case --'
                    : '-- No Authorized Cases --'}
                </option>
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.case_code} — {c.title}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <ManuscriptSeal label="EPHEMERAL MEMORY SESSION" tone="verified" />
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 lg:px-8">
          {children}
        </main>

        <footer className="border-t border-[#C2AC84] bg-[#FAF4E6]/75 px-4 py-3 text-center text-xs text-[#5C4838] lg:px-8">
          ANVIKSHA (अन्वीक्षा) · Evidence-backed OSINT & Digital Forensics · Missing results NEVER prove non-existence · Unauthorized private scraping strictly disabled.
        </footer>
      </div>
    </div>
  );
}
