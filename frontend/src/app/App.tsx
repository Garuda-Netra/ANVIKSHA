import { useState } from 'react';
import {
  AdvancedSearchPage,
  CasesPage,
  DashboardPage,
  DeepSearchPage,
  EvidenceVaultPage,
  IntelGraphPage,
  NormalSearchPage,
  ReportsPage,
  SettingsPage,
  TimelinePage,
} from '../features';
import { ActiveCaseProvider, ApiProvider } from '../hooks';
import type { FrontendRuntimeConfig, NavSectionId } from '../types/identity';
import { AppShell } from './AppShell';

function WorkspaceRouter({
  initialPage = 'dashboard',
}: {
  initialPage?: NavSectionId;
}) {
  const [activePage, setActivePage] = useState<NavSectionId>(initialPage);

  return (
    <AppShell activePage={activePage} onNavigate={setActivePage}>
      {activePage === 'dashboard' ? (
        <DashboardPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'cases' ? <CasesPage /> : null}
      {activePage === 'normal-search' ? (
        <NormalSearchPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'deep-search' ? (
        <DeepSearchPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'advanced-search' ? (
        <AdvancedSearchPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'intel-graph' ? (
        <IntelGraphPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'timeline' ? (
        <TimelinePage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'evidence' ? (
        <EvidenceVaultPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'reports' ? (
        <ReportsPage onNavigate={setActivePage} />
      ) : null}
      {activePage === 'settings' ? <SettingsPage /> : null}
    </AppShell>
  );
}

export function App({
  runtimeConfig,
  fetchImpl,
  initialPage,
}: {
  runtimeConfig?: FrontendRuntimeConfig;
  fetchImpl?: typeof fetch;
  initialPage?: NavSectionId;
}) {
  return (
    <ApiProvider runtimeConfig={runtimeConfig} fetchImpl={fetchImpl}>
      <ActiveCaseProvider>
        <WorkspaceRouter initialPage={initialPage} />
      </ActiveCaseProvider>
    </ApiProvider>
  );
}

export default App;
