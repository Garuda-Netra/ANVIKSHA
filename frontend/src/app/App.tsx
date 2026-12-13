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
import { ActiveCaseProvider, AuthProvider, useAuthSession } from '../hooks';
import type { FrontendRuntimeConfig, NavSectionId } from '../types/identity';
import { AppShell } from './AppShell';
import { AuthGate } from './AuthGate';

function WorkspaceRouter({
  initialPage = 'dashboard',
}: {
  initialPage?: NavSectionId;
}) {
  const { auth } = useAuthSession();
  const [activePage, setActivePage] = useState<NavSectionId>(initialPage);

  if (auth.status !== 'authenticated') {
    return <AuthGate />;
  }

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
  onExternalRedirect,
  initialPage,
}: {
  runtimeConfig?: FrontendRuntimeConfig;
  fetchImpl?: typeof fetch;
  onExternalRedirect?: (url: string) => void;
  initialPage?: NavSectionId;
}) {
  return (
    <AuthProvider
      runtimeConfig={runtimeConfig}
      fetchImpl={fetchImpl}
      onExternalRedirect={onExternalRedirect}
    >
      <ActiveCaseProvider>
        <WorkspaceRouter initialPage={initialPage} />
      </ActiveCaseProvider>
    </AuthProvider>
  );
}

export default App;
