import type { ApiEnvironmentMode, OidcClientConfig } from './oidc';

export type NavSectionId =
  | 'dashboard'
  | 'cases'
  | 'normal-search'
  | 'deep-search'
  | 'advanced-search'
  | 'intel-graph'
  | 'timeline'
  | 'evidence'
  | 'reports'
  | 'settings';

export interface PlatformIdentity {
  name: string;
  devanagariName: string;
  tagline: string;
  motto: string;
  mottoEnglish: string;
  stage: 'production-integrated';
}

export const ANVIKSHA_IDENTITY: PlatformIdentity = {
  name: 'ANVIKSHA',
  devanagariName: 'अन्वीक्षा',
  tagline: 'THE EYE OF INTELLIGENCE',
  motto: '॥ सत्यस्य अन्वेषणम् ॥',
  mottoEnglish: 'The Pursuit of Truth.',
  stage: 'production-integrated',
};

export interface NavItemSpec {
  id: NavSectionId;
  label: string;
  subtitle: string;
  sanskritNumeral: string;
  requiresCase?: boolean;
}

export const NAV_ITEMS: readonly NavItemSpec[] = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    subtitle: 'Operational Overview',
    sanskritNumeral: '१',
  },
  {
    id: 'cases',
    label: 'Cases',
    subtitle: 'Active Case Boundaries',
    sanskritNumeral: '२',
  },
  {
    id: 'normal-search',
    label: 'Normal Search',
    subtitle: 'Identity & Entity Discovery',
    sanskritNumeral: '३',
    requiresCase: true,
  },
  {
    id: 'deep-search',
    label: 'Deep Search',
    subtitle: 'Posts, Threads & Snapshots',
    sanskritNumeral: '४',
    requiresCase: true,
  },
  {
    id: 'advanced-search',
    label: 'Advanced Deep Search',
    subtitle: 'Correlation & CVE Intel',
    sanskritNumeral: '५',
    requiresCase: true,
  },
  {
    id: 'intel-graph',
    label: 'Intelligence Graph',
    subtitle: 'Entities & Human Review',
    sanskritNumeral: '६',
    requiresCase: true,
  },
  {
    id: 'timeline',
    label: 'Investigation Timeline',
    subtitle: 'Chronological Ledger',
    sanskritNumeral: '७',
    requiresCase: true,
  },
  {
    id: 'evidence',
    label: 'Evidence Vault',
    subtitle: 'SHA-256 & Provenance',
    sanskritNumeral: '८',
    requiresCase: true,
  },
  {
    id: 'reports',
    label: 'Reports',
    subtitle: 'JSON, CSV & HTML Exports',
    sanskritNumeral: '९',
    requiresCase: true,
  },
  {
    id: 'settings',
    label: 'Settings',
    subtitle: 'Diagnostics & System Status',
    sanskritNumeral: '१०',
  },
];

export interface FrontendRuntimeConfig {
  environment: ApiEnvironmentMode;
  apiBaseUrl: string;
  requestTimeoutMs: number;
  maxResponseBytes: number;
  oidc: OidcClientConfig | null;
  oidcConfigError: string | null;
}
