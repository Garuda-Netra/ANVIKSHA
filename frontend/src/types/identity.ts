export interface PlatformIdentity {
  name: string;
  devanagariName: string;
  tagline: string;
  motto: string;
  mottoEnglish: string;
  stage: 'foundation';
}

export const ANVIKSHA_IDENTITY: PlatformIdentity = {
  name: 'ANVIKSHA',
  devanagariName: 'अन्वीक्षा',
  tagline: 'THE EYE OF INTELLIGENCE',
  motto: '॥ सत्यस्य अन्वेषणम् ॥',
  mottoEnglish: 'The Pursuit of Truth.',
  stage: 'foundation',
};

export interface PlannedModuleSummary {
  id: 'normal-search' | 'deep-search' | 'advanced-deep-search' | 'settings';
  title: string;
  summary: string;
  status: 'Planned';
}
