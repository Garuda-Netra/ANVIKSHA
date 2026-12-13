import { describe, expect, it } from 'vitest';
import {
  safeExternalHref,
  validateDomainIdentifier,
  validateSearchInput,
} from './validation';

describe('domain validation helpers', () => {
  it('rejects path traversal and unsupported characters in identifiers', () => {
    expect(validateDomainIdentifier('case-2026:01_a.b', 'Case ID')).toBeNull();
    expect(validateDomainIdentifier('../escape', 'Case ID')).toMatch(/\.\./);
    expect(validateDomainIdentifier('case/slash', 'Case ID')).toMatch(/ASCII/);
    expect(validateDomainIdentifier('   ', 'Case ID')).toMatch(/empty/);
  });

  it('validates search input kinds consistently with backend SearchInput rules', () => {
    expect(validateSearchInput('username', 'alice.bsky.social')).toBeNull();
    expect(validateSearchInput('username', 'bad@handle')).toMatch(/must not contain/i);

    expect(validateSearchInput('email', 'analyst@example.org')).toBeNull();
    expect(validateSearchInput('email', 'not-an-email')).toMatch(/formatted/i);

    expect(validateSearchInput('phone_number', '+1 (202) 555-0140')).toBeNull();
    expect(validateSearchInput('phone_number', '+1abc')).toMatch(/only digits/i);

    expect(validateSearchInput('profile_url', 'https://github.com/octocat')).toBeNull();
    expect(validateSearchInput('profile_url', 'javascript:alert(1)')).toMatch(/https:\/\//i);

    expect(validateSearchInput('cve_id', 'CVE-2024-3094')).toBeNull();
    expect(validateSearchInput('cve_id', 'CVE-24-1')).toMatch(/CVE-YYYY-NNNN/);

    expect(validateSearchInput('domain', 'example.org')).toBeNull();
    expect(validateSearchInput('domain', '192.0.2.1')).toMatch(/not an IP/i);

    expect(validateSearchInput('ip_address', '198.51.100.42')).toBeNull();
    expect(validateSearchInput('ip_address', '999.0.0.1')).toMatch(/valid IPv4/i);
  });

  it('blocks dangerous schemes in safeExternalHref', () => {
    expect(safeExternalHref('https://bsky.app/profile/alice')).toBe(
      'https://bsky.app/profile/alice',
    );
    expect(safeExternalHref('javascript:alert(1)')).toBeNull();
    expect(safeExternalHref('data:text/html,<script>alert(1)</script>')).toBeNull();
  });
});
