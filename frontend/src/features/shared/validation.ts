import type { AdvancedInputKind, DeepInputKind } from '../../types/api';

const ID_PATTERN = /^[A-Za-z0-9\-_.:]{1,128}$/;
const PHONE_PATTERN = /^[0-9+\- ().]{1,32}$/;
const CVE_PATTERN = /^CVE-(\d{4})-(\d{4,10})$/i;
const IPV4_PATTERN =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function validateDomainIdentifier(raw: string, label = 'Identifier'): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `${label} cannot be empty.`;
  if (trimmed.length > 128) return `${label} exceeds 128 characters.`;
  if (trimmed.includes('..')) return `${label} cannot contain '..'.`;
  if (!ID_PATTERN.test(trimmed)) {
    return `${label} may contain only ASCII letters, digits, '-', '_', '.', or ':'.`;
  }
  return null;
}

export function validateSearchInput(
  kind: AdvancedInputKind | DeepInputKind,
  raw: string,
): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'Search input cannot be empty.';

  switch (kind) {
    case 'username': {
      if (trimmed.length > 64) return 'Username must be at most 64 characters.';
      if (
        trimmed.includes('@') ||
        trimmed.includes('://') ||
        trimmed.includes('/') ||
        trimmed.includes('\\') ||
        /\s/.test(trimmed)
      ) {
        return 'Username must not contain spaces, slashes, URLs, or @.';
      }
      return null;
    }
    case 'email': {
      if (trimmed.length > 254 || /\s/.test(trimmed)) {
        return 'Email must be at most 254 non-whitespace characters.';
      }
      const parts = trimmed.split('@');
      if (parts.length !== 2 || !parts[0] || !parts[1] || !parts[1].includes('.')) {
        return 'Email must be formatted cleanly as local@domain.tld.';
      }
      return null;
    }
    case 'phone_number': {
      if (!PHONE_PATTERN.test(trimmed)) {
        return 'Phone number may contain only digits, spaces, +, -, (, ), and . (max 32 chars).';
      }
      return null;
    }
    case 'profile_url':
    case 'post_url': {
      try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
          return 'URL must begin with https:// or http://.';
        }
        if (parsed.username || parsed.password) {
          return 'URLs must not embed credentials.';
        }
        return null;
      } catch {
        return 'Enter a valid http:// or https:// URL.';
      }
    }
    case 'domain': {
      const domain = trimmed.replace(/\.$/, '');
      if (
        !domain ||
        domain.length > 253 ||
        !domain.includes('.') ||
        IPV4_PATTERN.test(domain)
      ) {
        return 'Enter a valid DNS domain name (not an IP address or URL).';
      }
      const labels = domain.split('.');
      const valid = labels.every(
        (lbl) => lbl.length >= 1 && lbl.length <= 63 && /^[A-Za-z0-9-]+$/.test(lbl),
      );
      return valid ? null : 'Domain contains invalid DNS labels.';
    }
    case 'ip_address': {
      if (IPV4_PATTERN.test(trimmed)) return null;
      // Basic IPv6 structural validation when ':' appears cleanly without whitespace/scheme.
      if (trimmed.includes(':') && /^[0-9A-Fa-f:]+$/.test(trimmed)) return null;
      return 'Enter a valid IPv4 or IPv6 address.';
    }
    case 'cve_id': {
      const m = CVE_PATTERN.exec(trimmed);
      if (!m) {
        return 'CVE identifier must follow CVE-YYYY-NNNN format (e.g., CVE-2024-3094).';
      }
      return null;
    }
    case 'evidence_reference': {
      return validateDomainIdentifier(trimmed, 'Evidence reference ID');
    }
  }
}

export function safeExternalHref(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  try {
    const url = new URL(trimmed);
    if (url.protocol === 'https:' || url.protocol === 'http:') {
      return url.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function formatUtcDate(iso: string | null | undefined): string {
  if (!iso) return 'Unavailable';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

export function generateSafeId(prefix: string): string {
  const stamp = new Date()
    .toISOString()
    .replace(/[-:.TZ]/g, '')
    .slice(0, 14);
  const randBytes = new Uint8Array(3);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(randBytes);
  } else {
    randBytes[0] = Math.floor(Math.random() * 255);
    randBytes[1] = Math.floor(Math.random() * 255);
    randBytes[2] = Math.floor(Math.random() * 255);
  }
  const suffix = Array.from(randBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}-${stamp}-${suffix}`;
}
