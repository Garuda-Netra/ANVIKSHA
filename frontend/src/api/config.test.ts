import { describe, expect, it } from 'vitest';
import { loadFrontendRuntimeConfig, validateEndpointUrl } from './config';

describe('loadFrontendRuntimeConfig', () => {
  it('allows relative same-origin API base safely without OIDC settings', () => {
    const cfg = loadFrontendRuntimeConfig({ MODE: 'development', PROD: false });
    expect(cfg.apiBaseUrl).toBe('');
    expect(cfg.environment).toBe('development');
  });

  it('rejects HTTP endpoints and credentials embedded in URLs during production builds', () => {
    expect(() =>
      validateEndpointUrl(
        'http://127.0.0.1:8080',
        'VITE_API_BASE_URL',
        'production',
        false,
      ),
    ).toThrow(/https:\/\//i);

    expect(() =>
      validateEndpointUrl(
        'https://user:pass@api.example.com',
        'VITE_API_BASE_URL',
        'production',
        false,
      ),
    ).toThrow(/credentials/i);
  });

  it('permits loopback HTTP only in development when explicitly allowed', () => {
    expect(
      validateEndpointUrl(
        'http://127.0.0.1:8080/',
        'VITE_API_BASE_URL',
        'development',
        true,
      ),
    ).toBe('http://127.0.0.1:8080');

    expect(() =>
      validateEndpointUrl(
        'http://192.168.1.50:8080',
        'VITE_API_BASE_URL',
        'development',
        true,
      ),
    ).toThrow(/https:\/\//i);
  });

  it('parses valid HTTPS API base and ignores removed OIDC variables safely', () => {
    const cfg = loadFrontendRuntimeConfig({
      MODE: 'production',
      PROD: true,
      VITE_API_BASE_URL: 'https://anviksha.example.org',
    });
    expect(cfg.apiBaseUrl).toBe('https://anviksha.example.org');
    expect(cfg.environment).toBe('production');
  });
});
