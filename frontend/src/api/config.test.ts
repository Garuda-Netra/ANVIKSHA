import { describe, expect, it } from 'vitest';
import { loadFrontendRuntimeConfig, validateEndpointUrl } from './config';

describe('loadFrontendRuntimeConfig', () => {
  it('allows relative same-origin API base and unconfigured OIDC safely', () => {
    const cfg = loadFrontendRuntimeConfig({ MODE: 'development', PROD: false });
    expect(cfg.apiBaseUrl).toBe('');
    expect(cfg.oidc).toBeNull();
    expect(cfg.oidcConfigError).toBeNull();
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

  it('reports partial OIDC configuration clearly without activating broken PKCE flow', () => {
    const cfg = loadFrontendRuntimeConfig({
      MODE: 'development',
      PROD: false,
      VITE_OIDC_ISSUER_URL: 'https://idp.example.org',
      VITE_OIDC_CLIENT_ID: '',
    });
    expect(cfg.oidc).toBeNull();
    expect(cfg.oidcConfigError).toMatch(/VITE_OIDC_CLIENT_ID/);
  });

  it('parses valid HTTPS OIDC client configuration cleanly', () => {
    const cfg = loadFrontendRuntimeConfig(
      {
        MODE: 'production',
        PROD: true,
        VITE_API_BASE_URL: 'https://anviksha.example.org',
        VITE_OIDC_ISSUER_URL: 'https://idp.example.org/realms/anviksha',
        VITE_OIDC_CLIENT_ID: 'anviksha-web',
        VITE_OIDC_SCOPES: 'openid profile email',
      },
      'https://anviksha.example.org',
    );
    expect(cfg.apiBaseUrl).toBe('https://anviksha.example.org');
    expect(cfg.oidc).toMatchObject({
      issuerUrl: 'https://idp.example.org/realms/anviksha',
      clientId: 'anviksha-web',
      scopes: 'openid profile email',
      redirectUri: 'https://anviksha.example.org/auth/callback',
    });
  });
});
