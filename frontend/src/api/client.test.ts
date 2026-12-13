import { describe, expect, it, vi } from 'vitest';
import { AnvikshaApiClient, ApiClientError } from './client';
import {
  consumePendingPkceHandshake,
  createAuthorizationRedirectUrl,
  derivePkceChallengeS256,
  exchangeOidcAuthorizationCode,
  stashPendingPkceHandshake,
} from './oidcPkce';

describe('AnvikshaApiClient', () => {
  it('sends bearer header with redirect:error and credentials:omit, returning data + request_id', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: true,
          data: { status: 'healthy', service: 'anviksha-api', version: '0.1.0', database_status: 'healthy' },
          request_id: 'req-42',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json', 'x-request-id': 'req-42' } },
      ),
    );

    const client = new AnvikshaApiClient({
      baseUrl: '',
      timeoutMs: 5000,
      maxResponseBytes: 1024 * 1024,
      getToken: () => 'jwt.token.sample',
      fetchImpl: mockFetch,
    });

    const res = await client.request<{ status: string }>('GET', '/api/v1/cases');
    expect(res.data.status).toBe('healthy');
    expect(res.requestId).toBe('req-42');

    const [, init] = mockFetch.mock.calls[0];
    expect(init?.credentials).toBe('omit');
    expect(init?.redirect).toBe('error');
    expect((init?.headers as Record<string, string>).Authorization).toBe(
      'Bearer jwt.token.sample',
    );
  });

  it('invokes onUnauthorized callback and raises ApiClientError on 401 envelope', async () => {
    const onUnauthorized = vi.fn();
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: false,
          error_code: 'UNAUTHENTICATED',
          message: 'token expired',
          request_id: 'req-unauth',
        }),
        { status: 401, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const client = new AnvikshaApiClient({
      baseUrl: '',
      timeoutMs: 5000,
      maxResponseBytes: 1024 * 1024,
      getToken: () => 'expired-token',
      onUnauthorized,
      fetchImpl: mockFetch,
    });

    await expect(client.request('GET', '/api/v1/auth/session')).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 401,
      errorCode: 'UNAUTHENTICATED',
      requestId: 'req-unauth',
    });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('rejects oversized response bodies cleanly before parsing', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response('x'.repeat(200), {
        status: 200,
        headers: { 'Content-Length': '200' },
      }),
    );

    const client = new AnvikshaApiClient({
      baseUrl: '',
      timeoutMs: 5000,
      maxResponseBytes: 50,
      getToken: () => 'token',
      fetchImpl: mockFetch,
    });

    try {
      await client.request('GET', '/api/v1/health', undefined, { requiresAuth: false });
      throw new Error('Expected error');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiClientError);
      expect((err as ApiClientError).errorCode).toBe('RESPONSE_TOO_LARGE');
    }
  });
});

describe('oidcPkce', () => {
  it('computes S256 PKCE challenge and rejects state mismatch without touching web storage', async () => {
    localStorage.clear();
    sessionStorage.clear();

    const challenge = await derivePkceChallengeS256('sample-verifier-123456789');
    expect(challenge.length).toBeGreaterThan(20);
    expect(challenge).not.toContain('+');
    expect(challenge).not.toContain('/');
    expect(challenge).not.toContain('=');

    const { authorizeUrl, handshake } = await createAuthorizationRedirectUrl(
      {
        issuerUrl: 'https://idp.example.org',
        clientId: 'anviksha-web',
        scopes: 'openid profile',
        redirectUri: 'https://app.example.org/auth/callback',
        allowInsecureLocalhostHttp: false,
      },
      {
        issuer: 'https://idp.example.org',
        authorizationEndpoint: 'https://idp.example.org/oauth2/authorize',
        tokenEndpoint: 'https://idp.example.org/oauth2/token',
      },
    );

    const url = new URL(authorizeUrl);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('state')).toBe(handshake.state);
    expect(url.searchParams.get('nonce')).toBe(handshake.nonce);

    stashPendingPkceHandshake(handshake);
    const consumed = consumePendingPkceHandshake();
    expect(consumed?.state).toBe(handshake.state);
    // Consuming once wipes window.name completely.
    expect(consumePendingPkceHandshake()).toBeNull();

    await expect(
      exchangeOidcAuthorizationCode({
        code: 'auth-code-1',
        returnedState: 'wrong-state',
        handshake,
      }),
    ).rejects.toThrow(/state mismatch/i);

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
