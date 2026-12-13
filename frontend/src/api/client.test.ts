import { describe, expect, it, vi } from 'vitest';
import { AnvikshaApiClient, ApiClientError } from './client';

describe('AnvikshaApiClient', () => {
  it('sends requests with redirect:error, credentials:omit, and no Authorization header, returning data + request_id', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: true,
          data: {
            status: 'healthy',
            service: 'anviksha-api',
            version: '0.1.0',
            database_status: 'healthy',
          },
          request_id: 'req-42',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json', 'x-request-id': 'req-42' } },
      ),
    );

    const client = new AnvikshaApiClient({
      baseUrl: '',
      timeoutMs: 5000,
      maxResponseBytes: 1024 * 1024,
      fetchImpl: mockFetch,
    });

    const res = await client.request<{ status: string }>('GET', '/api/v1/cases');
    expect(res.data.status).toBe('healthy');
    expect(res.requestId).toBe('req-42');

    const [, init] = mockFetch.mock.calls[0];
    expect(init?.credentials).toBe('omit');
    expect(init?.redirect).toBe('error');
    expect((init?.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  it('raises ApiClientError preserving error_code and request_id on error envelopes', async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: false,
          error_code: 'RESOURCE_NOT_FOUND',
          message: 'Case not found',
          request_id: 'req-404-1',
        }),
        { status: 404, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const client = new AnvikshaApiClient({
      baseUrl: '',
      timeoutMs: 5000,
      maxResponseBytes: 1024 * 1024,
      fetchImpl: mockFetch,
    });

    await expect(client.request('GET', '/api/v1/cases/missing')).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 404,
      errorCode: 'RESOURCE_NOT_FOUND',
      requestId: 'req-404-1',
    });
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
      fetchImpl: mockFetch,
    });

    try {
      await client.request('GET', '/api/v1/health');
      throw new Error('Expected error');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiClientError);
      expect((err as ApiClientError).errorCode).toBe('RESPONSE_TOO_LARGE');
    }
  });
});
