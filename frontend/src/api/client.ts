import type { ApiErrorEnvelope, ApiSuccessEnvelope } from '../types/api';

export class ApiClientError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly requestId: string | null;
  readonly isTimeout: boolean;
  readonly isCancelled: boolean;

  constructor(params: {
    status: number;
    errorCode: string;
    message: string;
    requestId?: string | null;
    isTimeout?: boolean;
    isCancelled?: boolean;
  }) {
    super(params.message);
    this.name = 'ApiClientError';
    this.status = params.status;
    this.errorCode = params.errorCode;
    this.requestId = params.requestId ?? null;
    this.isTimeout = params.isTimeout ?? false;
    this.isCancelled = params.isCancelled ?? false;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isConflict(): boolean {
    return this.status === 409;
  }
}

export interface ApiClientOptions {
  baseUrl: string;
  timeoutMs: number;
  maxResponseBytes: number;
  getToken: () => string | null;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  requiresAuth?: boolean;
}

function isSuccessEnvelope<T>(payload: unknown): payload is ApiSuccessEnvelope<T> {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    'success' in payload &&
    (payload as { success: unknown }).success === true &&
    'data' in payload
  );
}

function isErrorEnvelope(payload: unknown): payload is ApiErrorEnvelope {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    'success' in payload &&
    (payload as { success: unknown }).success === false &&
    'error_code' in payload &&
    'message' in payload
  );
}

export class AnvikshaApiClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly getToken: () => string | null;
  private readonly onUnauthorized?: () => void;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ApiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs;
    this.maxResponseBytes = options.maxResponseBytes;
    this.getToken = options.getToken;
    this.onUnauthorized = options.onUnauthorized;
    this.fetchImpl = options.fetchImpl ?? ((...args) => fetch(...args));
  }

  async request<T>(
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
    options: RequestOptions = {},
  ): Promise<{ data: T; requestId: string | null; status: number }> {
    const requiresAuth = options.requiresAuth ?? true;
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };

    if (requiresAuth) {
      const token = this.getToken()?.trim() ?? '';
      if (!token) {
        throw new ApiClientError({
          status: 401,
          errorCode: 'UNAUTHENTICATED',
          message: 'Active investigator session required before calling this endpoint.',
        });
      }
      headers.Authorization = `Bearer ${token}`;
    }

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const controller = new AbortController();
    let timedOut = false;
    const timeoutDuration = options.timeoutMs ?? this.timeoutMs;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutDuration);

    const onExternalAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        clearTimeout(timer);
        throw new ApiClientError({
          status: 0,
          errorCode: 'REQUEST_CANCELLED',
          message: 'Investigation request was cancelled before transmission.',
          isCancelled: true,
        });
      }
      options.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const url = `${this.baseUrl}${path.startsWith('/') ? path : `/${path}`}`;
      const response = await this.fetchImpl(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: controller.signal,
      });

      const headerReqId = response.headers.get('x-request-id');
      const contentLengthHeader = response.headers.get('content-length');
      if (contentLengthHeader) {
        const len = Number(contentLengthHeader);
        if (Number.isFinite(len) && len > this.maxResponseBytes) {
          throw new ApiClientError({
            status: response.status,
            errorCode: 'RESPONSE_TOO_LARGE',
            message: 'Backend response exceeded client safety size limit.',
            requestId: headerReqId,
          });
        }
      }

      const text = await response.text();
      if (text.length > this.maxResponseBytes) {
        throw new ApiClientError({
          status: response.status,
          errorCode: 'RESPONSE_TOO_LARGE',
          message: 'Backend response exceeded client safety size limit.',
          requestId: headerReqId,
        });
      }

      let parsed: unknown;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        throw new ApiClientError({
          status: response.status,
          errorCode: 'INVALID_SERVER_RESPONSE',
          message: `Server returned non-JSON payload (HTTP ${response.status}).`,
          requestId: headerReqId,
        });
      }

      if (response.status === 401 && requiresAuth) {
        this.onUnauthorized?.();
      }

      if (isSuccessEnvelope<T>(parsed)) {
        return {
          data: parsed.data,
          requestId: parsed.request_id || headerReqId,
          status: response.status,
        };
      }

      if (isErrorEnvelope(parsed)) {
        throw new ApiClientError({
          status: response.status,
          errorCode: parsed.error_code,
          message: parsed.message,
          requestId: parsed.request_id || headerReqId,
        });
      }

      throw new ApiClientError({
        status: response.status,
        errorCode: response.ok ? 'UNEXPECTED_ENVELOPE' : 'HTTP_ERROR',
        message: `Unexpected API response format (HTTP ${response.status}).`,
        requestId: headerReqId,
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        throw err;
      }
      if (err instanceof Error && err.name === 'AbortError') {
        if (timedOut) {
          throw new ApiClientError({
            status: 408,
            errorCode: 'CLIENT_TIMEOUT',
            message: `Request exceeded ${Math.round(timeoutDuration / 1000)}s timeout without response.`,
            isTimeout: true,
          });
        }
        throw new ApiClientError({
          status: 0,
          errorCode: 'REQUEST_CANCELLED',
          message: 'Request was cancelled by investigator.',
          isCancelled: true,
        });
      }
      throw new ApiClientError({
        status: 0,
        errorCode: 'NETWORK_UNAVAILABLE',
        message:
          'Unable to reach the ANVIKSHA API server. Confirm `anvikshad` is running and TLS/proxy configuration is valid.',
      });
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onExternalAbort);
    }
  }
}
