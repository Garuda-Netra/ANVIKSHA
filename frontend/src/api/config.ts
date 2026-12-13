import type {
  ApiEnvironmentMode,
  FrontendRuntimeConfig,
} from '../types/identity';

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB bounded read

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower === '[::1]'
  );
}

export function validateEndpointUrl(
  rawUrl: string,
  label: string,
  envMode: ApiEnvironmentMode,
  allowInsecureLocalhostHttp: boolean,
): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} is not a valid URL`);
  }

  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials`);
  }

  if (parsed.protocol === 'https:') {
    return trimmed.replace(/\/+$/, '');
  }

  if (
    parsed.protocol === 'http:' &&
    envMode !== 'production' &&
    allowInsecureLocalhostHttp &&
    isLoopbackHost(parsed.hostname)
  ) {
    return trimmed.replace(/\/+$/, '');
  }

  throw new Error(
    `${label} requires https:// (http:// is permitted only on localhost outside production)`,
  );
}

export function loadFrontendRuntimeConfig(
  env: Record<string, string | boolean | undefined> = import.meta.env,
): FrontendRuntimeConfig {
  const isProd = env.PROD === true || env.VITE_ANVIKSHA_ENV === 'production';
  const environment: ApiEnvironmentMode = isProd
    ? 'production'
    : env.MODE === 'test'
      ? 'test'
      : 'development';

  const allowInsecureLocalhostHttp =
    environment !== 'production' &&
    env.VITE_ALLOW_INSECURE_LOCALHOST_HTTP !== 'false';

  const rawApiBase =
    typeof env.VITE_API_BASE_URL === 'string'
      ? env.VITE_API_BASE_URL.trim()
      : '';

  let apiBaseUrl = '';
  if (rawApiBase) {
    apiBaseUrl = validateEndpointUrl(
      rawApiBase,
      'VITE_API_BASE_URL',
      environment,
      allowInsecureLocalhostHttp,
    );
  }

  const parsedTimeout = Number(env.VITE_API_TIMEOUT_MS);
  const requestTimeoutMs =
    Number.isFinite(parsedTimeout) && parsedTimeout >= 1000 && parsedTimeout <= 120_000
      ? parsedTimeout
      : DEFAULT_TIMEOUT_MS;

  return {
    environment,
    apiBaseUrl,
    requestTimeoutMs,
    maxResponseBytes: MAX_RESPONSE_BYTES,
  };
}
