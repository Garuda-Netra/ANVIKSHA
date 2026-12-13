import type { FrontendRuntimeConfig } from '../types/identity';
import type { ApiEnvironmentMode, OidcClientConfig } from '../types/oidc';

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
  currentOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:5173',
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

  const issuerRaw =
    typeof env.VITE_OIDC_ISSUER_URL === 'string'
      ? env.VITE_OIDC_ISSUER_URL.trim()
      : '';
  const clientIdRaw =
    typeof env.VITE_OIDC_CLIENT_ID === 'string'
      ? env.VITE_OIDC_CLIENT_ID.trim()
      : '';

  let oidc: OidcClientConfig | null = null;
  let oidcConfigError: string | null = null;

  if (issuerRaw || clientIdRaw) {
    if (!issuerRaw || !clientIdRaw) {
      oidcConfigError =
        'Both VITE_OIDC_ISSUER_URL and VITE_OIDC_CLIENT_ID must be set to enable browser OIDC PKCE login.';
    } else {
      try {
        const issuerUrl = validateEndpointUrl(
          issuerRaw,
          'VITE_OIDC_ISSUER_URL',
          environment,
          allowInsecureLocalhostHttp,
        );
        const redirectRaw =
          typeof env.VITE_OIDC_REDIRECT_URI === 'string' &&
          env.VITE_OIDC_REDIRECT_URI.trim()
            ? env.VITE_OIDC_REDIRECT_URI.trim()
            : `${currentOrigin.replace(/\/+$/, '')}/auth/callback`;
        const redirectUri = validateEndpointUrl(
          redirectRaw,
          'VITE_OIDC_REDIRECT_URI',
          environment,
          allowInsecureLocalhostHttp,
        );

        const authorizationEndpoint =
          typeof env.VITE_OIDC_AUTHORIZE_URL === 'string' &&
          env.VITE_OIDC_AUTHORIZE_URL.trim()
            ? validateEndpointUrl(
                env.VITE_OIDC_AUTHORIZE_URL,
                'VITE_OIDC_AUTHORIZE_URL',
                environment,
                allowInsecureLocalhostHttp,
              )
            : undefined;

        const tokenEndpoint =
          typeof env.VITE_OIDC_TOKEN_URL === 'string' &&
          env.VITE_OIDC_TOKEN_URL.trim()
            ? validateEndpointUrl(
                env.VITE_OIDC_TOKEN_URL,
                'VITE_OIDC_TOKEN_URL',
                environment,
                allowInsecureLocalhostHttp,
              )
            : undefined;

        const endSessionEndpoint =
          typeof env.VITE_OIDC_END_SESSION_URL === 'string' &&
          env.VITE_OIDC_END_SESSION_URL.trim()
            ? validateEndpointUrl(
                env.VITE_OIDC_END_SESSION_URL,
                'VITE_OIDC_END_SESSION_URL',
                environment,
                allowInsecureLocalhostHttp,
              )
            : undefined;

        oidc = {
          issuerUrl,
          clientId: clientIdRaw,
          scopes:
            typeof env.VITE_OIDC_SCOPES === 'string' &&
            env.VITE_OIDC_SCOPES.trim()
              ? env.VITE_OIDC_SCOPES.trim()
              : 'openid profile',
          redirectUri,
          authorizationEndpoint,
          tokenEndpoint,
          endSessionEndpoint,
          audience:
            typeof env.VITE_OIDC_AUDIENCE === 'string' &&
            env.VITE_OIDC_AUDIENCE.trim()
              ? env.VITE_OIDC_AUDIENCE.trim()
              : undefined,
          allowInsecureLocalhostHttp,
        };
      } catch (err) {
        oidcConfigError =
          err instanceof Error
            ? err.message
            : 'Invalid frontend OIDC configuration.';
      }
    }
  }

  return {
    environment,
    apiBaseUrl,
    requestTimeoutMs,
    maxResponseBytes: MAX_RESPONSE_BYTES,
    oidc,
    oidcConfigError,
  };
}
