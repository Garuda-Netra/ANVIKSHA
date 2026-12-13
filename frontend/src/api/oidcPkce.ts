import type { ApiEnvironmentMode, OidcClientConfig } from '../types/oidc';
import { validateEndpointUrl } from './config';

/**
 * Ephemeral PKCE handshake storage prefix used ONLY between authorization redirect
 * initiation and callback return. Access tokens and ID tokens are NEVER persisted
 * in localStorage or sessionStorage.
 */
const PKCE_HANDSHAKE_WINDOW_PREFIX = 'ANVIKSHA_PKCE:';

export interface PkceHandshakeState {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  issuerUrl: string;
  clientId: string;
  tokenEndpoint: string;
  createdAtMs: number;
}

export interface DiscoveredOidcMetadata {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  endSessionEndpoint?: string;
}

export interface OidcTokenExchangeResult {
  accessToken: string;
  tokenType: string;
  expiresInSecs?: number;
  hasIdToken: boolean;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateRandomUrlSafe(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function derivePkceChallengeS256(verifier: string): Promise<string> {
  if (!crypto?.subtle) {
    throw new Error(
      'WebCrypto SubtleCrypto is unavailable in this browser context (HTTPS or localhost required).',
    );
  }
  const encoded = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return toBase64Url(new Uint8Array(digest));
}

export function parseJwtExpiryMs(jwt: string): number | null {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;
  try {
    const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = atob(padded.padEnd(Math.ceil(padded.length / 4) * 4, '='));
    const payload = JSON.parse(json) as { exp?: unknown };
    if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
      return payload.exp * 1000;
    }
    return null;
  } catch {
    return null;
  }
}

export async function resolveOidcEndpoints(
  config: OidcClientConfig,
  envMode: ApiEnvironmentMode,
  fetchImpl: typeof fetch = (...args) => fetch(...args),
): Promise<DiscoveredOidcMetadata> {
  if (config.authorizationEndpoint && config.tokenEndpoint) {
    return {
      issuer: config.issuerUrl,
      authorizationEndpoint: config.authorizationEndpoint,
      tokenEndpoint: config.tokenEndpoint,
      endSessionEndpoint: config.endSessionEndpoint,
    };
  }

  const discoveryUrl = `${config.issuerUrl.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  const resp = await fetchImpl(discoveryUrl, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store',
  });
  if (!resp.ok) {
    throw new Error(
      `OIDC discovery endpoint returned HTTP ${resp.status}; verify provider CORS and availability.`,
    );
  }
  const doc = (await resp.json()) as Record<string, unknown>;
  if (typeof doc.issuer !== 'string' || doc.issuer.replace(/\/+$/, '') !== config.issuerUrl.replace(/\/+$/, '')) {
    throw new Error('OIDC discovery issuer mismatch against configured VITE_OIDC_ISSUER_URL.');
  }
  if (
    typeof doc.authorization_endpoint !== 'string' ||
    typeof doc.token_endpoint !== 'string'
  ) {
    throw new Error('OIDC discovery document missing required authorization or token endpoints.');
  }

  const authorizationEndpoint = validateEndpointUrl(
    doc.authorization_endpoint,
    'OIDC authorization_endpoint',
    envMode,
    config.allowInsecureLocalhostHttp,
  );
  const tokenEndpoint = validateEndpointUrl(
    doc.token_endpoint,
    'OIDC token_endpoint',
    envMode,
    config.allowInsecureLocalhostHttp,
  );
  const endSessionEndpoint =
    typeof doc.end_session_endpoint === 'string' && doc.end_session_endpoint.trim()
      ? validateEndpointUrl(
          doc.end_session_endpoint,
          'OIDC end_session_endpoint',
          envMode,
          config.allowInsecureLocalhostHttp,
        )
      : config.endSessionEndpoint;

  return {
    issuer: config.issuerUrl,
    authorizationEndpoint,
    tokenEndpoint,
    endSessionEndpoint,
  };
}

export async function createAuthorizationRedirectUrl(
  config: OidcClientConfig,
  metadata: DiscoveredOidcMetadata,
): Promise<{ authorizeUrl: string; handshake: PkceHandshakeState }> {
  const codeVerifier = generateRandomUrlSafe(32);
  const codeChallenge = await derivePkceChallengeS256(codeVerifier);
  const state = generateRandomUrlSafe(24);
  const nonce = generateRandomUrlSafe(24);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: config.scopes,
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  });
  if (config.audience) {
    params.set('audience', config.audience);
  }

  const handshake: PkceHandshakeState = {
    state,
    nonce,
    codeVerifier,
    redirectUri: config.redirectUri,
    issuerUrl: config.issuerUrl,
    clientId: config.clientId,
    tokenEndpoint: metadata.tokenEndpoint,
    createdAtMs: Date.now(),
  };

  return {
    authorizeUrl: `${metadata.authorizationEndpoint}?${params.toString()}`,
    handshake,
  };
}

/**
 * Saves ONLY pre-token PKCE handshake data inside window.name during full-page OIDC redirect.
 * Access tokens never touch localStorage, sessionStorage, or window.name.
 */
export function stashPendingPkceHandshake(handshake: PkceHandshakeState): void {
  if (typeof window === 'undefined') return;
  window.name = `${PKCE_HANDSHAKE_WINDOW_PREFIX}${JSON.stringify(handshake)}`;
}

export function consumePendingPkceHandshake(): PkceHandshakeState | null {
  if (typeof window === 'undefined') return null;
  const raw = window.name;
  if (!raw.startsWith(PKCE_HANDSHAKE_WINDOW_PREFIX)) return null;
  window.name = '';
  try {
    const parsed = JSON.parse(
      raw.slice(PKCE_HANDSHAKE_WINDOW_PREFIX.length),
    ) as PkceHandshakeState;
    if (
      !parsed ||
      typeof parsed.state !== 'string' ||
      typeof parsed.codeVerifier !== 'string' ||
      Date.now() - parsed.createdAtMs > 10 * 60 * 1000
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function exchangeOidcAuthorizationCode(
  params: {
    code: string;
    returnedState: string;
    handshake: PkceHandshakeState;
  },
  fetchImpl: typeof fetch = (...args) => fetch(...args),
): Promise<OidcTokenExchangeResult> {
  if (!params.code.trim()) {
    throw new Error('Missing OIDC authorization code in callback URL.');
  }
  if (params.returnedState !== params.handshake.state) {
    throw new Error('OIDC callback state mismatch; authorization aborted cleanly.');
  }

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: params.handshake.clientId,
    code: params.code,
    redirect_uri: params.handshake.redirectUri,
    code_verifier: params.handshake.codeVerifier,
  });

  const resp = await fetchImpl(params.handshake.tokenEndpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store',
  });

  const payload = (await resp.json().catch(() => null)) as Record<
    string,
    unknown
  > | null;

  if (!resp.ok || !payload) {
    const desc =
      payload && typeof payload.error_description === 'string'
        ? payload.error_description
        : `HTTP ${resp.status}`;
    throw new Error(`OIDC token exchange failed: ${desc}`);
  }

  if (typeof payload.access_token !== 'string' || !payload.access_token.trim()) {
    throw new Error('OIDC token response did not contain a valid access_token.');
  }

  return {
    accessToken: payload.access_token,
    tokenType:
      typeof payload.token_type === 'string' ? payload.token_type : 'Bearer',
    expiresInSecs:
      typeof payload.expires_in === 'number' ? payload.expires_in : undefined,
    hasIdToken: typeof payload.id_token === 'string' && payload.id_token.length > 0,
  };
}
