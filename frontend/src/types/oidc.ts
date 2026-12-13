import type { SessionIdentityResponseDto } from './api';

export type ApiEnvironmentMode = 'development' | 'production' | 'test';

export interface OidcClientConfig {
  issuerUrl: string;
  clientId: string;
  scopes: string;
  redirectUri: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  endSessionEndpoint?: string;
  audience?: string;
  allowInsecureLocalhostHttp: boolean;
}

export type AuthStatus =
  | 'unauthenticated'
  | 'authenticating'
  | 'authenticated'
  | 'expired';

export interface AuthSessionState {
  status: AuthStatus;
  /** Strictly held in JS heap memory; NEVER persisted to localStorage or sessionStorage. */
  accessToken: string | null;
  idTokenPresent: boolean;
  expiresAtMs: number | null;
  session: SessionIdentityResponseDto | null;
  error: string | null;
  mode: 'oidc-pkce' | 'bearer-session' | null;
}
