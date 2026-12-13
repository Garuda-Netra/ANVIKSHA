import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  AnvikshaApiClient,
  AnvikshaEndpoints,
  ApiClientError,
  consumePendingPkceHandshake,
  createAuthorizationRedirectUrl,
  exchangeOidcAuthorizationCode,
  loadFrontendRuntimeConfig,
  parseJwtExpiryMs,
  resolveOidcEndpoints,
  stashPendingPkceHandshake,
} from '../api';
import type { FrontendRuntimeConfig } from '../types/identity';
import type { AuthSessionState } from '../types/oidc';

export interface AuthContextValue {
  config: FrontendRuntimeConfig;
  auth: AuthSessionState;
  api: AnvikshaEndpoints;
  authenticateWithBearerToken: (token: string) => Promise<void>;
  startOidcPkceLogin: () => Promise<void>;
  refreshSession: () => Promise<void>;
  logout: (notice?: string) => void;
  clearError: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const INITIAL_AUTH_STATE: AuthSessionState = {
  status: 'unauthenticated',
  accessToken: null,
  idTokenPresent: false,
  expiresAtMs: null,
  session: null,
  error: null,
  mode: null,
};

export interface AuthProviderProps {
  children: ReactNode;
  runtimeConfig?: FrontendRuntimeConfig;
  fetchImpl?: typeof fetch;
  onExternalRedirect?: (url: string) => void;
}

export function AuthProvider({
  children,
  runtimeConfig,
  fetchImpl,
  onExternalRedirect,
}: AuthProviderProps) {
  const config = useMemo(
    () => runtimeConfig ?? loadFrontendRuntimeConfig(),
    [runtimeConfig],
  );

  const [auth, setAuth] = useState<AuthSessionState>(INITIAL_AUTH_STATE);
  const tokenRef = useRef<string | null>(null);

  const setExpiredOrUnauth = useCallback((nextStatus: 'unauthenticated' | 'expired', errorMsg: string | null) => {
    tokenRef.current = null;
    setAuth({
      status: nextStatus,
      accessToken: null,
      idTokenPresent: false,
      expiresAtMs: null,
      session: null,
      error: errorMsg,
      mode: null,
    });
  }, []);

  const api = useMemo(() => {
    const client = new AnvikshaApiClient({
      baseUrl: config.apiBaseUrl,
      timeoutMs: config.requestTimeoutMs,
      maxResponseBytes: config.maxResponseBytes,
      getToken: () => tokenRef.current,
      fetchImpl,
      onUnauthorized: () => {
        setExpiredOrUnauth(
          'expired',
          'Your OIDC bearer access token expired or was rejected by anvikshad (401 UNAUTHORIZED). Sign in again to continue.',
        );
      },
    });
    return new AnvikshaEndpoints(client);
  }, [config.apiBaseUrl, config.maxResponseBytes, config.requestTimeoutMs, fetchImpl, setExpiredOrUnauth]);

  const verifyTokenAndOpenSession = useCallback(
    async (
      rawToken: string,
      mode: 'oidc-pkce' | 'bearer-session',
      expiresAtOverrideMs?: number | null,
      idTokenPresent = false,
    ) => {
      const cleaned = rawToken.trim();
      if (!cleaned) {
        setExpiredOrUnauth('unauthenticated', 'Provide a non-empty OIDC bearer access token.');
        return;
      }

      tokenRef.current = cleaned;
      setAuth((prev) => ({
        ...prev,
        status: 'authenticating',
        accessToken: cleaned,
        error: null,
      }));

      try {
        const res = await api.getSession();
        if (!res.data.active) {
          setExpiredOrUnauth(
            'unauthenticated',
            'Authenticated identity is marked inactive in the investigator registry.',
          );
          return;
        }
        const parsedExp = expiresAtOverrideMs ?? parseJwtExpiryMs(cleaned);
        setAuth({
          status: 'authenticated',
          accessToken: cleaned,
          idTokenPresent,
          expiresAtMs: parsedExp,
          session: res.data,
          error: null,
          mode,
        });
      } catch (err) {
        const msg =
          err instanceof ApiClientError
            ? `${err.errorCode}: ${err.message}`
            : 'Unable to verify investigator session against the API.';
        setExpiredOrUnauth(
          err instanceof ApiClientError && err.status === 401 ? 'expired' : 'unauthenticated',
          msg,
        );
        throw err;
      }
    },
    [api, setExpiredOrUnauth],
  );

  const authenticateWithBearerToken = useCallback(
    async (token: string) => {
      await verifyTokenAndOpenSession(token, 'bearer-session');
    },
    [verifyTokenAndOpenSession],
  );

  const startOidcPkceLogin = useCallback(async () => {
    if (!config.oidc) {
      setAuth((prev) => ({
        ...prev,
        error:
          config.oidcConfigError ??
          'External OIDC PKCE endpoints are not configured (set VITE_OIDC_ISSUER_URL and VITE_OIDC_CLIENT_ID).',
      }));
      return;
    }

    setAuth((prev) => ({ ...prev, status: 'authenticating', error: null }));
    try {
      const metadata = await resolveOidcEndpoints(
        config.oidc,
        config.environment,
        fetchImpl,
      );
      const { authorizeUrl, handshake } = await createAuthorizationRedirectUrl(
        config.oidc,
        metadata,
      );
      stashPendingPkceHandshake(handshake);
      if (onExternalRedirect) {
        onExternalRedirect(authorizeUrl);
      } else {
        window.location.assign(authorizeUrl);
      }
    } catch (err) {
      setExpiredOrUnauth(
        'unauthenticated',
        err instanceof Error ? err.message : 'Unable to initialize OIDC PKCE login.',
      );
    }
  }, [config.environment, config.oidc, config.oidcConfigError, fetchImpl, onExternalRedirect, setExpiredOrUnauth]);

  const refreshSession = useCallback(async () => {
    const token = tokenRef.current;
    if (!token) return;
    await verifyTokenAndOpenSession(token, auth.mode ?? 'bearer-session', auth.expiresAtMs, auth.idTokenPresent);
  }, [auth.expiresAtMs, auth.idTokenPresent, auth.mode, verifyTokenAndOpenSession]);

  const logout = useCallback(
    (notice?: string) => {
      setExpiredOrUnauth('unauthenticated', notice ?? null);
    },
    [setExpiredOrUnauth],
  );

  const clearError = useCallback(() => {
    setAuth((prev) => ({ ...prev, error: null }));
  }, []);

  // Process OIDC PKCE redirect callback once if URL contains authorization code/error.
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const oauthError = url.searchParams.get('error');

    if (!code && !oauthError) return;

    // Immediately scrub OAuth parameters from address bar history.
    window.history.replaceState({}, document.title, '/');

    if (oauthError) {
      consumePendingPkceHandshake();
      const desc = url.searchParams.get('error_description') || oauthError;
      setExpiredOrUnauth('unauthenticated', `OIDC authorization denied: ${desc}`);
      return;
    }

    if (code && state) {
      const handshake = consumePendingPkceHandshake();
      if (!handshake) {
        setExpiredOrUnauth(
          'unauthenticated',
          'Missing or expired PKCE handshake state. Start OIDC login again.',
        );
        return;
      }
      setAuth((prev) => ({ ...prev, status: 'authenticating', error: null }));
      exchangeOidcAuthorizationCode({ code, returnedState: state, handshake }, fetchImpl)
        .then((tokens) => {
          const expMs =
            parseJwtExpiryMs(tokens.accessToken) ??
            (tokens.expiresInSecs ? Date.now() + tokens.expiresInSecs * 1000 : null);
          return verifyTokenAndOpenSession(
            tokens.accessToken,
            'oidc-pkce',
            expMs,
            tokens.hasIdToken,
          );
        })
        .catch((err) => {
          setExpiredOrUnauth(
            'unauthenticated',
            err instanceof Error ? err.message : 'OIDC PKCE callback exchange failed.',
          );
        });
    }
  }, [fetchImpl, setExpiredOrUnauth, verifyTokenAndOpenSession]);

  // Monitor client-observed JWT expiration so expired sessions lock safely without stale state.
  useEffect(() => {
    if (auth.status !== 'authenticated' || !auth.expiresAtMs) return;
    const checkExpiry = () => {
      if (auth.expiresAtMs && Date.now() >= auth.expiresAtMs) {
        setExpiredOrUnauth(
          'expired',
          'OIDC access token expiration timestamp reached. Re-authenticate to continue.',
        );
      }
    };
    const interval = window.setInterval(checkExpiry, 15_000);
    return () => window.clearInterval(interval);
  }, [auth.expiresAtMs, auth.status, setExpiredOrUnauth]);

  const value = useMemo<AuthContextValue>(
    () => ({
      config,
      auth,
      api,
      authenticateWithBearerToken,
      startOidcPkceLogin,
      refreshSession,
      logout,
      clearError,
    }),
    [
      api,
      auth,
      authenticateWithBearerToken,
      clearError,
      config,
      logout,
      refreshSession,
      startOidcPkceLogin,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuthSession(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuthSession must be used inside AuthProvider');
  }
  return ctx;
}
