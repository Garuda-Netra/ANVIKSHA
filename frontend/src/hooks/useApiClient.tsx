import {
  createContext,
  useContext,
  useMemo,
  type ReactNode,
} from 'react';
import {
  AnvikshaApiClient,
  AnvikshaEndpoints,
  loadFrontendRuntimeConfig,
} from '../api';
import type { FrontendRuntimeConfig } from '../types/identity';

export interface ApiContextValue {
  config: FrontendRuntimeConfig;
  api: AnvikshaEndpoints;
}

const ApiContext = createContext<ApiContextValue | null>(null);

export interface ApiProviderProps {
  children: ReactNode;
  runtimeConfig?: FrontendRuntimeConfig;
  fetchImpl?: typeof fetch;
}

export function ApiProvider({
  children,
  runtimeConfig,
  fetchImpl,
}: ApiProviderProps) {
  const config = useMemo(
    () => runtimeConfig ?? loadFrontendRuntimeConfig(),
    [runtimeConfig],
  );

  const api = useMemo(() => {
    const client = new AnvikshaApiClient({
      baseUrl: config.apiBaseUrl,
      timeoutMs: config.requestTimeoutMs,
      maxResponseBytes: config.maxResponseBytes,
      fetchImpl,
    });
    return new AnvikshaEndpoints(client);
  }, [config.apiBaseUrl, config.requestTimeoutMs, config.maxResponseBytes, fetchImpl]);

  const value = useMemo<ApiContextValue>(
    () => ({
      config,
      api,
    }),
    [config, api],
  );

  return <ApiContext.Provider value={value}>{children}</ApiContext.Provider>;
}

export function useApiClient(): ApiContextValue {
  const ctx = useContext(ApiContext);
  if (!ctx) {
    throw new Error('useApiClient must be used inside ApiProvider');
  }
  return ctx;
}
