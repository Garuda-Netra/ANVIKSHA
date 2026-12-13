import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { ApiClientError } from '../api';
import type { CaseResponseDto } from '../types/api';
import { useAuthSession } from './useAuthSession';

export interface ActiveCaseContextValue {
  cases: CaseResponseDto[];
  activeCaseId: string | null;
  activeCase: CaseResponseDto | null;
  loading: boolean;
  error: string | null;
  lastRequestId: string | null;
  selectCase: (caseId: string | null) => void;
  reloadCases: () => Promise<CaseResponseDto[]>;
  addOrUpdateCase: (item: CaseResponseDto, select?: boolean) => void;
}

const ActiveCaseContext = createContext<ActiveCaseContextValue | null>(null);

export function ActiveCaseProvider({ children }: { children: ReactNode }) {
  const { auth, api } = useAuthSession();
  const [cases, setCases] = useState<CaseResponseDto[]>([]);
  const [activeCaseId, setActiveCaseId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastRequestId, setLastRequestId] = useState<string | null>(null);

  const reloadCases = useCallback(async () => {
    if (auth.status !== 'authenticated') {
      setCases([]);
      setActiveCaseId(null);
      return [];
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.listCases();
      setLastRequestId(res.requestId);
      setCases(res.data);
      setActiveCaseId((current) => {
        if (current && res.data.some((c) => c.id === current)) {
          return current;
        }
        return res.data.length === 1 ? res.data[0].id : null;
      });
      return res.data;
    } catch (err) {
      const msg =
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Failed to load authorized cases.';
      setError(msg);
      return [];
    } finally {
      setLoading(false);
    }
  }, [api, auth.status]);

  // Clear or reload case state strictly when authenticated principal changes or logs out.
  useEffect(() => {
    if (auth.status === 'authenticated' && auth.session) {
      void reloadCases();
    } else {
      setCases([]);
      setActiveCaseId(null);
      setError(null);
    }
  }, [auth.session?.investigator_id, auth.status, reloadCases]);

  const selectCase = useCallback(
    (caseId: string | null) => {
      if (caseId === null) {
        setActiveCaseId(null);
        return;
      }
      if (cases.some((c) => c.id === caseId)) {
        setActiveCaseId(caseId);
      }
    },
    [cases],
  );

  const addOrUpdateCase = useCallback((item: CaseResponseDto, select = true) => {
    setCases((prev) => {
      const exists = prev.some((c) => c.id === item.id);
      if (exists) {
        return prev.map((c) => (c.id === item.id ? item : c));
      }
      return [item, ...prev];
    });
    if (select) {
      setActiveCaseId(item.id);
    }
  }, []);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === activeCaseId) ?? null,
    [activeCaseId, cases],
  );

  const value = useMemo<ActiveCaseContextValue>(
    () => ({
      cases,
      activeCaseId,
      activeCase,
      loading,
      error,
      lastRequestId,
      selectCase,
      reloadCases,
      addOrUpdateCase,
    }),
    [
      activeCase,
      activeCaseId,
      addOrUpdateCase,
      cases,
      error,
      lastRequestId,
      loading,
      reloadCases,
      selectCase,
    ],
  );

  return (
    <ActiveCaseContext.Provider value={value}>
      {children}
    </ActiveCaseContext.Provider>
  );
}

export function useActiveCase(): ActiveCaseContextValue {
  const ctx = useContext(ActiveCaseContext);
  if (!ctx) {
    throw new Error('useActiveCase must be used inside ActiveCaseProvider');
  }
  return ctx;
}
