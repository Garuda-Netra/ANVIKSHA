import { useEffect, useState, type FormEvent } from 'react';
import emblemUrl from '../assets/manuscript-emblem.svg';
import { ApiClientError } from '../api';
import { ErrorAlert, ManuscriptCard } from '../components/StateNotice';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
} from '../design-system/FormControls';
import { ManuscriptSeal } from '../design-system/ManuscriptSeal';
import { useAuthSession } from '../hooks';
import type { HealthResponseDto } from '../types/api';
import { ANVIKSHA_IDENTITY } from '../types/identity';

export function AuthGate() {
  const {
    config,
    auth,
    api,
    authenticateWithBearerToken,
    startOidcPkceLogin,
    clearError,
  } = useAuthSession();

  const [bearerInput, setBearerInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [health, setHealth] = useState<HealthResponseDto | null>(null);
  const [healthErr, setHealthErr] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .health()
      .then((res) => {
        if (active) {
          setHealth(res.data);
          setHealthErr(null);
        }
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiClientError && err.status === 503) {
          setHealth({
            status: 'degraded',
            service: 'anviksha-api',
            version: 'unknown',
            database_status: 'unavailable',
          });
          return;
        }
        setHealthErr(
          err instanceof Error
            ? err.message
            : 'Unable to reach /api/v1/health endpoint.',
        );
      });
    return () => {
      active = false;
    };
  }, [api]);

  const handleBearerSubmit = async (e: FormEvent) => {
    e.preventDefault();
    clearError();
    if (!bearerInput.trim()) return;
    setSubmitting(true);
    try {
      await authenticateWithBearerToken(bearerInput);
      setBearerInput('');
    } catch {
      // Handled via auth.error inside AuthProvider
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-10">
      <div className="w-full max-w-2xl space-y-6">
        <header className="manuscript-panel rounded-md p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-4">
              <img
                src={emblemUrl}
                alt="ANVIKSHA Seal"
                className="h-14 w-14 shrink-0"
              />
              <div>
                <p className="text-[11px] font-semibold tracking-[0.2em] text-[#8C6239] uppercase">
                  {ANVIKSHA_IDENTITY.tagline}
                </p>
                <h1 className="font-display-serif text-3xl font-semibold text-[#231914]">
                  {ANVIKSHA_IDENTITY.name}{' '}
                  <span className="font-normal text-[#5C4838]">
                    ({ANVIKSHA_IDENTITY.devanagariName})
                  </span>
                </h1>
                <p className="mt-1 text-xs text-[#5C4838]">
                  {ANVIKSHA_IDENTITY.motto} —{' '}
                  <span className="italic">{ANVIKSHA_IDENTITY.mottoEnglish}</span>
                </p>
              </div>
            </div>

            <div>
              {health ? (
                <ManuscriptSeal
                  label={`API: ${health.status} · DB: ${health.database_status}`}
                  tone={health.status === 'healthy' ? 'verified' : 'restricted'}
                />
              ) : (
                <ManuscriptSeal label="API: CHECKING" tone="unavailable" />
              )}
            </div>
          </div>

          {healthErr ? (
            <p className="mt-3 text-xs text-[#8B261D]">
              Backend connectivity notice: {healthErr}
            </p>
          ) : null}
        </header>

        <ManuscriptCard
          title={
            auth.status === 'expired'
              ? 'Session Expired — Re-Authenticate Investigator'
              : 'Investigator Authentication (Fail-Closed OIDC Boundary)'
          }
          subtitle="Protected routes require a server-verified OIDC JWT bearer token mapped in ANVIKSHA PostgreSQL/SQLite. No client secrets or localStorage persistence are permitted."
          badge={<ManuscriptSeal label="IN-MEMORY SESSION ONLY" tone="gold" />}
        >
          {auth.error ? (
            <div className="mb-4">
              <ErrorAlert
                title={
                  auth.status === 'expired'
                    ? 'Session Expired'
                    : 'Authentication Failed'
                }
                message={auth.error}
              />
            </div>
          ) : null}

          <div className="space-y-5">
            {config.oidc ? (
              <div className="rounded border border-[#C2AC84] bg-[#FFFDF8] p-4">
                <h3 className="text-sm font-semibold text-[#231914]">
                  External OIDC Identity Provider (Authorization Code + S256 PKCE)
                </h3>
                <p className="font-forensic-mono mt-1 text-xs text-[#5C4838]">
                  Issuer: {config.oidc.issuerUrl} · Client ID: {config.oidc.clientId}
                </p>
                <div className="mt-3">
                  <ManuscriptButton
                    disabled={auth.status === 'authenticating'}
                    onClick={() => void startOidcPkceLogin()}
                  >
                    {auth.status === 'authenticating'
                      ? 'Preparing OIDC PKCE Flow...'
                      : 'Sign In via OIDC Provider'}
                  </ManuscriptButton>
                </div>
              </div>
            ) : (
              <div className="rounded border border-[#C2AC84]/70 bg-[#EADEC4]/55 p-3.5 text-xs text-[#5C4838]">
                <strong className="text-[#231914]">
                  OIDC Browser PKCE Endpoints Not Configured:
                </strong>{' '}
                {config.oidcConfigError ??
                  'Set VITE_OIDC_ISSUER_URL and VITE_OIDC_CLIENT_ID when building or running Vite to enable one-click browser redirect login.'}
              </div>
            )}

            <form
              onSubmit={(e) => void handleBearerSubmit(e)}
              className="space-y-3 border-t border-[#C2AC84]/60 pt-4"
            >
              <FormField
                id="oidc-bearer-input"
                label="Verified OIDC Bearer Access Token"
                hint="Validated directly by anvikshad against trusted JWKS & investigator_oidc_mappings via GET /api/v1/auth/session. Stored strictly in JavaScript tab memory."
              >
                <ManuscriptInput
                  id="oidc-bearer-input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={bearerInput}
                  onChange={(e) => setBearerInput(e.target.value)}
                  placeholder="Paste short-lived OIDC JWT access token..."
                />
              </FormField>

              <ManuscriptButton
                type="submit"
                variant={config.oidc ? 'secondary' : 'primary'}
                disabled={submitting || auth.status === 'authenticating' || !bearerInput.trim()}
              >
                {submitting || auth.status === 'authenticating'
                  ? 'Verifying with anvikshad...'
                  : 'Verify & Open Session'}
              </ManuscriptButton>
            </form>
          </div>
        </ManuscriptCard>

        <footer className="text-center text-xs text-[#5C4838]">
          Authorized OSINT & digital forensics workspace. Never bypass authentication, scrape private accounts without authority, or invent unverified findings.
        </footer>
      </div>
    </div>
  );
}
