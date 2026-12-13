import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ApiClientError } from '../../api';
import {
  CapabilityBoundaryNotice,
  ErrorAlert,
  LoadingState,
  ManuscriptCard,
  PageHeader,
} from '../../components/StateNotice';
import {
  FormField,
  ManuscriptButton,
  ManuscriptInput,
  ManuscriptSelect,
  ManuscriptTextarea,
} from '../../design-system/FormControls';
import { ManuscriptSeal } from '../../design-system/ManuscriptSeal';
import { useActiveCase, useAuthSession } from '../../hooks';
import type {
  GeneratedReportResponseDto,
  InvestigationResponseDto,
  RedactionPolicy,
  ReportFormat,
} from '../../types/api';
import type { NavSectionId } from '../../types/identity';
import { roleHasPermission } from '../../types/rbac';
import { RequireActiveCase } from '../shared/RequireActiveCase';
import {
  generateSafeId,
  validateDomainIdentifier,
} from '../shared/validation';

export function ReportsPage({
  onNavigate,
}: {
  onNavigate: (page: NavSectionId) => void;
}) {
  const { auth, api } = useAuthSession();
  const { activeCase } = useActiveCase();
  const canExport = roleHasPermission(auth.session?.role, 'REPORT_EXPORT');

  const [investigations, setInvestigations] = useState<InvestigationResponseDto[]>([]);
  const [selectedInvId, setSelectedInvId] = useState('');
  const [reportId, setReportId] = useState(() => generateSafeId('rpt'));
  const [format, setFormat] = useState<ReportFormat>('json');
  const [redactionPolicy, setRedactionPolicy] =
    useState<RedactionPolicy>('standard');
  const [notesText, setNotesText] = useState('');

  const [lookupReportId, setLookupReportId] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<GeneratedReportResponseDto | null>(null);

  const loadInvestigations = useCallback(async () => {
    if (!activeCase) return;
    try {
      const res = await api.listInvestigations(activeCase.id);
      setInvestigations(res.data);
      if (res.data.length > 0) {
        setSelectedInvId((cur) => cur || res.data[0].investigation_id);
      }
    } catch {
      /* Handled gracefully; investigator can still supply an ID directly. */
    }
  }, [activeCase, api]);

  useEffect(() => {
    setReport(null);
    setSelectedInvId('');
    if (activeCase) {
      void loadInvestigations();
    }
  }, [activeCase?.id, loadInvestigations]);

  if (!activeCase) {
    return (
      <div>
        <PageHeader
          sanskritLabel="प्रतिवेदन निर्माण · Evidence Reports"
          title="Investigation Reports"
          subtitle="Export versioned JSON, CSV, and sandboxed HTML reports with SHA-256 verification digests."
        />
        <RequireActiveCase featureName="Reports" onNavigate={onNavigate} />
      </div>
    );
  }

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    if (!canExport) return;
    setError(null);

    const rptErr = validateDomainIdentifier(reportId, 'Report ID');
    if (rptErr) {
      setError(rptErr);
      return;
    }
    const invErr = validateDomainIdentifier(selectedInvId, 'Investigation ID');
    if (invErr) {
      setError(invErr);
      return;
    }

    const notes = notesText
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);

    setLoading(true);
    try {
      const res = await api.generateReport(activeCase.id, {
        report_id: reportId.trim(),
        investigation_id: selectedInvId.trim(),
        format,
        redaction_policy: redactionPolicy,
        report_version: 1,
        notes: notes.length > 0 ? notes : undefined,
      });
      setReport(res.data);
      setReportId(generateSafeId('rpt'));
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Failed to generate investigation report.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleLookup = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const rptErr = validateDomainIdentifier(lookupReportId, 'Cached Report ID');
    if (rptErr) {
      setError(rptErr);
      return;
    }
    setLoading(true);
    try {
      const res = await api.getReport(activeCase.id, lookupReportId.trim());
      setReport(res.data);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : 'Unable to retrieve cached report.',
      );
    } finally {
      setLoading(false);
    }
  };

  const handleDownload = (artifact: GeneratedReportResponseDto) => {
    const blob = new Blob([artifact.body_text], {
      type: artifact.content_type,
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${artifact.report_id}.${artifact.format}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        sanskritLabel="प्रतिवेदन निर्माण · Evidence Reports"
        title="Investigation Reports & Structured Export"
        subtitle="Generates deterministic JSON, RFC-safe CSV, or XSS-escaped HTML reports bound to an investigation. SHA-256 digests verify artifact integrity, not cryptographic signing."
      />

      <div className="grid gap-5 lg:grid-cols-2">
        <ManuscriptCard
          title="Generate Investigation Report"
          subtitle="Requires REPORT_EXPORT permission (Admin, LeadInvestigator, Analyst)"
          badge={<ManuscriptSeal label={`CASE: ${activeCase.case_code}`} tone="gold" />}
        >
          {canExport ? (
            <form onSubmit={(e) => void handleGenerate(e)} className="space-y-3">
              <FormField id="rpt-inv-select" label="Target Investigation" required>
                {investigations.length > 0 ? (
                  <ManuscriptSelect
                    id="rpt-inv-select"
                    value={selectedInvId}
                    onChange={(e) => setSelectedInvId(e.target.value)}
                  >
                    {investigations.map((inv) => (
                      <option key={inv.investigation_id} value={inv.investigation_id}>
                        {inv.investigation_id} ({inv.mode} · {inv.status})
                      </option>
                    ))}
                  </ManuscriptSelect>
                ) : (
                  <ManuscriptInput
                    id="rpt-inv-select"
                    value={selectedInvId}
                    onChange={(e) => setSelectedInvId(e.target.value)}
                    placeholder="inv-..."
                  />
                )}
              </FormField>

              <div className="grid gap-3 sm:grid-cols-3">
                <FormField id="rpt-id" label="Report ID" required>
                  <ManuscriptInput
                    id="rpt-id"
                    value={reportId}
                    onChange={(e) => setReportId(e.target.value)}
                  />
                </FormField>

                <FormField id="rpt-format" label="Format" required>
                  <ManuscriptSelect
                    id="rpt-format"
                    value={format}
                    onChange={(e) => setFormat(e.target.value as ReportFormat)}
                  >
                    <option value="json">JSON (Schema v1)</option>
                    <option value="csv">CSV (Escaped)</option>
                    <option value="html">HTML (Escaped)</option>
                  </ManuscriptSelect>
                </FormField>

                <FormField id="rpt-redaction" label="Redaction Policy">
                  <ManuscriptSelect
                    id="rpt-redaction"
                    value={redactionPolicy}
                    onChange={(e) =>
                      setRedactionPolicy(e.target.value as RedactionPolicy)
                    }
                  >
                    <option value="standard">Standard</option>
                    <option value="strict">Strict</option>
                  </ManuscriptSelect>
                </FormField>
              </div>

              <FormField
                id="rpt-notes"
                label="Investigator Notes (Optional, one per line)"
              >
                <ManuscriptTextarea
                  id="rpt-notes"
                  rows={2}
                  value={notesText}
                  onChange={(e) => setNotesText(e.target.value)}
                  placeholder="Context or scope note (never paste secrets or private tokens)..."
                />
              </FormField>

              <ManuscriptButton type="submit" disabled={loading}>
                {loading ? 'Generating Report...' : 'Generate & Export Artifact'}
              </ManuscriptButton>
            </form>
          ) : (
            <p className="text-xs text-[#8B261D]">
              Read-only role ({auth.session?.role}): report generation (`REPORT_EXPORT`) is disabled. You may still fetch existing session-cached report IDs below.
            </p>
          )}
        </ManuscriptCard>

        <div className="space-y-4">
          <ManuscriptCard
            title="Retrieve Session-Cached Report"
            subtitle="Fetches previously generated reports in this API server session via GET /reports/{report_id}"
          >
            <form onSubmit={(e) => void handleLookup(e)} className="flex flex-wrap gap-2">
              <div className="min-w-[200px] flex-1">
                <ManuscriptInput
                  aria-label="Cached Report ID"
                  value={lookupReportId}
                  onChange={(e) => setLookupReportId(e.target.value)}
                  placeholder="rpt-..."
                />
              </div>
              <ManuscriptButton
                type="submit"
                variant="secondary"
                disabled={loading}
              >
                Fetch Cached Report
              </ManuscriptButton>
            </form>
          </ManuscriptCard>

          <CapabilityBoundaryNotice
            title="PDF Export Engine Deferred"
            summary="Structured JSON, CSV, and escaped HTML report artifacts are fully implemented. Binary PDF rendering remains deferred until a dedicated sandboxed PDF renderer crate is integrated."
            statusLabel="PDF EXPORT PLANNED"
          />
        </div>
      </div>

      {error ? <ErrorAlert message={error} /> : null}
      {loading ? <LoadingState label="Building report artifact and SHA-256 digest..." /> : null}

      {report ? (
        <ManuscriptCard
          title={`Report Artifact — ${report.report_id}.${report.format}`}
          subtitle={`Schema v${report.schema_version} · Investigation ${report.investigation_id}`}
          badge={
            <div className="flex flex-wrap items-center gap-2">
              <ManuscriptSeal
                label={report.contains_public_osint ? 'INCLUDES PUBLIC OSINT' : 'NO PUBLIC OSINT'}
                tone="neutral"
              />
              <ManuscriptSeal
                label={
                  report.contains_authorized_private
                    ? 'INCLUDES AUTHORIZED PRIVATE'
                    : 'NO PRIVATE RECORDS'
                }
                tone={report.contains_authorized_private ? 'restricted' : 'neutral'}
              />
              <ManuscriptButton size="sm" onClick={() => handleDownload(report)}>
                Download .{report.format}
              </ManuscriptButton>
            </div>
          }
        >
          <div className="mb-3 rounded border border-[#C2AC84] bg-[#EADEC4]/60 p-3 text-xs">
            <p className="font-forensic-mono break-all text-[#231914]">
              <strong>SHA-256:</strong> {report.sha256}
            </p>
            <p className="mt-1 text-[#5C4838]">{report.integrity_disclaimer}</p>
          </div>

          {report.format === 'html' ? (
            <iframe
              sandbox=""
              title={`Report Preview ${report.report_id}`}
              srcDoc={report.body_text}
              className="h-96 w-full rounded border border-[#C2AC84] bg-white"
            />
          ) : (
            <pre className="font-forensic-mono max-h-96 overflow-auto rounded border border-[#C2AC84] bg-[#FFFDF8] p-3 text-xs text-[#231914]">
              {report.body_text}
            </pre>
          )}
        </ManuscriptCard>
      ) : null}
    </div>
  );
}
