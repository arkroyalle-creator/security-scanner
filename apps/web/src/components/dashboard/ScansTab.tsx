"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Download,
  FileText,
  Loader2,
  RefreshCw,
  StopCircle,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { StatusBadge } from "@/components/StatusBadge";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import {
  ApiError,
  cancelScan,
  downloadScanReportPdf,
  listScans,
} from "@/lib/api-client";
import type {
  DomainRecord,
  ScanJobRecord,
  WorkspaceCredentials,
} from "@/lib/types";

interface ScansTabProps {
  credentials: WorkspaceCredentials;
  domains: DomainRecord[];
  refreshSignal: number;
}

export function ScansTab({
  credentials,
  domains,
  refreshSignal,
}: ScansTabProps) {
  const [scans, setScans] = useState<ScanJobRecord[]>([]);
  const [domainFilter, setDomainFilter] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const domainById = new Map(domains.map((d) => [d.id, d.hostname]));
  const trendDomainId = domainFilter || domains[0]?.id || "";

  const fetchScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listScans(credentials, domainFilter || undefined);
      setScans(res.items);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load scans."));
    } finally {
      setLoading(false);
    }
  }, [credentials, domainFilter]);

  useEffect(() => {
    void fetchScans();
  }, [fetchScans, refreshSignal]);

  async function handleCancel(scanId: string) {
    setBusyId(scanId);
    setError(null);
    try {
      await cancelScan(credentials, scanId);
      await fetchScans();
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to cancel scan."));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDownloadPdf(scanId: string) {
    setBusyId(scanId);
    setError(null);
    try {
      const { blob, filename } = await downloadScanReportPdf(
        credentials,
        scanId,
      );
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("PDF report download failed."),
      );
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-sm font-semibold text-slate-100">
            Scan History &amp; Executive PDF Reports
          </h2>
          <select
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            aria-label="Filter scans by domain"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">All Domains</option>
            {domains.map((d) => (
              <option key={d.id} value={d.id}>
                {d.hostname}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => void fetchScans()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          <span>Refresh</span>
        </button>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {trendDomainId && (
        <ScoreTrendChart
          credentials={credentials}
          domainId={trendDomainId}
          refreshSignal={refreshSignal}
        />
      )}

      {loading && scans.length === 0 ? (
        <div className="h-40 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : scans.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <FileText className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            No scans recorded yet.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Verify a domain in the Domains tab and click Run Scan to queue a worker job.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-[#0B1120]/95">
          <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
            <thead className="bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3 text-start">Domain / Scan ID</th>
                <th className="px-4 py-3 text-start">Status</th>
                <th className="px-4 py-3 text-start">Score</th>
                <th className="px-4 py-3 text-start">Findings</th>
                <th className="px-4 py-3 text-start">Created</th>
                <th className="px-4 py-3 text-end">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {scans.map((scan) => {
                const isBusy = busyId === scan.id;
                const canCancel =
                  scan.status === "queued" || scan.status === "running";
                const canDownloadPdf =
                  scan.status === "completed" || scan.status === "partial";
                const sum = scan.findings_summary || {};
                const hostLabel =
                  domainById.get(scan.domain_id) ?? scan.domain_id.slice(0, 8);

                return (
                  <tr
                    key={scan.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5">
                      <div className="font-mono font-semibold text-slate-100">
                        {hostLabel}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {scan.id.slice(0, 12)} · {scan.trigger_type}
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <StatusBadge status={scan.status} />
                      {scan.error_code && (
                        <div className="mt-1 font-mono text-[10px] text-rose-400">
                          {scan.error_code}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 font-mono font-bold">
                      {scan.score !== null ? (
                        <span
                          className={
                            scan.score >= 85
                              ? "text-emerald-400"
                              : scan.score >= 60
                                ? "text-amber-400"
                                : "text-rose-400"
                          }
                        >
                          {scan.score}/100
                        </span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap gap-1 font-mono text-[11px]">
                        <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-rose-300">
                          C:{sum.critical ?? 0}
                        </span>
                        <span className="rounded bg-orange-500/15 px-1.5 py-0.5 text-orange-300">
                          H:{sum.high ?? 0}
                        </span>
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-300">
                          M:{sum.medium ?? 0}
                        </span>
                        <span className="rounded bg-sky-500/15 px-1.5 py-0.5 text-sky-300">
                          L:{sum.low ?? 0}
                        </span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                          I:{sum.info ?? 0}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      <div>{new Date(scan.created_at).toLocaleString()}</div>
                      {scan.completed_at && (
                        <div className="text-[11px] text-slate-500">
                          Done {new Date(scan.completed_at).toLocaleTimeString()}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-end">
                      <div className="inline-flex items-center gap-2">
                        {canCancel && (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleCancel(scan.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <StopCircle className="h-3.5 w-3.5" />
                            )}
                            <span>Cancel</span>
                          </button>
                        )}
                        {canDownloadPdf && (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleDownloadPdf(scan.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25 disabled:opacity-50"
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Download className="h-3.5 w-3.5" />
                            )}
                            <span>Download PDF</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
