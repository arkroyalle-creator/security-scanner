"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Download,
  FileCode2,
  FileText,
  Loader2,
  Radio,
  RefreshCw,
  StopCircle,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { StatusBadge } from "@/components/StatusBadge";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import {
  ApiError,
  cancelScan,
  downloadScanReportPdf,
  downloadScanSarif,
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

const ACTIVE_STATUSES: ReadonlySet<string> = new Set([
  "pending",
  "verifying_dns",
  "queued",
  "running",
  "recon_running",
  "scan_running",
  "diff_computing",
  "ai_triaging",
  "report_generating",
]);

const PHASE_PROGRESS: Record<string, number> = {
  pending: 8,
  verifying_dns: 18,
  queued: 28,
  recon_running: 42,
  running: 55,
  scan_running: 60,
  diff_computing: 74,
  ai_triaging: 86,
  report_generating: 95,
};

const POLL_INTERVAL_MS = 4000;

export function ScansTab({
  credentials,
  domains,
  refreshSignal,
}: ScansTabProps) {
  const { dict } = useLanguage();
  const [scans, setScans] = useState<ScanJobRecord[]>([]);
  const [domainFilter, setDomainFilter] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [completedTick, setCompletedTick] = useState(0);
  const prevStatusesRef = useRef<Map<string, string>>(new Map());

  const domainById = new Map(domains.map((d) => [d.id, d.hostname]));
  const trendDomainId = domainFilter || domains[0]?.id || "";
  const hasActiveScans = scans.some((s) =>
    ACTIVE_STATUSES.has(s.status.toLowerCase()),
  );

  const fetchScans = useCallback(
    async (silent = false) => {
      if (!silent) {
        setLoading(true);
        setError(null);
      }
      try {
        const res = await listScans(credentials, domainFilter || undefined);
        const prevMap = prevStatusesRef.current;
        let transitionedToCompleted = false;
        const nextMap = new Map<string, string>();
        for (const item of res.items) {
          const prevStatus = prevMap.get(item.id);
          if (
            prevStatus &&
            ACTIVE_STATUSES.has(prevStatus.toLowerCase()) &&
            item.status.toLowerCase() === "completed"
          ) {
            transitionedToCompleted = true;
          }
          nextMap.set(item.id, item.status);
        }
        prevStatusesRef.current = nextMap;
        setScans(res.items);
        if (transitionedToCompleted) {
          setCompletedTick((n) => n + 1);
        }
      } catch (err) {
        if (!silent) {
          setError(
            err instanceof Error ? err : new Error("Failed to load scans."),
          );
        }
      } finally {
        if (!silent) {
          setLoading(false);
        }
      }
    },
    [credentials, domainFilter],
  );

  useEffect(() => {
    void fetchScans(false);
  }, [fetchScans, refreshSignal]);

  useEffect(() => {
    if (!hasActiveScans) return;
    const timer = window.setInterval(() => {
      void fetchScans(true);
    }, POLL_INTERVAL_MS);
    return () => {
      window.clearInterval(timer);
    };
  }, [hasActiveScans, fetchScans]);

  async function handleCancel(scanId: string) {
    setBusyAction(`cancel:${scanId}`);
    setError(null);
    try {
      await cancelScan(credentials, scanId);
      await fetchScans(false);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to cancel scan."));
    } finally {
      setBusyAction(null);
    }
  }

  function triggerBlobDownload(blob: Blob, filename: string) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function handleDownloadPdf(scanId: string) {
    setBusyAction(`pdf:${scanId}`);
    setError(null);
    try {
      const { blob, filename } = await downloadScanReportPdf(
        credentials,
        scanId,
      );
      triggerBlobDownload(blob, filename);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("PDF report download failed."),
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDownloadSarif(scanId: string) {
    setBusyAction(`sarif:${scanId}`);
    setError(null);
    try {
      const { blob, filename } = await downloadScanSarif(credentials, scanId);
      triggerBlobDownload(blob, filename);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("SARIF report download failed."),
      );
    } finally {
      setBusyAction(null);
    }
  }

  function getPhaseLabel(rawStatus: string): string {
    const key = rawStatus.toLowerCase();
    const phases = dict.scans.phases as Record<string, string>;
    return phases[key] ?? key.replaceAll("_", " ");
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-sm font-semibold text-slate-100">
            {dict.scans.title}
          </h2>
          <select
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            aria-label="Filter scans by domain"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">{dict.scans.allDomains}</option>
            {domains.map((d) => (
              <option key={d.id} value={d.id}>
                {d.hostname}
              </option>
            ))}
          </select>

          {hasActiveScans && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
              <Radio className="h-3 w-3 animate-pulse" />
              <span>{dict.scans.livePollingActive}</span>
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={() => void fetchScans(false)}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          <span>{dict.scans.refresh}</span>
        </button>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {trendDomainId && (
        <ScoreTrendChart
          credentials={credentials}
          domainId={trendDomainId}
          refreshSignal={refreshSignal + completedTick}
        />
      )}

      {loading && scans.length === 0 ? (
        <div className="h-40 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : scans.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <FileText className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            {dict.scans.emptyTitle}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {dict.scans.emptySubtitle}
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
                const statusLower = scan.status.toLowerCase();
                const isActive = ACTIVE_STATUSES.has(statusLower);
                const phasePct = PHASE_PROGRESS[statusLower] ?? 50;
                const canCancel = isActive;
                const canDownloadPdf =
                  statusLower === "completed" || statusLower === "partial";
                const canDownloadSarif = statusLower === "completed";
                const isCancelling = busyAction === `cancel:${scan.id}`;
                const isDownloadingPdf = busyAction === `pdf:${scan.id}`;
                const isDownloadingSarif = busyAction === `sarif:${scan.id}`;
                const rowBusy = isCancelling || isDownloadingPdf || isDownloadingSarif;
                const sum = scan.findings_summary || {};
                const hostLabel =
                  domainById.get(scan.domain_id) ?? scan.domain_id.slice(0, 8);

                return (
                  <tr
                    key={scan.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5">
                      <div
                        dir="ltr"
                        className="font-mono font-semibold text-slate-100"
                      >
                        {hostLabel}
                      </div>
                      <div
                        dir="ltr"
                        className="mt-0.5 font-mono text-[11px] text-slate-500"
                      >
                        {scan.id.slice(0, 12)} · {scan.trigger_type}
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <StatusBadge status={scan.status} />
                      {isActive && (
                        <div className="mt-2 w-44 space-y-1">
                          <div className="flex items-center justify-between text-[10px] text-cyan-300">
                            <span className="truncate">
                              {getPhaseLabel(scan.status)}
                            </span>
                            <span dir="ltr" className="font-mono font-semibold">
                              {phasePct}%
                            </span>
                          </div>
                          <div
                            role="progressbar"
                            aria-valuenow={phasePct}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            aria-label={getPhaseLabel(scan.status)}
                            className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
                          >
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-500"
                              style={{ width: `${phasePct}%` }}
                            />
                          </div>
                        </div>
                      )}
                      {scan.error_code && (
                        <div
                          dir="ltr"
                          className="mt-1 font-mono text-[10px] text-rose-400"
                        >
                          {scan.error_code}
                        </div>
                      )}
                    </td>
                    <td dir="ltr" className="px-4 py-3.5 font-mono font-bold">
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
                      <div
                        dir="ltr"
                        className="flex flex-wrap gap-1 font-mono text-[11px]"
                      >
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
                      <div dir="ltr">
                        {new Date(scan.created_at).toLocaleString()}
                      </div>
                      {scan.completed_at && (
                        <div dir="ltr" className="text-[11px] text-slate-500">
                          Done {new Date(scan.completed_at).toLocaleTimeString()}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-end">
                      <div className="inline-flex flex-wrap items-center justify-end gap-2">
                        {canCancel && (
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => void handleCancel(scan.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                          >
                            {isCancelling ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <StopCircle className="h-3.5 w-3.5" />
                            )}
                            <span>{dict.scans.cancel}</span>
                          </button>
                        )}
                        {canDownloadPdf && (
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => void handleDownloadPdf(scan.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25 disabled:opacity-50"
                          >
                            {isDownloadingPdf ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Download className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {isDownloadingPdf
                                ? dict.scans.downloading
                                : dict.scans.downloadPdf}
                            </span>
                          </button>
                        )}
                        {canDownloadSarif && (
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => void handleDownloadSarif(scan.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:opacity-50"
                          >
                            {isDownloadingSarif ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <FileCode2 className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {isDownloadingSarif
                                ? dict.scans.downloading
                                : dict.scans.downloadSarif}
                            </span>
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
