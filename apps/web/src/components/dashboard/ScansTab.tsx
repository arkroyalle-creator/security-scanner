"use client";

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileCode2,
  FileDown,
  FileText,
  GitCompareArrows,
  Link2,
  Loader2,
  Radio,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  StopCircle,
  Upload,
  X,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import { ScoreTrendChart } from "@/components/dashboard/ScoreTrendChart";
import {
  API_BASE_URL,
  ApiError,
  cancelScan,
  createSignedReportLink,
  downloadScanMarkdown,
  downloadScanReportPdf,
  downloadScanSarif,
  getScanDiff,
  importScan,
  listScans,
} from "@/lib/api-client";
import type {
  DomainRecord,
  ScanDiffFindingItem,
  ScanDiffResponse,
  ScanImportFormat,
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
  const [copiedShareScanId, setCopiedShareScanId] = useState<string | null>(
    null,
  );
  const shareResetTimerRef = useRef<number | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [completedTick, setCompletedTick] = useState(0);
  const prevStatusesRef = useRef<Map<string, string>>(new Map());

  // Scan-to-Scan Visual Diff Drawer state
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffData, setDiffData] = useState<ScanDiffResponse | null>(null);
  const [diffError, setDiffError] = useState<ApiError | Error | null>(null);
  const [showPersistent, setShowPersistent] = useState(false);

  // Authorized External Scan Import Modal state (SARIF 2.1.0 / Nuclei JSONL)
  const [importOpen, setImportOpen] = useState(false);
  const [importDomainId, setImportDomainId] = useState<string>("");
  const [importFormat, setImportFormat] = useState<ScanImportFormat>("sarif");
  const [importPayload, setImportPayload] = useState("");
  const [importEngagementRef, setImportEngagementRef] = useState("");
  const [importAttested, setImportAttested] = useState(false);
  const [importSubmitting, setImportSubmitting] = useState(false);
  const [importError, setImportError] = useState<ApiError | Error | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);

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

  useEffect(() => {
    return () => {
      if (shareResetTimerRef.current !== null) {
        window.clearTimeout(shareResetTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!diffOpen) return;
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setDiffOpen(false);
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [diffOpen]);

  async function handleOpenDiff(scanId: string) {
    setDiffOpen(true);
    setDiffLoading(true);
    setDiffError(null);
    setDiffData(null);
    setShowPersistent(false);
    try {
      const result = await getScanDiff(
        credentials.organizationId,
        scanId,
        credentials,
      );
      setDiffData(result);
    } catch (err) {
      setDiffError(
        err instanceof Error ? err : new Error("Failed to load scan diff."),
      );
    } finally {
      setDiffLoading(false);
    }
  }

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

  async function handleShareLink(scanId: string) {
    setBusyAction(`share:${scanId}`);
    setError(null);
    try {
      const res = await createSignedReportLink(
        credentials.organizationId,
        scanId,
        credentials,
        900,
      );
      const fullUrl = res.download_url.startsWith("/")
        ? `${API_BASE_URL}${res.download_url}`
        : res.download_url;
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(fullUrl);
      }
      setCopiedShareScanId(scanId);
      if (shareResetTimerRef.current !== null) {
        window.clearTimeout(shareResetTimerRef.current);
      }
      shareResetTimerRef.current = window.setTimeout(() => {
        setCopiedShareScanId((current) =>
          current === scanId ? null : current,
        );
      }, 4000);
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Failed to mint signed report share link."),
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

  async function handleDownloadMarkdown(scanId: string) {
    setBusyAction(`md:${scanId}`);
    setError(null);
    try {
      const { blob, filename } = await downloadScanMarkdown(
        credentials.organizationId,
        scanId,
        credentials,
      );
      triggerBlobDownload(blob, filename);
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Markdown report download failed."),
      );
    } finally {
      setBusyAction(null);
    }
  }

  function handleOpenImportModal() {
    setImportDomainId(domainFilter || domains[0]?.id || "");
    setImportFormat("sarif");
    setImportPayload("");
    setImportEngagementRef("");
    setImportAttested(false);
    setImportError(null);
    setImportOpen(true);
  }

  async function handleImportFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setImportError(new Error(dict.scans.importModal.payloadTooLargeError));
      return;
    }
    try {
      const text = await file.text();
      setImportPayload(text);
      if (file.name.toLowerCase().endsWith(".jsonl")) {
        setImportFormat("nuclei_jsonl");
      } else if (
        file.name.toLowerCase().endsWith(".sarif") ||
        file.name.toLowerCase().endsWith(".json")
      ) {
        setImportFormat("sarif");
      }
      setImportError(null);
    } catch {
      setImportError(new Error("Could not read selected file."));
    }
  }

  async function handleImportSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!importDomainId) {
      setImportError(new Error("Please select a target domain."));
      return;
    }
    const trimmedPayload = importPayload.trim();
    if (!trimmedPayload) {
      setImportError(new Error(dict.scans.importModal.payloadRequiredError));
      return;
    }
    if (new Blob([trimmedPayload]).size > 2 * 1024 * 1024) {
      setImportError(new Error(dict.scans.importModal.payloadTooLargeError));
      return;
    }
    if (!importAttested) {
      setImportError(new Error(dict.scans.importModal.attestationError));
      return;
    }

    setImportSubmitting(true);
    setImportError(null);
    try {
      const result = await importScan(
        credentials.organizationId,
        {
          domain_id: importDomainId,
          format: importFormat,
          payload: trimmedPayload,
          engagement_ref: importEngagementRef.trim() || null,
          authorization_attestation: true,
        },
        credentials,
      );
      setImportOpen(false);
      setImportNotice(
        `Imported ${result.imported_count} findings (${result.deduplicated_count} deduplicated) · Score ${result.security_score}/100 (${result.security_grade}).`,
      );
      setCompletedTick((n) => n + 1);
      await fetchScans(false);
    } catch (err) {
      setImportError(
        err instanceof Error ? err : new Error("External scan import failed."),
      );
    } finally {
      setImportSubmitting(false);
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

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleOpenImportModal}
            disabled={domains.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/25 disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>{dict.scans.importScanButton}</span>
          </button>

          <button
            type="button"
            onClick={() => void fetchScans(false)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            <span>{dict.scans.refresh}</span>
          </button>
        </div>
      </div>

      {importNotice && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-950/25 px-4 py-2.5 text-xs text-emerald-200">
          <span className="inline-flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            <span>{importNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setImportNotice(null)}
            aria-label="Dismiss import notice"
            className="text-emerald-300/80 hover:text-emerald-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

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
                const isDownloadingMd = busyAction === `md:${scan.id}`;
                const rowBusy =
                  isCancelling ||
                  isDownloadingPdf ||
                  isDownloadingSarif ||
                  isDownloadingMd;
                const sum = scan.findings_summary || {};
                const hostLabel =
                  domainById.get(scan.domain_id) ?? scan.domain_id.slice(0, 8);
                const sourceKind = (scan.source ?? "scanner").toLowerCase();
                const isImported =
                  sourceKind === "import_sarif" ||
                  sourceKind === "import_nuclei";

                return (
                  <tr
                    key={scan.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          dir="ltr"
                          className="font-mono font-semibold text-slate-100"
                        >
                          {hostLabel}
                        </span>
                        {isImported && (
                          <span
                            title={scan.engagement_ref ?? undefined}
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              sourceKind === "import_sarif"
                                ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                                : "border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-200"
                            }`}
                          >
                            {sourceKind === "import_sarif"
                              ? dict.scans.sourceSarifBadge
                              : dict.scans.sourceNucleiBadge}
                          </span>
                        )}
                        {scan.engagement_ref && (
                          <span
                            dir="ltr"
                            className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {scan.engagement_ref}
                          </span>
                        )}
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
                        {canDownloadPdf && !isImported && (
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => void handleShareLink(scan.id)}
                            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors disabled:opacity-50 ${
                              copiedShareScanId === scan.id
                                ? "border-emerald-400/60 bg-emerald-500/20 text-emerald-200"
                                : "border-purple-500/40 bg-purple-500/15 text-purple-200 hover:bg-purple-500/25"
                            }`}
                          >
                            {busyAction === `share:${scan.id}` ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : copiedShareScanId === scan.id ? (
                              <Check className="h-3.5 w-3.5" />
                            ) : (
                              <Link2 className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {busyAction === `share:${scan.id}`
                                ? dict.scans.sharingLink
                                : copiedShareScanId === scan.id
                                  ? dict.scans.shareLinkCopied
                                  : dict.scans.shareLink}
                            </span>
                          </button>
                        )}
                        {canDownloadSarif && (
                          <button
                            type="button"
                            disabled={rowBusy}
                            onClick={() => void handleOpenDiff(scan.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition-colors hover:bg-indigo-500/25 disabled:opacity-50"
                          >
                            <GitCompareArrows className="h-3.5 w-3.5" />
                            <span>{dict.scans.viewDiff}</span>
                          </button>
                        )}
                        {canDownloadPdf && !isImported && (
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
                            onClick={() => void handleDownloadMarkdown(scan.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-200 transition-colors hover:bg-amber-500/25 disabled:opacity-50"
                          >
                            {isDownloadingMd ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <FileDown className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {isDownloadingMd
                                ? dict.scans.downloading
                                : dict.scans.downloadMarkdown}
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

      {/* Authorized External Scan Import Modal */}
      {importOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label={dict.scans.importModal.title}
          onClick={() => setImportOpen(false)}
        >
          <div
            className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-800 bg-[#0B1120] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-6 py-4">
              <div>
                <h3 className="flex items-center gap-2 text-base font-bold text-slate-100">
                  <Upload className="h-4 w-4 text-emerald-400" />
                  <span>{dict.scans.importModal.title}</span>
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  {dict.scans.importModal.subtitle}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                aria-label={dict.scans.importModal.closeLabel}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form
              onSubmit={handleImportSubmit}
              className="flex-1 space-y-4 overflow-y-auto px-6 py-5 text-xs"
            >
              {importError && (
                <ErrorBanner
                  error={importError}
                  onDismiss={() => setImportError(null)}
                />
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-semibold text-slate-300">
                    {dict.scans.importModal.domainLabel}
                  </label>
                  <select
                    value={importDomainId}
                    onChange={(e) => setImportDomainId(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none"
                  >
                    {domains.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.hostname}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="mb-1 block font-semibold text-slate-300">
                    {dict.scans.importModal.formatLabel}
                  </label>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      onClick={() => setImportFormat("sarif")}
                      className={`rounded-lg border px-2.5 py-2 text-xs font-semibold transition-colors ${
                        importFormat === "sarif"
                          ? "border-emerald-500/60 bg-emerald-500/20 text-emerald-200"
                          : "border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      SARIF 2.1.0
                    </button>
                    <button
                      type="button"
                      onClick={() => setImportFormat("nuclei_jsonl")}
                      className={`rounded-lg border px-2.5 py-2 text-xs font-semibold transition-colors ${
                        importFormat === "nuclei_jsonl"
                          ? "border-emerald-500/60 bg-emerald-500/20 text-emerald-200"
                          : "border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Nuclei JSONL
                    </button>
                  </div>
                </div>
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-300">
                  {dict.scans.importModal.engagementRefLabel}
                </label>
                <input
                  type="text"
                  maxLength={160}
                  value={importEngagementRef}
                  onChange={(e) => setImportEngagementRef(e.target.value)}
                  placeholder={dict.scans.importModal.engagementRefPlaceholder}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-300">
                  {dict.scans.importModal.uploadLabel}
                </label>
                <input
                  type="file"
                  accept=".sarif,.json,.jsonl,application/json,text/plain"
                  onChange={(e) => void handleImportFileSelect(e)}
                  className="block w-full cursor-pointer rounded-lg border border-dashed border-slate-700 bg-slate-950/70 px-3 py-2 text-xs text-slate-300 file:me-3 file:rounded-md file:border-0 file:bg-slate-800 file:px-3 file:py-1 file:text-xs file:font-semibold file:text-slate-200 hover:border-slate-600"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-300">
                  {dict.scans.importModal.pasteLabel}
                </label>
                <textarea
                  rows={7}
                  value={importPayload}
                  onChange={(e) => setImportPayload(e.target.value)}
                  placeholder={dict.scans.importModal.pastePlaceholder}
                  dir="ltr"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none"
                />
              </div>

              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-950/20 p-3">
                <input
                  type="checkbox"
                  checked={importAttested}
                  onChange={(e) => setImportAttested(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-600 bg-slate-900 text-emerald-500 focus:ring-emerald-500/40"
                />
                <span className="font-medium text-amber-100">
                  {dict.scans.importModal.attestationLabel}
                </span>
              </label>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setImportOpen(false)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-slate-100"
                >
                  {dict.scans.cancel}
                </button>
                <button
                  type="submit"
                  disabled={importSubmitting}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
                >
                  {importSubmitting ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Upload className="h-3.5 w-3.5" />
                  )}
                  <span>
                    {importSubmitting
                      ? dict.scans.importModal.submittingButton
                      : dict.scans.importModal.submitButton}
                  </span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Scan-to-Scan Visual Diff Slide-Over Drawer */}
      {diffOpen && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label={dict.scans.diff.title}
          onClick={() => setDiffOpen(false)}
        >
          <div
            className="flex h-full w-full max-w-2xl flex-col border-s border-slate-800 bg-[#0B1120] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-6 py-4">
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <GitCompareArrows className="h-4 w-4 text-indigo-400" />
                  <h3 className="text-base font-bold text-slate-100">
                    {dict.scans.diff.title}
                  </h3>
                  {diffData?.is_baseline && (
                    <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-200">
                      {dict.scans.diff.baselineBadge}
                    </span>
                  )}
                </div>

                {diffData && (
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                    <span
                      dir="ltr"
                      className="font-mono font-semibold text-slate-200"
                    >
                      {diffData.domain_name}
                    </span>
                    {diffData.completed_at && (
                      <span dir="ltr" className="font-mono text-[11px]">
                        {dict.scans.diff.currentScan}:{" "}
                        {new Date(diffData.completed_at).toLocaleString()}
                      </span>
                    )}
                    {diffData.previous_completed_at && (
                      <span dir="ltr" className="font-mono text-[11px] text-slate-500">
                        vs {dict.scans.diff.previousScan}:{" "}
                        {new Date(diffData.previous_completed_at).toLocaleString()}
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div className="flex items-center gap-2">
                {diffData && diffData.score_delta !== null ? (
                  <span
                    dir="ltr"
                    className={`rounded-full border px-3 py-1 font-mono text-xs font-bold ${
                      diffData.score_delta > 0
                        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                        : diffData.score_delta < 0
                          ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                          : "border-slate-700 bg-slate-900 text-slate-300"
                    }`}
                  >
                    {diffData.score_delta > 0
                      ? `+${diffData.score_delta}`
                      : diffData.score_delta}{" "}
                    {dict.scans.diff.ptsSuffix}
                  </span>
                ) : diffData && diffData.current_score !== null ? (
                  <span
                    dir="ltr"
                    className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 font-mono text-xs font-bold text-slate-200"
                  >
                    {diffData.current_score}/100
                  </span>
                ) : null}

                <button
                  type="button"
                  onClick={() => setDiffOpen(false)}
                  aria-label={dict.scans.diff.closeLabel}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
            </div>

            {/* Body */}
            <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5">
              {diffLoading ? (
                <div className="flex items-center justify-center py-20">
                  <Loader2 className="h-6 w-6 animate-spin text-indigo-400" />
                </div>
              ) : diffError ? (
                <ErrorBanner
                  error={diffError}
                  onDismiss={() => setDiffError(null)}
                />
              ) : diffData ? (
                <>
                  {/* 4 KPI Metric Tiles */}
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div className="rounded-xl border border-rose-500/30 bg-rose-950/20 p-3">
                      <p className="text-[11px] font-medium uppercase tracking-wider text-rose-300">
                        {dict.scans.diff.kpiNew}
                      </p>
                      <p
                        dir="ltr"
                        className="mt-1 font-mono text-2xl font-bold text-rose-200"
                      >
                        {diffData.summary.new_count}
                      </p>
                    </div>
                    <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-3">
                      <p className="text-[11px] font-medium uppercase tracking-wider text-amber-300">
                        {dict.scans.diff.kpiReopened}
                      </p>
                      <p
                        dir="ltr"
                        className="mt-1 font-mono text-2xl font-bold text-amber-200"
                      >
                        {diffData.summary.reopened_count}
                      </p>
                    </div>
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-3">
                      <p className="text-[11px] font-medium uppercase tracking-wider text-emerald-300">
                        {dict.scans.diff.kpiResolved}
                      </p>
                      <p
                        dir="ltr"
                        className="mt-1 font-mono text-2xl font-bold text-emerald-200"
                      >
                        {diffData.summary.resolved_count}
                      </p>
                    </div>
                    <div className="rounded-xl border border-slate-700 bg-slate-900/70 p-3">
                      <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                        {dict.scans.diff.kpiPersistent}
                      </p>
                      <p
                        dir="ltr"
                        className="mt-1 font-mono text-2xl font-bold text-slate-200"
                      >
                        {diffData.summary.persistent_count}
                      </p>
                    </div>
                  </div>

                  {/* No-Change Callout */}
                  {diffData.summary.new_count === 0 &&
                    diffData.summary.reopened_count === 0 &&
                    diffData.summary.resolved_count === 0 && (
                      <div className="flex items-center gap-3 rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-4 text-xs text-emerald-200">
                        <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
                        <span>{dict.scans.diff.noChanges}</span>
                      </div>
                    )}

                  {/* New Findings */}
                  {diffData.new_findings.length > 0 && (
                    <DiffFindingSection
                      title={`${dict.scans.diff.sectionNew} (${diffData.summary.new_count})`}
                      items={diffData.new_findings}
                      accent="rose"
                    />
                  )}

                  {/* Reopened Regressions */}
                  {diffData.reopened_findings.length > 0 && (
                    <DiffFindingSection
                      title={`${dict.scans.diff.sectionReopened} (${diffData.summary.reopened_count})`}
                      items={diffData.reopened_findings}
                      accent="amber"
                    />
                  )}

                  {/* Resolved Findings */}
                  {diffData.resolved_findings.length > 0 && (
                    <DiffFindingSection
                      title={`${dict.scans.diff.sectionResolved} (${diffData.summary.resolved_count})`}
                      items={diffData.resolved_findings}
                      accent="emerald"
                    />
                  )}

                  {/* Persistent Open Findings (collapsed by default) */}
                  {diffData.summary.persistent_count > 0 && (
                    <section className="rounded-xl border border-slate-800 bg-slate-950/60">
                      <button
                        type="button"
                        onClick={() => setShowPersistent((prev) => !prev)}
                        aria-expanded={showPersistent}
                        className="flex w-full items-center justify-between px-4 py-3 text-xs font-semibold text-slate-300 transition-colors hover:text-slate-100"
                      >
                        <span className="inline-flex items-center gap-2">
                          {showPersistent ? (
                            <ChevronDown className="h-4 w-4 text-slate-400" />
                          ) : (
                            <ChevronRight className="h-4 w-4 text-slate-400" />
                          )}
                          <span>
                            {showPersistent
                              ? `${dict.scans.diff.hidePersistentPrefix} (${diffData.summary.persistent_count})`
                              : `${dict.scans.diff.showPersistentPrefix} (${diffData.summary.persistent_count})`}
                          </span>
                        </span>
                      </button>

                      {showPersistent && (
                        <div className="space-y-2 border-t border-slate-800 p-3">
                          {diffData.persistent_findings.map((item) => (
                            <DiffFindingRow
                              key={item.finding_id}
                              item={item}
                              accent="slate"
                            />
                          ))}
                        </div>
                      )}
                    </section>
                  )}
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function DiffFindingSection({
  title,
  items,
  accent,
}: {
  title: string;
  items: ScanDiffFindingItem[];
  accent: "rose" | "amber" | "emerald";
}) {
  const styles = {
    rose: {
      border: "border-rose-500/30 bg-rose-950/10",
      header: "text-rose-200",
      icon: <AlertTriangle className="h-4 w-4 text-rose-400" />,
    },
    amber: {
      border: "border-amber-500/30 bg-amber-950/10",
      header: "text-amber-200",
      icon: <RotateCcw className="h-4 w-4 text-amber-400" />,
    },
    emerald: {
      border: "border-emerald-500/30 bg-emerald-950/10",
      header: "text-emerald-200",
      icon: <CheckCircle2 className="h-4 w-4 text-emerald-400" />,
    },
  }[accent];

  return (
    <section className={`rounded-xl border p-4 ${styles.border}`}>
      <h4
        className={`flex items-center gap-2 text-xs font-semibold uppercase tracking-wider ${styles.header}`}
      >
        {styles.icon}
        <span>{title}</span>
      </h4>
      <div className="mt-3 space-y-2">
        {items.map((item) => (
          <DiffFindingRow
            key={item.finding_id}
            item={item}
            accent={accent}
          />
        ))}
      </div>
    </section>
  );
}

function DiffFindingRow({
  item,
  accent,
}: {
  item: ScanDiffFindingItem;
  accent: "rose" | "amber" | "emerald" | "slate";
}) {
  return (
    <div className="rounded-lg border border-slate-800/80 bg-[#0B1120]/90 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={item.severity} />
          <span
            dir="ltr"
            className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
          >
            {item.plugin_name}
          </span>
          {item.cwe_id && (
            <span
              dir="ltr"
              className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300"
            >
              {item.cwe_id}
            </span>
          )}
          {item.cvss_score !== null && (
            <span
              dir="ltr"
              className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
            >
              CVSS {item.cvss_score.toFixed(1)}
            </span>
          )}
        </div>
        {accent === "emerald" && (
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-400">
            <CheckCircle2 className="h-3.5 w-3.5" />
            <span>Fixed</span>
          </span>
        )}
      </div>
      <p className="mt-1.5 font-semibold text-slate-100">{item.title}</p>
      <p
        dir="ltr"
        className="mt-1 truncate font-mono text-[11px] text-slate-400"
      >
        {item.target_url}
      </p>
    </div>
  );
}
