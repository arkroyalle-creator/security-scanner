"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Bot,
  Check,
  Code2,
  Copy,
  Download,
  FileJson2,
  History,
  Loader2,
  RefreshCw,
  ShieldAlert,
  X,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import {
  ApiError,
  exportDomainFindings,
  getFindingDetail,
  listDomainFindings,
  triageFinding,
} from "@/lib/api-client";
import type {
  DomainRecord,
  FindingDetailResponse,
  FindingExportFormat,
  FindingRecord,
  FindingSeverity,
  FindingStatus,
  TriageableFindingStatus,
  WorkspaceCredentials,
} from "@/lib/types";

interface FindingsTabProps {
  credentials: WorkspaceCredentials;
  domains: DomainRecord[];
}

export function FindingsTab({ credentials, domains }: FindingsTabProps) {
  const { dict } = useLanguage();
  const [selectedDomainId, setSelectedDomainId] = useState<string>(
    domains[0]?.id ?? "",
  );
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "">("");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "">("");
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [exportingFormat, setExportingFormat] =
    useState<FindingExportFormat | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

  // Detail & AI Triage Drawer state
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [activeFinding, setActiveFinding] =
    useState<FindingDetailResponse | null>(null);
  const [drawerError, setDrawerError] = useState<ApiError | Error | null>(null);
  const [triageStatus, setTriageStatus] =
    useState<TriageableFindingStatus>("acknowledged");
  const [triageNote, setTriageNote] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);

  useEffect(() => {
    if (!selectedDomainId && domains[0]) {
      setSelectedDomainId(domains[0].id);
    }
  }, [domains, selectedDomainId]);

  const fetchFindings = useCallback(async () => {
    if (!selectedDomainId) {
      setFindings([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await listDomainFindings(credentials, selectedDomainId, {
        severity: severityFilter,
        status: statusFilter,
      });
      setFindings(res.items);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load findings."),
      );
    } finally {
      setLoading(false);
    }
  }, [credentials, selectedDomainId, severityFilter, statusFilter]);

  useEffect(() => {
    void fetchFindings();
  }, [fetchFindings]);

  async function openFindingDrawer(findingId: string) {
    setDrawerLoading(true);
    setDrawerError(null);
    try {
      const detail = await getFindingDetail(credentials, findingId);
      setActiveFinding(detail);
      const currentStatus = detail.status;
      if (
        currentStatus === "open" ||
        currentStatus === "acknowledged" ||
        currentStatus === "false_positive" ||
        currentStatus === "accepted_risk"
      ) {
        setTriageStatus(currentStatus);
      } else {
        setTriageStatus("open");
      }
      setTriageNote("");
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to load finding detail."),
      );
    } finally {
      setDrawerLoading(false);
    }
  }

  async function handleTriageSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!activeFinding) return;
    setSavingTriage(true);
    setDrawerError(null);
    try {
      await triageFinding(
        credentials,
        activeFinding.id,
        triageStatus,
        triageNote,
      );
      const refreshed = await getFindingDetail(credentials, activeFinding.id);
      setActiveFinding(refreshed);
      setTriageNote("");
      await fetchFindings();
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to save triage status."),
      );
    } finally {
      setSavingTriage(false);
    }
  }

  async function handleCopySnippet(snippet: string) {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopiedCode(true);
      window.setTimeout(() => setCopiedCode(false), 1800);
    } catch {
      // Ignore if clipboard API is unavailable.
    }
  }

  async function handleExport(format: FindingExportFormat) {
    if (!selectedDomainId) return;
    setExportingFormat(format);
    setError(null);
    try {
      const { blob, filename } = await exportDomainFindings(
        credentials,
        selectedDomainId,
        format,
        {
          severity: severityFilter,
          status: statusFilter,
        },
      );
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error(dict.findingsExport.exportError),
      );
    } finally {
      setExportingFormat(null);
    }
  }

  return (
    <div className="space-y-5">
      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedDomainId}
            onChange={(e) => setSelectedDomainId(e.target.value)}
            aria-label="Select domain"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            {domains.length === 0 ? (
              <option value="">No domains available</option>
            ) : (
              domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname}
                </option>
              ))
            )}
          </select>

          <select
            value={severityFilter}
            onChange={(e) =>
              setSeverityFilter(e.target.value as FindingSeverity | "")
            }
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) =>
              setStatusFilter(e.target.value as FindingStatus | "")
            }
            aria-label="Filter by status"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="fixed">Fixed</option>
            <option value="false_positive">False Positive</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleExport("csv")}
            disabled={!selectedDomainId || exportingFormat !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
          >
            {exportingFormat === "csv" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            <span>
              {exportingFormat === "csv"
                ? dict.findingsExport.exporting
                : dict.findingsExport.exportCsv}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void handleExport("json")}
            disabled={!selectedDomainId || exportingFormat !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            {exportingFormat === "json" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FileJson2 className="h-3.5 w-3.5" />
            )}
            <span>
              {exportingFormat === "json"
                ? dict.findingsExport.exporting
                : dict.findingsExport.exportJson}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void fetchFindings()}
            disabled={loading || !selectedDomainId}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {/* Findings List */}
      {loading && findings.length === 0 ? (
        <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : findings.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            No findings match the current filters.
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {findings.map((finding) => (
            <button
              key={finding.id}
              type="button"
              onClick={() => void openFindingDrawer(finding.id)}
              className="flex w-full flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4 text-start transition-all hover:border-cyan-500/40 hover:bg-slate-900/80"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <StatusBadge status={finding.status} />
                  {finding.cwe_id && (
                    <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
                      {finding.cwe_id}
                    </span>
                  )}
                  {finding.ai_triage && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                      <Bot className="h-3 w-3" />
                      AI Triaged
                    </span>
                  )}
                </div>
                <p className="truncate text-sm font-semibold text-slate-100">
                  {finding.title}
                </p>
                <p className="font-mono text-[11px] text-slate-500">
                  {finding.plugin_id} · Last seen{" "}
                  {new Date(finding.last_seen_at).toLocaleString()}
                </p>
              </div>
              <span className="text-xs font-semibold text-cyan-400">
                Inspect &amp; Triage →
              </span>
            </button>
          ))}
        </div>
      )}

      {/* Finding Detail & AI Triage Slide-Over Drawer */}
      {(activeFinding || drawerLoading) && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label="Finding Detail and AI Triage"
        >
          <div className="flex h-full w-full max-w-2xl flex-col border-s border-slate-800 bg-[#0B1120] shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
              <div className="min-w-0">
                <h3 className="truncate text-base font-bold text-slate-100">
                  {activeFinding?.title ?? "Loading finding..."}
                </h3>
                {activeFinding && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={activeFinding.severity} />
                    <StatusBadge status={activeFinding.status} />
                    {activeFinding.cwe_id && (
                      <span className="font-mono text-xs text-slate-400">
                        {activeFinding.cwe_id}
                      </span>
                    )}
                    {activeFinding.cvss_score !== null && (
                      <span className="font-mono text-xs text-slate-400">
                        CVSS {activeFinding.cvss_score}
                      </span>
                    )}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setActiveFinding(null);
                  setDrawerError(null);
                }}
                aria-label="Close finding drawer"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
              {drawerError && (
                <ErrorBanner
                  error={drawerError}
                  onDismiss={() => setDrawerError(null)}
                />
              )}

              {drawerLoading && !activeFinding ? (
                <div className="flex items-center justify-center py-16">
                  <Loader2 className="h-6 w-6 animate-spin text-emerald-400" />
                </div>
              ) : activeFinding ? (
                <>
                  {/* AI Triage Panel */}
                  <section className="rounded-2xl border border-cyan-500/25 bg-cyan-950/15 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Bot className="h-4 w-4 text-cyan-400" />
                        <h4 className="text-sm font-semibold text-cyan-200">
                          Evidence-Anchored AI Triage
                        </h4>
                      </div>
                      {activeFinding.ai_triage && (
                        <span
                          dir="ltr"
                          className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-200"
                        >
                          {activeFinding.ai_triage.triage_source} ·{" "}
                          {activeFinding.ai_triage.model_name}
                          {activeFinding.ai_triage.language
                            ? ` · ${activeFinding.ai_triage.language.toUpperCase()}`
                            : ""}
                        </span>
                      )}
                    </div>

                    {activeFinding.ai_triage ? (
                      <div className="mt-4 space-y-4 text-xs leading-relaxed">
                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Executive Summary
                          </h5>
                          <p dir="auto" className="mt-1 text-slate-200">
                            {activeFinding.ai_triage.executive_summary}
                          </p>
                        </div>

                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Business Risk
                          </h5>
                          <p dir="auto" className="mt-1 text-slate-200">
                            {activeFinding.ai_triage.business_risk}
                          </p>
                        </div>

                        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                          <span className="font-semibold text-slate-300">
                            False Positive Probability:{" "}
                          </span>
                          <span className="font-mono font-bold text-cyan-300">
                            {Math.round(
                              activeFinding.ai_triage.false_positive_prob * 100,
                            )}
                            %
                          </span>
                          <p dir="auto" className="mt-1 text-slate-400">
                            {activeFinding.ai_triage.false_positive_reason}
                          </p>
                        </div>

                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Remediation Steps
                          </h5>
                          <ol
                            dir="auto"
                            className="mt-1.5 list-decimal space-y-1 ps-5 text-slate-200"
                          >
                            {activeFinding.ai_triage.remediation_steps.map(
                              (step, idx) => (
                                <li key={idx} dir="auto">
                                  {step}
                                </li>
                              ),
                            )}
                          </ol>
                        </div>

                        {activeFinding.ai_triage.code_fix_snippet && (
                          <div>
                            <div className="flex items-center justify-between">
                              <h5 className="inline-flex items-center gap-1.5 font-semibold uppercase tracking-wider text-slate-400">
                                <Code2 className="h-3.5 w-3.5 text-emerald-400" />
                                <span>Code Fix Snippet</span>
                              </h5>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopySnippet(
                                    activeFinding.ai_triage?.code_fix_snippet ??
                                      "",
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:border-emerald-500/50"
                              >
                                {copiedCode ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-400" />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre
                              dir="ltr"
                              className="mt-1.5 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-emerald-300"
                            >
                              <code>
                                {activeFinding.ai_triage.code_fix_snippet}
                              </code>
                            </pre>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p dir="auto" className="mt-3 text-xs text-slate-400">
                        {activeFinding.remediation_summary ??
                          "AI triage payload is not available for this finding yet."}
                      </p>
                    )}
                  </section>

                  {/* Human Triage Form (PATCH /findings/{id}) */}
                  <form
                    onSubmit={handleTriageSubmit}
                    className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4"
                  >
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Human Triage Status (Admin / Owner)
                    </h4>
                    <div className="mt-3 grid gap-3 sm:grid-cols-3">
                      <select
                        value={triageStatus}
                        onChange={(e) =>
                          setTriageStatus(
                            e.target.value as TriageableFindingStatus,
                          )
                        }
                        aria-label="New triage status"
                        className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none"
                      >
                        <option value="open">Open</option>
                        <option value="acknowledged">Acknowledged</option>
                        <option value="false_positive">False Positive</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>
                      <input
                        type="text"
                        value={triageNote}
                        onChange={(e) => setTriageNote(e.target.value)}
                        placeholder="Optional audit note (secrets auto-redacted)"
                        className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none sm:col-span-2"
                      />
                    </div>
                    <div className="mt-3 flex justify-end">
                      <button
                        type="submit"
                        disabled={savingTriage}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                      >
                        {savingTriage && (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        )}
                        <span>Update Triage Status</span>
                      </button>
                    </div>
                  </form>

                  {/* Redacted Evidence JSON */}
                  <section>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Redacted Scanner Evidence
                    </h4>
                    <pre className="mt-2 max-h-56 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-slate-300">
                      {JSON.stringify(activeFinding.evidence, null, 2)}
                    </pre>
                  </section>

                  {/* Chronological Event Timeline */}
                  <section>
                    <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      <History className="h-3.5 w-3.5 text-cyan-400" />
                      <span>
                        {dict.findingsTimeline.title} ({activeFinding.events.length})
                      </span>
                    </h4>
                    {activeFinding.events.length === 0 ? (
                      <p className="mt-2.5 rounded-xl border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                        {dict.findingsTimeline.empty}
                      </p>
                    ) : (
                      <ol className="relative mt-3 space-y-3 border-s-2 border-slate-800 ps-5">
                        {activeFinding.events.map((ev) => {
                          const evType = ev.event_type.toLowerCase();
                          const nextStatus = (ev.new_status ?? "").toLowerCase();
                          let dotColor = "bg-cyan-400 ring-cyan-500/30";
                          let label = dict.findingsTimeline.statusChanged;
                          if (evType === "detected") {
                            dotColor = "bg-amber-400 ring-amber-500/30";
                            label = dict.findingsTimeline.detected;
                          } else if (evType === "reopened") {
                            dotColor = "bg-rose-500 ring-rose-500/30";
                            label = dict.findingsTimeline.reopened;
                          } else if (evType === "resolved" || nextStatus === "fixed") {
                            dotColor = "bg-emerald-400 ring-emerald-500/30";
                            label = dict.findingsTimeline.fixed;
                          } else if (nextStatus === "accepted_risk") {
                            dotColor = "bg-purple-400 ring-purple-500/30";
                            label = dict.findingsTimeline.acceptedRisk;
                          } else if (nextStatus === "false_positive") {
                            dotColor = "bg-slate-400 ring-slate-500/30";
                            label = dict.findingsTimeline.falsePositive;
                          } else if (nextStatus === "acknowledged") {
                            dotColor = "bg-amber-300 ring-amber-400/30";
                            label = dict.findingsTimeline.acknowledged;
                          }

                          return (
                            <li
                              key={ev.id}
                              className="relative rounded-xl border border-slate-800/80 bg-slate-950/60 p-3 text-xs"
                            >
                              <span
                                aria-hidden="true"
                                className={`absolute -start-[27px] top-4 h-3 w-3 rounded-full ring-4 ${dotColor}`}
                              />
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-semibold text-slate-100">
                                    {label}
                                  </span>
                                  {(ev.previous_status || ev.new_status) && (
                                    <span
                                      dir="ltr"
                                      className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                                    >
                                      {ev.previous_status ?? "none"} →{" "}
                                      {ev.new_status ?? "none"}
                                    </span>
                                  )}
                                </div>
                                <span
                                  dir="ltr"
                                  className="font-mono text-[10px] text-slate-500"
                                >
                                  {new Date(ev.created_at).toLocaleString()}
                                </span>
                              </div>
                              {ev.note && (
                                <p className="mt-1.5 text-slate-300">{ev.note}</p>
                              )}
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </section>
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
