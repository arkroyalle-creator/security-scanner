"use client";

import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CalendarClock,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  Globe,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Save,
  Trash2,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { StatusBadge } from "@/components/StatusBadge";
import {
  ApiError,
  deleteDomain,
  registerDomain,
  triggerScan,
  updateDomain,
  verifyDomain,
} from "@/lib/api-client";
import type {
  DomainRecord,
  ScanCadence,
  VerificationMethod,
  WorkspaceCredentials,
} from "@/lib/types";
import { extractHostnameInput } from "@/lib/url-input";

interface DomainsTabProps {
  credentials: WorkspaceCredentials;
  domains: DomainRecord[];
  loading: boolean;
  onRefresh: () => Promise<void>;
  onScanTriggered: () => void;
}

interface ScheduleDraft {
  scan_cadence: ScanCadence;
  preferred_scan_hour_utc: number;
}

const UTC_HOURS = Array.from({ length: 24 }, (_, idx) => idx);

function normalizeCadence(raw: string): ScanCadence {
  if (raw === "daily" || raw === "manual") return raw;
  return "weekly";
}

function formatUtcHour(hour: number): string {
  return `${String(hour).padStart(2, "0")}:00 UTC`;
}

export function DomainsTab({
  credentials,
  domains,
  loading,
  onRefresh,
  onScanTriggered,
}: DomainsTabProps) {
  const { dict } = useLanguage();
  const [hostname, setHostname] = useState("");
  const [cadence, setCadence] = useState<ScanCadence>("weekly");
  const [verificationMethod, setVerificationMethod] =
    useState<VerificationMethod>("dns_txt");
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [savingScheduleId, setSavingScheduleId] = useState<string | null>(null);
  const [savedScheduleId, setSavedScheduleId] = useState<string | null>(null);
  const [scheduleDrafts, setScheduleDrafts] = useState<
    Record<string, ScheduleDraft>
  >({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

  function getScheduleDraft(domain: DomainRecord): ScheduleDraft {
    return (
      scheduleDrafts[domain.id] ?? {
        scan_cadence: normalizeCadence(domain.scan_cadence),
        preferred_scan_hour_utc: domain.preferred_scan_hour_utc,
      }
    );
  }

  function updateDraft(domain: DomainRecord, patch: Partial<ScheduleDraft>) {
    const current = getScheduleDraft(domain);
    setScheduleDrafts((prev) => ({
      ...prev,
      [domain.id]: { ...current, ...patch },
    }));
    if (savedScheduleId === domain.id) {
      setSavedScheduleId(null);
    }
  }

  async function handleRegister(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const cleaned = extractHostnameInput(hostname);
    if (!cleaned) return;
    if (cleaned !== hostname) {
      setHostname(cleaned);
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const created = await registerDomain(
        credentials,
        cleaned,
        cadence,
        verificationMethod,
      );
      setHostname("");
      const instr = created.verification_instructions;
      if (instr.method === "http_well_known") {
        setNotice(
          `Registered ${created.hostname}. Publish "${instr.value}" at ${instr.url} and click Verify /.well-known.`,
        );
      } else {
        setNotice(
          `Registered ${created.hostname}. Add TXT record "${instr.value}" on ${instr.host} and click Verify DNS.`,
        );
      }
      await onRefresh();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to register domain."),
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerify(domain: DomainRecord) {
    setBusyId(domain.id);
    setError(null);
    setNotice(null);
    try {
      const res = await verifyDomain(credentials, domain.id);
      const methodLabel =
        res.method === "http_well_known" ? "HTTP /.well-known" : "DNS TXT";
      setNotice(
        `Verified ${res.domain.hostname} via ${methodLabel} (${res.resolved_ips.join(", ")}). Ownership valid for 90 days.`,
      );
      await onRefresh();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Ownership verification failed."),
      );
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveSchedule(domain: DomainRecord) {
    const draft = getScheduleDraft(domain);
    setSavingScheduleId(domain.id);
    setSavedScheduleId(null);
    setError(null);
    setNotice(null);
    try {
      await updateDomain(credentials, domain.id, {
        scan_cadence: draft.scan_cadence,
        preferred_scan_hour_utc: draft.preferred_scan_hour_utc,
      });
      setSavedScheduleId(domain.id);
      await onRefresh();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to update domain schedule."),
      );
    } finally {
      setSavingScheduleId(null);
    }
  }

  async function handleRunScan(domain: DomainRecord) {
    setBusyId(domain.id);
    setError(null);
    setNotice(null);
    try {
      const scan = await triggerScan(credentials, domain.id);
      setNotice(
        `Queued scan ${scan.id.slice(0, 8)} for ${domain.hostname}. Switch to Scans & PDFs to monitor progress.`,
      );
      onScanTriggered();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to trigger scan."),
      );
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(domain: DomainRecord) {
    setBusyId(domain.id);
    setError(null);
    setNotice(null);
    try {
      await deleteDomain(credentials, domain.id);
      setNotice(`Deleted domain ${domain.hostname}.`);
      await onRefresh();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to delete domain."),
      );
    } finally {
      setBusyId(null);
    }
  }

  async function copyToken(id: string, token: string) {
    try {
      await navigator.clipboard.writeText(token);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard API may be unavailable on non-secure origins.
    }
  }

  return (
    <div className="space-y-6">
      {/* Register Domain Card */}
      <form
        onSubmit={handleRegister}
        className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {dict.domains.title}
            </h2>
            <p className="text-xs text-slate-400">{dict.domains.subtitle}</p>
          </div>
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            <span>{dict.domains.refresh}</span>
          </button>
        </div>

        <div className="mt-4 flex flex-col gap-3 lg:flex-row">
          <input
            type="text"
            dir="ltr"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder={dict.domains.hostnamePlaceholder}
            disabled={submitting}
            className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
          />
          <select
            value={verificationMethod}
            onChange={(e) =>
              setVerificationMethod(e.target.value as VerificationMethod)
            }
            aria-label={dict.domains.methodLabel}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="dns_txt">{dict.domains.methodDnsTxt}</option>
            <option value="http_well_known">
              {dict.domains.methodWellKnown}
            </option>
          </select>
          <select
            value={cadence}
            onChange={(e) => setCadence(e.target.value as ScanCadence)}
            aria-label={dict.domains.scheduleLabel}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="weekly">{dict.domains.cadenceWeekly}</option>
            <option value="daily">{dict.domains.cadenceDaily}</option>
            <option value="manual">{dict.domains.cadenceManual}</option>
          </select>
          <button
            type="submit"
            disabled={submitting || !hostname.trim()}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Plus className="h-4 w-4" />
            )}
            <span>{dict.domains.addDomain}</span>
          </button>
        </div>
      </form>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Domains List */}
      <div className="space-y-3">
        {loading && domains.length === 0 ? (
          <div className="h-32 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
        ) : domains.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
            <Globe className="mx-auto h-8 w-8 text-slate-600" />
            <p className="mt-2 text-sm font-medium text-slate-300">
              {dict.domains.emptyTitle}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {dict.domains.emptySubtitle}
            </p>
          </div>
        ) : (
          domains.map((domain) => {
            const isBusy = busyId === domain.id;
            const isWellKnown = domain.verification_method === "http_well_known";
            const wellKnownUrl = `https://${domain.hostname}/.well-known/secscan-verify.txt`;
            const daysRemaining = domain.verification_days_remaining;
            const showExpiryWarning =
              domain.is_verified &&
              daysRemaining !== null &&
              daysRemaining <= 14;
            const isExpired = daysRemaining !== null && daysRemaining <= 0;
            const draft = getScheduleDraft(domain);
            const isSavingSchedule = savingScheduleId === domain.id;
            const isScheduleSaved = savedScheduleId === domain.id;

            return (
              <article
                key={domain.id}
                className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5 transition-colors hover:border-slate-700"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h3
                        dir="ltr"
                        className="font-mono text-base font-semibold text-slate-100"
                      >
                        {domain.hostname}
                      </h3>
                      <StatusBadge
                        status={domain.is_verified ? "verified" : "unverified"}
                      />
                      <span
                        dir="ltr"
                        className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-cyan-300"
                      >
                        {isWellKnown ? "/.well-known" : "DNS TXT"}
                      </span>
                      <span className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] uppercase tracking-wide text-slate-400">
                        {domain.scan_cadence}
                      </span>
                      {domain.last_security_score !== null && (
                        <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                          {dict.domains.scoreLabel}:{" "}
                          <span dir="ltr">{domain.last_security_score}/100</span>
                        </span>
                      )}
                      {showExpiryWarning && (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                            isExpired
                              ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                          }`}
                        >
                          <AlertTriangle className="h-3 w-3" />
                          <span>
                            {isExpired
                              ? dict.domains.verificationExpired
                              : `${dict.domains.expiresInPrefix} ${daysRemaining}${dict.domains.daysSuffix}`}
                          </span>
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
                      <span>
                        {dict.domains.expiresLabel}:{" "}
                        {domain.verification_expires_at ? (
                          <span dir="ltr" className="font-mono">
                            {new Date(
                              domain.verification_expires_at,
                            ).toLocaleDateString()}
                          </span>
                        ) : (
                          dict.domains.notVerified
                        )}
                      </span>
                      {domain.next_scan_at && (
                        <span>
                          {dict.domains.nextScanLabel}:{" "}
                          <span dir="ltr" className="font-mono">
                            {new Date(domain.next_scan_at).toLocaleString()}
                          </span>
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Quick Actions */}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleVerify(domain)}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors disabled:opacity-50 ${
                        showExpiryWarning
                          ? "border-amber-500/50 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
                          : "border-cyan-500/40 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20"
                      }`}
                    >
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {domain.is_verified
                          ? dict.domains.reVerify
                          : isWellKnown
                            ? dict.domains.verifyWellKnown
                            : dict.domains.verifyDns}
                      </span>
                    </button>

                    <button
                      type="button"
                      disabled={isBusy || !domain.is_verified}
                      onClick={() => void handleRunScan(domain)}
                      title={
                        domain.is_verified
                          ? dict.domains.runScan
                          : dict.domains.runScanUnverifiedTip
                      }
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>{dict.domains.runScan}</span>
                    </button>

                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleDelete(domain)}
                      aria-label={`Delete ${domain.hostname}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* Method-Specific Verification Instructions Bar */}
                <div className="mt-4 space-y-2 rounded-xl border border-slate-800 bg-slate-950/90 px-3.5 py-2.5">
                  {isWellKnown ? (
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                      <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
                      <span>{dict.domains.wellKnownInstructionLabel}:</span>
                      <code
                        dir="ltr"
                        className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300"
                      >
                        {wellKnownUrl}
                      </code>
                    </div>
                  ) : (
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      {dict.domains.dnsInstructionLabel}{" "}
                      <span dir="ltr" className="font-mono">
                        ({domain.hostname})
                      </span>
                    </span>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p
                      dir="ltr"
                      className="min-w-0 flex-1 truncate font-mono text-xs text-slate-200"
                    >
                      {domain.verification_token}
                    </p>
                    <button
                      type="button"
                      onClick={() =>
                        void copyToken(domain.id, domain.verification_token)
                      }
                      className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-emerald-500/50 hover:text-emerald-300"
                    >
                      {copiedId === domain.id ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          <span>{dict.domains.copied}</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          <span>{dict.domains.copyToken}</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Inline Schedule & Cadence Editor */}
                <div className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <CalendarClock className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="font-medium text-slate-300">
                      {dict.domains.scheduleLabel}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label={`${dict.domains.scheduleLabel} ${domain.hostname}`}
                      value={draft.scan_cadence}
                      onChange={(e) =>
                        updateDraft(domain, {
                          scan_cadence: e.target.value as ScanCadence,
                        })
                      }
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
                    >
                      <option value="manual">
                        {dict.domains.cadenceManual}
                      </option>
                      <option value="weekly">
                        {dict.domains.cadenceWeekly}
                      </option>
                      <option value="daily">{dict.domains.cadenceDaily}</option>
                    </select>

                    <select
                      aria-label={`${dict.domains.utcHourLabel} ${domain.hostname}`}
                      dir="ltr"
                      value={draft.preferred_scan_hour_utc}
                      onChange={(e) =>
                        updateDraft(domain, {
                          preferred_scan_hour_utc: Number.parseInt(
                            e.target.value,
                            10,
                          ),
                        })
                      }
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
                    >
                      {UTC_HOURS.map((hour) => (
                        <option key={hour} value={hour}>
                          {formatUtcHour(hour)}
                        </option>
                      ))}
                    </select>

                    <button
                      type="button"
                      disabled={isSavingSchedule}
                      onClick={() => void handleSaveSchedule(domain)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:bg-emerald-500/20 disabled:opacity-50"
                    >
                      {isSavingSchedule ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : isScheduleSaved ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Save className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {isSavingSchedule
                          ? dict.domains.savingSchedule
                          : isScheduleSaved
                            ? dict.domains.scheduleSaved
                            : dict.domains.saveSchedule}
                      </span>
                    </button>
                  </div>
                </div>
              </article>
            );
          })
        )}
      </div>
    </div>
  );
}
