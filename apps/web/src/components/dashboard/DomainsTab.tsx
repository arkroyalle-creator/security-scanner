"use client";

import { useState, type FormEvent } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Globe,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { StatusBadge } from "@/components/StatusBadge";
import {
  ApiError,
  deleteDomain,
  registerDomain,
  triggerScan,
  verifyDomain,
} from "@/lib/api-client";
import type {
  DomainRecord,
  ScanCadence,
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

export function DomainsTab({
  credentials,
  domains,
  loading,
  onRefresh,
  onScanTriggered,
}: DomainsTabProps) {
  const [hostname, setHostname] = useState("");
  const [cadence, setCadence] = useState<ScanCadence>("weekly");
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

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
      const created = await registerDomain(credentials, cleaned, cadence);
      setHostname("");
      setNotice(
        `Registered ${created.hostname}. Add TXT record "${created.verification_instructions.value}" on ${created.verification_instructions.host} and click Verify DNS.`,
      );
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to register domain."));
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
      setNotice(
        `Verified ${res.domain.hostname} via DNS TXT (${res.resolved_ips.join(", ")}). Ownership valid for 90 days.`,
      );
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err : new Error("DNS verification failed."));
    } finally {
      setBusyId(null);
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
      setError(err instanceof Error ? err : new Error("Failed to trigger scan."));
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
      setError(err instanceof Error ? err : new Error("Failed to delete domain."));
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
              Register Target Domain
            </h2>
            <p className="text-xs text-slate-400">
              Ownership must be cryptographically proven via DNS TXT before active scanning (INV-01).
            </p>
          </div>
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
        </div>

        <div className="mt-4 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="app.yourdomain.com"
            disabled={submitting}
            className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
          />
          <select
            value={cadence}
            onChange={(e) => setCadence(e.target.value as ScanCadence)}
            aria-label="Scan cadence"
            className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="weekly">Weekly Cadence</option>
            <option value="daily">Daily Cadence</option>
            <option value="manual">Manual Only</option>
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
            <span>Add Domain</span>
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
              No domains registered in this organization yet.
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Register a domain above to generate its DNS TXT verification token.
            </p>
          </div>
        ) : (
          domains.map((domain) => {
            const isBusy = busyId === domain.id;
            return (
              <article
                key={domain.id}
                className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5 transition-colors hover:border-slate-700"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h3 className="font-mono text-base font-semibold text-slate-100">
                        {domain.hostname}
                      </h3>
                      <StatusBadge
                        status={domain.is_verified ? "verified" : "unverified"}
                      />
                      <span className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] uppercase tracking-wide text-slate-400">
                        {domain.scan_cadence}
                      </span>
                      {domain.last_security_score !== null && (
                        <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                          Score: {domain.last_security_score}/100
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
                      <span>
                        Expires:{" "}
                        {domain.verification_expires_at
                          ? new Date(
                              domain.verification_expires_at,
                            ).toLocaleDateString()
                          : "Not verified yet"}
                      </span>
                      {domain.next_scan_at && (
                        <span>
                          Next Scan:{" "}
                          {new Date(domain.next_scan_at).toLocaleString()}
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
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/20 disabled:opacity-50"
                    >
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      )}
                      <span>Verify DNS</span>
                    </button>

                    <button
                      type="button"
                      disabled={isBusy || !domain.is_verified}
                      onClick={() => void handleRunScan(domain)}
                      title={
                        domain.is_verified
                          ? "Trigger an authorized scan"
                          : "Verify DNS TXT ownership first (INV-01)"
                      }
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>Run Scan</span>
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

                {/* DNS TXT Token Bar */}
                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/90 px-3.5 py-2.5">
                  <div className="min-w-0 flex-1">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      DNS TXT Record ({domain.hostname})
                    </span>
                    <p className="mt-0.5 truncate font-mono text-xs text-slate-200">
                      {domain.verification_token}
                    </p>
                  </div>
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
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        <span>Copy TXT</span>
                      </>
                    )}
                  </button>
                </div>
              </article>
            );
          })
        )}
      </div>
    </div>
  );
}
