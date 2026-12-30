"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CalendarClock,
  CheckCircle2,
  Clock,
  Globe,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { StatusBadge } from "@/components/StatusBadge";
import { ApiError, getOrgOverview } from "@/lib/api-client";
import type {
  ExpiringCategory,
  OrgOverviewResponse,
  WorkspaceCredentials,
} from "@/lib/types";

export type OverviewTargetTab =
  | "overview"
  | "domains"
  | "assets"
  | "scans"
  | "findings"
  | "notifications"
  | "api_keys"
  | "audit"
  | "team";

interface OverviewTabProps {
  credentials: WorkspaceCredentials;
  onNavigateTab: (tab: OverviewTargetTab) => void;
}

function formatMttr(hours: number | null): string {
  if (hours === null) return "—";
  if (hours < 24) {
    return `${hours.toFixed(1)}h`;
  }
  return `${(hours / 24).toFixed(1)}d`;
}

function gradeBadgeClasses(grade: string | null): string {
  if (grade === "A") {
    return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  }
  if (grade === "B") {
    return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
  }
  if (grade === "C") {
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  if (grade === "D" || grade === "F") {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  return "border-slate-700 bg-slate-900 text-slate-400";
}

function scoreColor(score: number | null): string {
  if (score === null) return "text-slate-500";
  if (score >= 85) return "text-emerald-400";
  if (score >= 65) return "text-amber-400";
  return "text-rose-400";
}

export function OverviewTab({ credentials, onNavigateTab }: OverviewTabProps) {
  const { dict } = useLanguage();
  const [data, setData] = useState<OrgOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const fetchOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getOrgOverview(credentials.organizationId, credentials);
      setData(res);
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Failed to load executive overview."),
      );
    } finally {
      setLoading(false);
    }
  }, [credentials]);

  useEffect(() => {
    void fetchOverview();
  }, [fetchOverview]);

  function categoryTargetTab(category: ExpiringCategory): OverviewTargetTab {
    if (category === "tls_certificate") return "assets";
    if (category === "domain_verification") return "domains";
    return "findings";
  }

  function categoryLabel(category: ExpiringCategory): string {
    if (category === "tls_certificate") return dict.overview.catTls;
    if (category === "domain_verification") return dict.overview.catDomain;
    return dict.overview.catRisk;
  }

  const tlsExpiring =
    data?.expiring_soon.filter((i) => i.category === "tls_certificate")
      .length ?? 0;
  const domainExpiring =
    data?.expiring_soon.filter((i) => i.category === "domain_verification")
      .length ?? 0;
  const riskExpiring =
    data?.expiring_soon.filter((i) => i.category === "risk_acceptance")
      .length ?? 0;

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            {dict.overview.title}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {dict.overview.subtitle}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void fetchOverview()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
          />
          <span>{dict.overview.refresh}</span>
        </button>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {loading && !data ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="h-32 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50"
            />
          ))}
        </div>
      ) : data ? (
        <>
          {/* Top 4 KPI Cards */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {/* 1. Security Posture Score */}
            <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">
                  {dict.overview.kpiScoreTitle}
                </span>
                {data.posture.grade && (
                  <span
                    dir="ltr"
                    className={`rounded-lg border px-2 py-0.5 font-mono text-xs font-bold ${gradeBadgeClasses(
                      data.posture.grade,
                    )}`}
                  >
                    {data.posture.grade}
                  </span>
                )}
              </div>
              <div className="mt-3 flex items-baseline gap-1.5" dir="ltr">
                <span
                  className={`font-mono text-3xl font-bold ${scoreColor(
                    data.posture.average_security_score,
                  )}`}
                >
                  {data.posture.average_security_score !== null
                    ? data.posture.average_security_score.toFixed(1)
                    : "—"}
                </span>
                {data.posture.average_security_score !== null && (
                  <span className="font-mono text-xs text-slate-500">/ 100</span>
                )}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
                <span dir="ltr">
                  {data.posture.verified_domains}/{data.posture.total_domains}{" "}
                  {dict.overview.verifiedDomainsSuffix}
                </span>
                <span>·</span>
                <span dir="ltr">
                  {data.posture.active_assets} {dict.overview.activeAssetsSuffix}
                </span>
              </div>
            </div>

            {/* 2. Open Findings */}
            <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">
                  {dict.overview.kpiOpenTitle}
                </span>
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              </div>
              <p
                dir="ltr"
                className="mt-3 font-mono text-3xl font-bold text-slate-100"
              >
                {data.posture.total_open_findings}
              </p>
              <div
                dir="ltr"
                className="mt-3 flex flex-wrap items-center gap-1 font-mono text-[10px]"
              >
                <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-semibold text-rose-300">
                  C:{data.posture.open_critical}
                </span>
                <span className="rounded bg-orange-500/15 px-1.5 py-0.5 font-semibold text-orange-300">
                  H:{data.posture.open_high}
                </span>
                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-semibold text-amber-300">
                  M:{data.posture.open_medium}
                </span>
                <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-semibold text-sky-300">
                  L:{data.posture.open_low}
                </span>
              </div>
              <p className="mt-2 text-[11px] text-slate-500">
                {dict.overview.acceptedRiskLabel}:{" "}
                <span dir="ltr" className="font-mono text-slate-300">
                  {data.posture.accepted_risk_count}
                </span>{" "}
                · {dict.overview.falsePositiveLabel}:{" "}
                <span dir="ltr" className="font-mono text-slate-300">
                  {data.posture.false_positive_count}
                </span>
              </p>
            </div>

            {/* 3. Mean Time to Remediate (MTTR) */}
            <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">
                  {dict.overview.kpiMttrTitle}
                </span>
                <Clock className="h-4 w-4 text-cyan-400" />
              </div>
              <p
                dir="ltr"
                className="mt-3 font-mono text-3xl font-bold text-cyan-300"
              >
                {formatMttr(data.mttr.mttr_hours)}
              </p>
              <p className="mt-3 text-[11px] text-slate-400">
                <span dir="ltr" className="font-mono font-semibold text-slate-200">
                  {data.mttr.resolved_count}
                </span>{" "}
                {dict.overview.resolvedFindingsSuffix}
              </p>
            </div>

            {/* 4. Expiring Soon (14d) */}
            <div
              className={`rounded-2xl border p-5 ${
                data.expiring_soon.length === 0
                  ? "border-emerald-500/30 bg-emerald-950/15"
                  : data.expiring_soon.some((i) => i.urgency === "critical")
                    ? "border-rose-500/35 bg-rose-950/15"
                    : "border-amber-500/35 bg-amber-950/15"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-300">
                  {dict.overview.kpiExpiringTitle}
                </span>
                {data.expiring_soon.length === 0 ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                ) : (
                  <CalendarClock className="h-4 w-4 text-amber-400" />
                )}
              </div>
              <p
                dir="ltr"
                className={`mt-3 font-mono text-3xl font-bold ${
                  data.expiring_soon.length === 0
                    ? "text-emerald-300"
                    : data.expiring_soon.some((i) => i.urgency === "critical")
                      ? "text-rose-300"
                      : "text-amber-300"
                }`}
              >
                {data.expiring_soon.length}
              </p>
              <p className="mt-3 text-[11px] text-slate-400" dir="ltr">
                {dict.overview.expiringBreakdownTls}: {tlsExpiring} ·{" "}
                {dict.overview.expiringBreakdownDomains}: {domainExpiring} ·{" "}
                {dict.overview.expiringBreakdownRisk}: {riskExpiring}
              </p>
            </div>
          </div>

          {/* Middle 2-Column Grid */}
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Domain Posture Leaderboard */}
            <section className="flex flex-col rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                    <Globe className="h-4 w-4 text-cyan-400" />
                    <span>{dict.overview.leaderboardTitle}</span>
                  </h3>
                  <p className="mt-0.5 text-[11px] text-slate-500">
                    {dict.overview.leaderboardSubtitle}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onNavigateTab("domains")}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-200"
                  >
                    <span>{dict.overview.manageDomains}</span>
                    <ArrowRight className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab("findings")}
                    className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20"
                  >
                    <span>{dict.overview.triageFindings}</span>
                    <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              </div>

              {data.domains.length === 0 ? (
                <div className="mt-4 flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-400">
                  {dict.overview.noDomainsYet}
                </div>
              ) : (
                <div className="mt-4 space-y-2">
                  {data.domains.slice(0, 8).map((dom) => (
                    <div
                      key={dom.domain_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            dir="ltr"
                            className="truncate font-mono font-semibold text-slate-100"
                          >
                            {dom.hostname}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              dom.is_verified
                                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                                : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                            }`}
                          >
                            {dom.is_verified
                              ? dict.overview.verifiedBadge
                              : dict.overview.unverifiedBadge}
                          </span>
                        </div>
                        <div
                          dir="ltr"
                          className="mt-1 flex items-center gap-2 font-mono text-[10px] text-slate-400"
                        >
                          <span className="text-rose-300">
                            C:{dom.open_critical}
                          </span>
                          <span className="text-orange-300">
                            H:{dom.open_high}
                          </span>
                          <span>Open:{dom.open_total}</span>
                        </div>
                      </div>

                      <span
                        dir="ltr"
                        className={`rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 font-mono text-xs font-bold ${scoreColor(
                          dom.last_security_score,
                        )}`}
                      >
                        {dom.last_security_score !== null
                          ? `${dom.last_security_score}/100`
                          : "—"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* 14-Day Expirations & Action Center */}
            <section className="flex flex-col rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <AlertTriangle className="h-4 w-4 text-amber-400" />
                  <span>{dict.overview.actionCenterTitle}</span>
                </h3>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  {dict.overview.actionCenterSubtitle}
                </p>
              </div>

              {data.expiring_soon.length === 0 ? (
                <div className="mt-4 flex flex-1 items-center gap-3 rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-5 text-xs text-emerald-200">
                  <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
                  <span>{dict.overview.actionCenterHealthy}</span>
                </div>
              ) : (
                <div className="mt-4 space-y-2">
                  {data.expiring_soon.slice(0, 10).map((item) => {
                    const isCritical = item.urgency === "critical";
                    return (
                      <button
                        key={`${item.category}:${item.resource_id}`}
                        type="button"
                        onClick={() =>
                          onNavigateTab(categoryTargetTab(item.category))
                        }
                        className="flex w-full flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 text-start text-xs transition-colors hover:border-amber-500/40 hover:bg-slate-900/80"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <span className="inline-block rounded bg-slate-900 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                            {categoryLabel(item.category)}
                          </span>
                          <p
                            dir={
                              item.category === "risk_acceptance"
                                ? "auto"
                                : "ltr"
                            }
                            className="truncate font-medium text-slate-100"
                          >
                            {item.label}
                          </p>
                        </div>

                        <span
                          dir="ltr"
                          className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                            isCritical
                              ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              : "border-amber-500/40 bg-amber-500/15 text-amber-300"
                          }`}
                        >
                          {item.days_remaining < 0
                            ? dict.overview.expiredBadge
                            : `${item.days_remaining}${dict.overview.daysLeftSuffix}`}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          </div>

          {/* Bottom Card — Recent Scan Activity */}
          <section className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Activity className="h-4 w-4 text-emerald-400" />
                <span>{dict.overview.recentScansTitle}</span>
              </h3>
              <button
                type="button"
                onClick={() => onNavigateTab("scans")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-200"
              >
                <span>{dict.overview.viewAllScans}</span>
                <ArrowRight className="h-3 w-3" />
              </button>
            </div>

            {data.recent_scans.length === 0 ? (
              <p className="mt-4 rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
                {dict.overview.noRecentScans}
              </p>
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
                  <thead className="text-[11px] uppercase tracking-wider text-slate-500">
                    <tr>
                      <th className="pb-2.5 pe-4 text-start">
                        {dict.overview.colDomain}
                      </th>
                      <th className="pb-2.5 pe-4 text-start">
                        {dict.overview.colStatus}
                      </th>
                      <th className="pb-2.5 pe-4 text-start">
                        {dict.overview.colTrigger}
                      </th>
                      <th className="pb-2.5 pe-4 text-start">
                        {dict.overview.colScore}
                      </th>
                      <th className="pb-2.5 text-end">
                        {dict.overview.colTimestamp}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {data.recent_scans.map((scan) => (
                      <tr key={scan.scan_id} className="hover:bg-slate-900/40">
                        <td
                          dir="ltr"
                          className="py-2.5 pe-4 font-mono font-semibold text-slate-100"
                        >
                          {scan.hostname}
                        </td>
                        <td className="py-2.5 pe-4">
                          <StatusBadge status={scan.status} />
                        </td>
                        <td className="py-2.5 pe-4">
                          <span
                            dir="ltr"
                            className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {scan.trigger_type}
                          </span>
                        </td>
                        <td dir="ltr" className="py-2.5 pe-4 font-mono">
                          {scan.security_score !== null ? (
                            <span
                              className={`font-bold ${scoreColor(
                                scan.security_score,
                              )}`}
                            >
                              {scan.security_score}/100
                            </span>
                          ) : (
                            <span className="text-slate-500">—</span>
                          )}
                          {scan.score_delta !== null && (
                            <span
                              className={`ms-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                                scan.score_delta > 0
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : scan.score_delta < 0
                                    ? "bg-rose-500/15 text-rose-300"
                                    : "bg-slate-800 text-slate-400"
                              }`}
                            >
                              {scan.score_delta > 0
                                ? `+${scan.score_delta}`
                                : scan.score_delta}
                            </span>
                          )}
                        </td>
                        <td
                          dir="ltr"
                          className="py-2.5 text-end font-mono text-[11px] text-slate-400"
                        >
                          {new Date(scan.created_at).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
}
