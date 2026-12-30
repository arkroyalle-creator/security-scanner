"use client";

import { useState, type FormEvent } from "react";
import {
  Check,
  KeyRound,
  Languages,
  LogOut,
  Plug,
  Settings2,
  ShieldAlert,
  UserCheck,
} from "lucide-react";

import { useLanguage } from "@/components/LanguageProvider";
import type {
  OrgUsageResponse,
  PlanTier,
  ReportLanguage,
  WorkspaceCredentials,
} from "@/lib/types";

interface WorkspaceBarProps {
  credentials: WorkspaceCredentials;
  connected: boolean;
  usage: OrgUsageResponse | null;
  reportLanguage: ReportLanguage | null;
  reportLanguageSaving: boolean;
  reportLanguageSaved: boolean;
  onChangeReportLanguage: (lang: ReportLanguage) => void;
  onConnect: (next: WorkspaceCredentials) => void;
  onDisconnect: () => void;
}

const PLAN_BADGE_STYLES: Record<PlanTier, string> = {
  free: "border-slate-600 bg-slate-800/80 text-slate-200",
  starter: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  pro: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  agency: "border-purple-500/40 bg-purple-500/15 text-purple-300",
};

function usagePercent(used: number, max: number): number {
  if (max <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((used / max) * 100)));
}

function barColor(pct: number): string {
  if (pct >= 100) return "bg-rose-500";
  if (pct >= 80) return "bg-amber-400";
  return "bg-emerald-400";
}

export function WorkspaceBar({
  credentials,
  connected,
  usage,
  reportLanguage,
  reportLanguageSaving,
  reportLanguageSaved,
  onChangeReportLanguage,
  onConnect,
  onDisconnect,
}: WorkspaceBarProps) {
  const { dict } = useLanguage();
  const [expanded, setExpanded] = useState(!connected);
  const [orgId, setOrgId] = useState(credentials.organizationId);
  const [authMode, setAuthMode] = useState<"bearer" | "dev_header">(
    credentials.authMode,
  );
  const [bearerToken, setBearerToken] = useState(credentials.bearerToken);
  const [devUserId, setDevUserId] = useState(credentials.devUserId);

  function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const cleaned: WorkspaceCredentials = {
      organizationId: orgId.trim(),
      authMode,
      bearerToken: bearerToken.trim(),
      devUserId: devUserId.trim(),
    };
    onConnect(cleaned);
    setExpanded(false);
  }

  const canSubmit =
    orgId.trim().length > 0 &&
    (authMode === "bearer"
      ? bearerToken.trim().length > 0
      : devUserId.trim().length > 0);

  return (
    <section className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 shadow-lg">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span
            className={`inline-flex h-2.5 w-2.5 rounded-full ${
              connected ? "bg-emerald-400" : "bg-amber-400"
            }`}
          />
          <span className="text-sm font-semibold text-slate-100">
            {dict.dashboard.connectTitle}
          </span>
          {connected ? (
            <>
              <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-cyan-300">
                Org: {credentials.organizationId}
              </span>
              {credentials.authMode === "dev_header" ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-300">
                  <ShieldAlert className="h-3 w-3" />
                  Local Dev Mode (X-User-ID)
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                  <UserCheck className="h-3 w-3" />
                  Bearer JWT Session
                </span>
              )}
            </>
          ) : (
            <span className="text-xs text-slate-400">
              Not connected — configure tenant credentials (stored in sessionStorage only)
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-200"
          >
            <Settings2 className="h-3.5 w-3.5" />
            <span>{expanded ? "Hide Settings" : "Configure"}</span>
          </button>
          {connected && (
            <button
              type="button"
              onClick={() => {
                onDisconnect();
                setBearerToken("");
                setDevUserId("");
                setExpanded(true);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Disconnect</span>
            </button>
          )}
        </div>
      </div>

      {connected && usage && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t border-slate-800/80 bg-slate-950/45 px-5 py-2.5 text-xs">
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-medium text-slate-400">
              {dict.usage.planLabel}
            </span>
            <span
              dir="ltr"
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold uppercase tracking-wider ${
                PLAN_BADGE_STYLES[usage.plan_tier]
              }`}
            >
              {usage.plan_tier}
            </span>
          </div>

          <div className="flex min-w-[140px] flex-col gap-1">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="text-slate-400">{dict.usage.domainsLabel}</span>
              <span dir="ltr" className="font-mono font-semibold text-slate-200">
                {usage.domains_used} / {usage.max_domains}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all ${barColor(
                  usagePercent(usage.domains_used, usage.max_domains),
                )}`}
                style={{
                  width: `${usagePercent(usage.domains_used, usage.max_domains)}%`,
                }}
              />
            </div>
          </div>

          <div className="flex min-w-[165px] flex-col gap-1">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="text-slate-400">
                {dict.usage.monthlyScansLabel}
              </span>
              <span dir="ltr" className="font-mono font-semibold text-slate-200">
                {usage.scans_used_this_month} / {usage.max_scans_per_month}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all ${barColor(
                  usagePercent(
                    usage.scans_used_this_month,
                    usage.max_scans_per_month,
                  ),
                )}`}
                style={{
                  width: `${usagePercent(
                    usage.scans_used_this_month,
                    usage.max_scans_per_month,
                  )}%`,
                }}
              />
            </div>
          </div>

          <div className="flex items-center gap-1.5 text-[11px]">
            <span className="text-slate-400">
              {dict.usage.activeApiKeysLabel}:
            </span>
            <span
              dir="ltr"
              className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono font-semibold text-cyan-300"
            >
              {usage.active_api_keys}
            </span>
          </div>

          <div className="flex items-center gap-1.5 text-[11px]">
            <span className="text-slate-400">
              {dict.usage.subdomainCapLabel}:
            </span>
            <span
              dir="ltr"
              className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono font-semibold text-slate-200"
            >
              {usage.max_subdomains_per_domain}
            </span>
          </div>
        </div>
      )}

      {expanded && (
        <form
          onSubmit={handleSubmit}
          className="border-t border-slate-800/80 px-5 py-4"
        >
          <div className="grid gap-4 md:grid-cols-12">
            <div className="md:col-span-4">
              <label
                htmlFor="ws-org-id"
                className="block text-xs font-medium text-slate-300"
              >
                Organization ID (UUID)
              </label>
              <input
                id="ws-org-id"
                type="text"
                value={orgId}
                onChange={(e) => setOrgId(e.target.value)}
                placeholder="00000000-0000-0000-0000-000000000000"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
              />
            </div>

            <div className="md:col-span-3">
              <span className="block text-xs font-medium text-slate-300">
                Authentication Mode
              </span>
              <div className="mt-1.5 grid grid-cols-2 rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setAuthMode("bearer")}
                  className={`rounded-md px-2 py-1.5 font-medium transition-colors ${
                    authMode === "bearer"
                      ? "bg-emerald-500/20 text-emerald-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Bearer JWT
                </button>
                <button
                  type="button"
                  onClick={() => setAuthMode("dev_header")}
                  className={`rounded-md px-2 py-1.5 font-medium transition-colors ${
                    authMode === "dev_header"
                      ? "bg-amber-500/20 text-amber-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Dev Header
                </button>
              </div>
            </div>

            <div className="md:col-span-5">
              {authMode === "bearer" ? (
                <>
                  <label
                    htmlFor="ws-bearer"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Supabase JWT Bearer Token
                  </label>
                  <div className="relative mt-1.5">
                    <KeyRound className="pointer-events-none absolute start-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                    <input
                      id="ws-bearer"
                      type="password"
                      value={bearerToken}
                      onChange={(e) => setBearerToken(e.target.value)}
                      placeholder="Paste RS256/ES256 access token"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pe-3 ps-8 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
                    />
                  </div>
                </>
              ) : (
                <>
                  <label
                    htmlFor="ws-dev-uid"
                    className="block text-xs font-medium text-amber-300"
                  >
                    Local Dev X-User-ID (UUID)
                  </label>
                  <input
                    id="ws-dev-uid"
                    type="text"
                    value={devUserId}
                    onChange={(e) => setDevUserId(e.target.value)}
                    placeholder="User UUID (requires ENV=development & JWT_DEV_BYPASS=true)"
                    className="mt-1.5 w-full rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-amber-400 focus:outline-none"
                  />
                </>
              )}
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <p className="text-[11px] text-slate-500">
              Credentials stay strictly in browser{" "}
              <code className="font-mono text-slate-400">sessionStorage</code>{" "}
              and are cleared when this tab closes.
            </p>
            <button
              type="submit"
              disabled={!canSubmit}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Plug className="h-3.5 w-3.5" />
              <span>Connect Workspace</span>
            </button>
          </div>

          {connected && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-4">
              <div className="space-y-0.5">
                <label
                  htmlFor="ws-report-lang"
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-200"
                >
                  <Languages className="h-3.5 w-3.5 text-cyan-400" />
                  <span>{dict.dashboard.reportLanguageLabel}</span>
                </label>
                <p className="text-[11px] text-slate-500">
                  {dict.dashboard.reportLanguageHelper}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <select
                  id="ws-report-lang"
                  value={reportLanguage ?? "en"}
                  disabled={reportLanguageSaving || reportLanguage === null}
                  onChange={(e) =>
                    onChangeReportLanguage(e.target.value as ReportLanguage)
                  }
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-cyan-500/70 focus:outline-none disabled:opacity-50"
                >
                  <option value="en">English (Default)</option>
                  <option value="ckb">Kurdish (Sorani)</option>
                  <option value="ar">Arabic</option>
                </select>
                {reportLanguageSaving && (
                  <span className="text-[11px] text-cyan-300">
                    {dict.dashboard.reportLanguageSaving}
                  </span>
                )}
                {!reportLanguageSaving && reportLanguageSaved && (
                  <span className="inline-flex items-center gap-0.5 text-[11px] font-semibold text-emerald-400">
                    <Check className="h-3 w-3" />
                    {dict.dashboard.reportLanguageSaved}
                  </span>
                )}
              </div>
            </div>
          )}
        </form>
      )}
    </section>
  );
}
