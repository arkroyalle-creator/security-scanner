"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Cpu,
  Globe2,
  Loader2,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { ApiError, listDomainAssets } from "@/lib/api-client";
import type {
  AssetInventorySummary,
  AssetItem,
  DomainRecord,
  WorkspaceCredentials,
} from "@/lib/types";

interface AssetsTabProps {
  credentials: WorkspaceCredentials;
  domains: DomainRecord[];
}

export function AssetsTab({ credentials, domains }: AssetsTabProps) {
  const { dict } = useLanguage();
  const [selectedDomainId, setSelectedDomainId] = useState<string>(
    domains[0]?.id ?? "",
  );
  const [searchQuery, setSearchQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [activeOnly, setActiveOnly] = useState(false);
  const [selectedTech, setSelectedTech] = useState<string>("");

  const [summary, setSummary] = useState<AssetInventorySummary | null>(null);
  const [items, setItems] = useState<AssetItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);

  useEffect(() => {
    if (!selectedDomainId && domains[0]) {
      setSelectedDomainId(domains[0].id);
    }
  }, [domains, selectedDomainId]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchQuery.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchQuery]);

  const fetchAssets = useCallback(async () => {
    if (!selectedDomainId) {
      setSummary(null);
      setItems([]);
      setNextCursor(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await listDomainAssets(credentials, selectedDomainId, {
        isActive: activeOnly ? true : undefined,
        tech: selectedTech || undefined,
        q: debouncedQuery || undefined,
        limit: 25,
      });
      setSummary(res.summary);
      setItems(res.items);
      setNextCursor(res.next_cursor);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load assets."),
      );
    } finally {
      setLoading(false);
    }
  }, [credentials, selectedDomainId, activeOnly, selectedTech, debouncedQuery]);

  useEffect(() => {
    void fetchAssets();
  }, [fetchAssets]);

  async function handleLoadMore() {
    if (!selectedDomainId || !nextCursor) return;
    setLoadingMore(true);
    setError(null);
    try {
      const res = await listDomainAssets(credentials, selectedDomainId, {
        isActive: activeOnly ? true : undefined,
        tech: selectedTech || undefined,
        q: debouncedQuery || undefined,
        cursor: nextCursor,
        limit: 25,
      });
      setItems((prev) => [...prev, ...res.items]);
      setNextCursor(res.next_cursor);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load more assets."),
      );
    } finally {
      setLoadingMore(false);
    }
  }

  function renderTlsBadge(asset: AssetItem) {
    if (asset.tls_days_remaining === null) {
      return (
        <span className="inline-flex rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-400">
          {dict.assets.tlsNone}
        </span>
      );
    }
    if (asset.tls_days_remaining < 0) {
      return (
        <span
          dir="ltr"
          className="inline-flex rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-300"
        >
          {dict.assets.tlsExpired} ({asset.tls_days_remaining}
          {dict.assets.daysSuffix})
        </span>
      );
    }
    if (asset.tls_days_remaining <= 30) {
      return (
        <span
          dir="ltr"
          className="inline-flex rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-300"
        >
          {dict.assets.tlsExpiring} ({asset.tls_days_remaining}
          {dict.assets.daysSuffix})
        </span>
      );
    }
    return (
      <span
        dir="ltr"
        className="inline-flex rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-300"
      >
        {dict.assets.tlsValid} ({asset.tls_days_remaining}
        {dict.assets.daysSuffix})
      </span>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header & Domain Picker */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            {dict.assets.title}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {dict.assets.subtitle}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedDomainId}
            onChange={(e) => {
              setSelectedDomainId(e.target.value);
              setSelectedTech("");
            }}
            aria-label="Select domain for assets"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            {domains.length === 0 ? (
              <option value="">{dict.assets.noDomains}</option>
            ) : (
              domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname}
                </option>
              ))
            )}
          </select>

          <button
            type="button"
            onClick={() => void fetchAssets()}
            disabled={loading || !selectedDomainId}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{dict.assets.refresh}</span>
          </button>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{dict.assets.kpiTotal}</span>
            <Globe2 className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-100">
            {summary?.total_assets ?? 0}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{dict.assets.kpiActive}</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-emerald-300">
            {summary?.active_assets ?? 0}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{dict.assets.kpiExpiringTls}</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <p
            className={`mt-2 font-mono text-2xl font-bold ${
              (summary?.expiring_tls_soon ?? 0) > 0
                ? "text-amber-300"
                : "text-slate-100"
            }`}
          >
            {summary?.expiring_tls_soon ?? 0}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{dict.assets.kpiTechnologies}</span>
            <Cpu className="h-4 w-4 text-sky-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-sky-300">
            {summary?.unique_technologies.length ?? 0}
          </p>
        </div>
      </div>

      {/* Filter Bar + Clickable Technology Chips */}
      <div className="space-y-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute start-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={dict.assets.searchPlaceholder}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2 pe-3 ps-9 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
            />
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={activeOnly}
              onChange={(e) => setActiveOnly(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-emerald-500"
            />
            <span>{dict.assets.activeOnly}</span>
          </label>
        </div>

        {summary && summary.unique_technologies.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSelectedTech("")}
              className={`rounded-full px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                selectedTech === ""
                  ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
              }`}
            >
              {dict.assets.allTechnologies}
            </button>
            {summary.unique_technologies.map((tag) => {
              const active = selectedTech === tag;
              return (
                <button
                  key={tag}
                  type="button"
                  dir="ltr"
                  onClick={() => setSelectedTech(active ? "" : tag)}
                  className={`rounded-full px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors ${
                    active
                      ? "border border-cyan-500/50 bg-cyan-500/20 text-cyan-200"
                      : "border border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600"
                  }`}
                >
                  {tag}
                </button>
              );
            })}
          </div>
        )}
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {/* Asset Table */}
      {loading && items.length === 0 ? (
        <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : items.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <Server className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            {dict.assets.emptyTitle}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {dict.assets.emptySubtitle}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-[#0B1120]/95">
            <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
              <thead className="bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3 text-start">{dict.assets.colHost}</th>
                  <th className="px-4 py-3 text-start">{dict.assets.colStatus}</th>
                  <th className="px-4 py-3 text-start">{dict.assets.colIps}</th>
                  <th className="px-4 py-3 text-start">{dict.assets.colTech}</th>
                  <th className="px-4 py-3 text-start">{dict.assets.colTls}</th>
                  <th className="px-4 py-3 text-start">{dict.assets.colLastSeen}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {items.map((asset) => (
                  <tr
                    key={asset.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          dir="ltr"
                          className="font-mono font-semibold text-slate-100"
                        >
                          {asset.hostname}
                        </span>
                        <span
                          dir="ltr"
                          className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                        >
                          {asset.asset_type}
                        </span>
                        {!asset.is_active && (
                          <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-slate-400">
                            {dict.assets.inactiveBadge}
                          </span>
                        )}
                      </div>
                      {asset.page_title && (
                        <p className="mt-0.5 max-w-xs truncate text-[11px] text-slate-400">
                          {asset.page_title}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      {asset.http_status !== null ? (
                        <span
                          dir="ltr"
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                            asset.http_status < 400
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                              : asset.http_status < 500
                                ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                                : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                          }`}
                        >
                          {asset.http_status}
                        </span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      {asset.ip_addresses.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {asset.ip_addresses.map((ip) => (
                            <span
                              key={ip}
                              dir="ltr"
                              className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-300"
                            >
                              {ip}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      {asset.tech_stack.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {asset.tech_stack.map((tag) => (
                            <span
                              key={tag}
                              dir="ltr"
                              className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-200"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="space-y-1">
                        {renderTlsBadge(asset)}
                        {asset.tls_issuer && (
                          <div className="text-[10px] text-slate-500">
                            {asset.tls_issuer}
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      <span dir="ltr" className="font-mono text-[11px]">
                        {new Date(asset.last_seen_at).toLocaleString()}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {nextCursor !== null && (
            <div className="flex justify-center">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 disabled:opacity-50"
              >
                {loadingMore && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>{dict.assets.loadMore}</span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
