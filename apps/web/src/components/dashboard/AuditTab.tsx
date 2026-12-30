"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Loader2,
  Lock,
  RefreshCw,
  ScrollText,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { ApiError, listAuditLogs } from "@/lib/api-client";
import type { AuditLogItem, WorkspaceCredentials } from "@/lib/types";

interface AuditTabProps {
  credentials: WorkspaceCredentials;
}

const RESOURCE_TYPES = [
  "domain",
  "scan_job",
  "finding",
  "api_key",
  "notification_channel",
  "organization",
];

function formatMetadataEntries(meta: Record<string, unknown>): [string, string][] {
  return Object.entries(meta)
    .slice(0, 4)
    .map(([k, v]) => {
      if (v === null || v === undefined) return [k, "—"];
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        return [k, String(v).slice(0, 48)];
      }
      if (Array.isArray(v)) {
        return [k, v.map(String).join(",").slice(0, 48)];
      }
      return [k, JSON.stringify(v).slice(0, 48)];
    });
}

export function AuditTab({ credentials }: AuditTabProps) {
  const { dict } = useLanguage();
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [distinctActions, setDistinctActions] = useState<string[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [forbidden, setForbidden] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const fetchLogs = useCallback(
    async (cursor?: string, append = false) => {
      if (append) {
        setLoadingMore(true);
      } else {
        setLoading(true);
        setError(null);
        setForbidden(false);
      }
      try {
        const res = await listAuditLogs(credentials, {
          action: actionFilter || undefined,
          resourceType: resourceFilter || undefined,
          cursor,
          limit: 25,
        });
        setDistinctActions(res.distinct_actions);
        setNextCursor(res.next_cursor);
        setItems((prev) => (append ? [...prev, ...res.items] : res.items));
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          setForbidden(true);
          setItems([]);
          setNextCursor(null);
        } else {
          setError(
            err instanceof Error ? err : new Error("Failed to load audit logs."),
          );
        }
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [credentials, actionFilter, resourceFilter],
  );

  useEffect(() => {
    void fetchLogs(undefined, false);
  }, [fetchLogs]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            {dict.audit.title}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">{dict.audit.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            aria-label="Filter by audit action"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">{dict.audit.allActions}</option>
            {distinctActions.map((act) => (
              <option key={act} value={act}>
                {act}
              </option>
            ))}
          </select>

          <select
            value={resourceFilter}
            onChange={(e) => setResourceFilter(e.target.value)}
            aria-label="Filter by resource type"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">{dict.audit.allResources}</option>
            {RESOURCE_TYPES.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => void fetchLogs(undefined, false)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{dict.audit.refresh}</span>
          </button>
        </div>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {forbidden ? (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-8 text-center">
          <Lock className="mx-auto h-8 w-8 text-amber-400" />
          <h3 className="mt-2.5 text-sm font-semibold text-amber-200">
            {dict.audit.adminRequiredTitle}
          </h3>
          <p className="mx-auto mt-1 max-w-md text-xs text-amber-200/80">
            {dict.audit.adminRequiredBody}
          </p>
        </div>
      ) : loading && items.length === 0 ? (
        <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : items.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <ScrollText className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            {dict.audit.emptyTitle}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {dict.audit.emptySubtitle}
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-[#0B1120]/95">
            <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
              <thead className="bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3 text-start">{dict.audit.colTime}</th>
                  <th className="px-4 py-3 text-start">{dict.audit.colAction}</th>
                  <th className="px-4 py-3 text-start">{dict.audit.colResource}</th>
                  <th className="px-4 py-3 text-start">{dict.audit.colActor}</th>
                  <th className="px-4 py-3 text-start">{dict.audit.colIp}</th>
                  <th className="px-4 py-3 text-start">{dict.audit.colMetadata}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {items.map((row) => {
                  const metaEntries = formatMetadataEntries(row.metadata);
                  return (
                    <tr
                      key={row.id}
                      className="transition-colors hover:bg-slate-900/50"
                    >
                      <td
                        dir="ltr"
                        className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400"
                      >
                        {new Date(row.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          dir="ltr"
                          className="inline-flex rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-300"
                        >
                          {row.action}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div
                          dir="ltr"
                          className="font-mono text-xs font-medium text-slate-200"
                        >
                          {row.resource_type}
                        </div>
                        {row.resource_id && (
                          <div
                            dir="ltr"
                            className="font-mono text-[10px] text-slate-500"
                          >
                            {row.resource_id.slice(0, 12)}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {row.actor_user_id ? (
                          <span
                            dir="ltr"
                            className="font-mono text-[11px] text-slate-300"
                          >
                            {row.actor_user_id.slice(0, 12)}
                          </span>
                        ) : (
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                            {dict.audit.actorSystem}
                          </span>
                        )}
                      </td>
                      <td
                        dir="ltr"
                        className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400"
                      >
                        {row.ip_address ?? "—"}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {metaEntries.length === 0 ? (
                            <span className="text-slate-600">—</span>
                          ) : (
                            metaEntries.map(([k, v]) => (
                              <span
                                key={k}
                                dir="ltr"
                                className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                              >
                                <span className="text-slate-500">{k}:</span> {v}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {nextCursor !== null && (
            <div className="flex justify-center">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void fetchLogs(nextCursor, true)}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-5 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 disabled:opacity-50"
              >
                {loadingMore && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>{dict.audit.loadMore}</span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
