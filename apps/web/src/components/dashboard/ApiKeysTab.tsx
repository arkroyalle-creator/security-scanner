"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldOff,
  X,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import {
  ApiError,
  createApiKey,
  listApiKeys,
  revokeApiKey,
} from "@/lib/api-client";
import type {
  ApiKeyItem,
  ApiKeyScope,
  WorkspaceCredentials,
} from "@/lib/types";

interface ApiKeysTabProps {
  credentials: WorkspaceCredentials;
}

const ALL_SCOPES: readonly ApiKeyScope[] = [
  "scans:trigger",
  "scans:write",
  "scans:read",
  "findings:read",
  "findings:write",
  "domains:read",
  "reports:read",
];

export function ApiKeysTab({ credentials }: ApiKeysTabProps) {
  const { dict } = useLanguage();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const [name, setName] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<ApiKeyScope[]>([
    "scans:trigger",
    "findings:read",
  ]);

  // One-time plaintext secret kept strictly in transient React memory — NEVER persisted.
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Two-step inline revoke confirmation state (never uses window.confirm).
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      setCreatedSecret(null);
    };
  }, []);

  const fetchKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listApiKeys(credentials);
      setKeys(res.items);
    } catch (err) {
      setError(err instanceof Error ? err : new Error(dict.apiKeys.loadError));
    } finally {
      setLoading(false);
    }
  }, [credentials, dict.apiKeys.loadError]);

  useEffect(() => {
    void fetchKeys();
  }, [fetchKeys]);

  function toggleScope(scope: ApiKeyScope) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  async function handleCreate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!name.trim()) return;
    if (selectedScopes.length === 0) {
      setError(new Error(dict.apiKeys.scopeError));
      return;
    }

    setSubmitting(true);
    setError(null);
    setCopiedSecret(false);
    try {
      const created = await createApiKey(credentials, {
        name: name.trim(),
        scopes: selectedScopes,
      });
      setCreatedSecret(created.plaintext_key);
      setName("");
      await fetchKeys();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error(dict.apiKeys.createError),
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCopySecret() {
    if (!createdSecret) return;
    try {
      await navigator.clipboard.writeText(createdSecret);
      setCopiedSecret(true);
      window.setTimeout(() => setCopiedSecret(false), 2000);
    } catch {
      // Ignore if clipboard API is unavailable.
    }
  }

  function handleDismissSecret() {
    setCreatedSecret(null);
    setCopiedSecret(false);
  }

  async function handleConfirmRevoke(keyId: string) {
    setRevokingId(keyId);
    setError(null);
    try {
      await revokeApiKey(credentials, keyId);
      setConfirmRevokeId(null);
      await fetchKeys();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error(dict.apiKeys.revokeError),
      );
    } finally {
      setRevokingId(null);
    }
  }

  return (
    <div className="space-y-6">
      {/* Create Scoped API Key Form */}
      <form
        onSubmit={handleCreate}
        className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {dict.apiKeys.title}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {dict.apiKeys.subtitle}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void fetchKeys()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{dict.apiKeys.refresh}</span>
          </button>
        </div>

        <div className="mt-4 space-y-4">
          <div>
            <label
              htmlFor="api-key-name"
              className="block text-xs font-medium text-slate-300"
            >
              {dict.apiKeys.nameLabel}
            </label>
            <input
              id="api-key-name"
              type="text"
              maxLength={120}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={dict.apiKeys.namePlaceholder}
              className="mt-1.5 w-full max-w-md rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
            />
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-300">
              {dict.apiKeys.scopesLabel}
            </span>
            <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {ALL_SCOPES.map((scope) => {
                const checked = selectedScopes.includes(scope);
                return (
                  <label
                    key={scope}
                    className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs transition-colors ${
                      checked
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                        : "border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700"
                    }`}
                  >
                    <span className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleScope(scope)}
                        className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-emerald-500"
                      />
                      <span>{dict.apiKeys.scopes[scope]}</span>
                    </span>
                    <span
                      dir="ltr"
                      className="font-mono text-[10px] text-slate-400"
                    >
                      {scope}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          <div>
            <button
              type="submit"
              disabled={submitting || !name.trim() || selectedScopes.length === 0}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {submitting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Plus className="h-3.5 w-3.5" />
              )}
              <span>
                {submitting
                  ? dict.apiKeys.creatingButton
                  : dict.apiKeys.createButton}
              </span>
            </button>
          </div>
        </div>
      </form>

      {/* One-Time Plaintext Secret Reveal Box */}
      {createdSecret !== null && (
        <section
          role="alert"
          className="rounded-2xl border border-amber-500/50 bg-amber-950/30 p-5 shadow-lg"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
              <div>
                <h3 className="text-sm font-bold text-amber-200">
                  {dict.apiKeys.revealTitle}
                </h3>
                <p className="mt-1 text-xs text-amber-200/80">
                  {dict.apiKeys.revealWarning}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleDismissSecret}
              className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
            >
              <X className="h-3.5 w-3.5" />
              <span>{dict.apiKeys.dismissButton}</span>
            </button>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <code
              dir="ltr"
              className="flex-1 overflow-x-auto rounded-xl border border-amber-500/30 bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-emerald-300"
            >
              {createdSecret}
            </code>
            <button
              type="button"
              onClick={() => void handleCopySecret()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-amber-400 px-3.5 py-2.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-amber-300"
            >
              {copiedSecret ? (
                <>
                  <Check className="h-3.5 w-3.5" />
                  <span>{dict.apiKeys.copiedButton}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>{dict.apiKeys.copyButton}</span>
                </>
              )}
            </button>
          </div>
        </section>
      )}

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {/* Existing Keys Table */}
      {loading && keys.length === 0 ? (
        <div className="h-36 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : keys.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <KeyRound className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            {dict.apiKeys.emptyTitle}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {dict.apiKeys.emptySubtitle}
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-[#0B1120]/95">
          <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
            <thead className="bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colName}</th>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colPrefix}</th>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colScopes}</th>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colStatus}</th>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colLastUsed}</th>
                <th className="px-4 py-3 text-start">{dict.apiKeys.colCreated}</th>
                <th className="px-4 py-3 text-end">{dict.apiKeys.colActions}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {keys.map((item) => {
                const isRevoked = item.revoked_at !== null;
                const isConfirming = confirmRevokeId === item.id;
                const isRevoking = revokingId === item.id;

                return (
                  <tr
                    key={item.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5 font-semibold text-slate-100">
                      {item.name}
                    </td>
                    <td className="px-4 py-3.5">
                      <code
                        dir="ltr"
                        className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
                      >
                        {item.key_prefix}…
                      </code>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap gap-1">
                        {item.scopes.map((sc) => (
                          <span
                            key={sc}
                            dir="ltr"
                            className="rounded-md border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {sc}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      {isRevoked ? (
                        <span className="inline-flex rounded-full border border-rose-500/30 bg-rose-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-rose-300">
                          {dict.apiKeys.statusRevoked}
                        </span>
                      ) : (
                        <span className="inline-flex rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                          {dict.apiKeys.statusActive}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      {item.last_used_at ? (
                        <span dir="ltr" className="font-mono text-[11px]">
                          {new Date(item.last_used_at).toLocaleString()}
                        </span>
                      ) : (
                        <span>{dict.apiKeys.neverUsed}</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      <span dir="ltr" className="font-mono text-[11px]">
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-end">
                      {isRevoked ? (
                        <button
                          type="button"
                          disabled
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900/50 px-2.5 py-1 text-[11px] font-medium text-slate-600"
                        >
                          <ShieldOff className="h-3 w-3" />
                          <span>{dict.apiKeys.statusRevoked}</span>
                        </button>
                      ) : isConfirming ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isRevoking}
                            onClick={() => void handleConfirmRevoke(item.id)}
                            className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                          >
                            {isRevoking && (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            )}
                            <span>{dict.apiKeys.confirmRevokeButton}</span>
                          </button>
                          <button
                            type="button"
                            disabled={isRevoking}
                            onClick={() => setConfirmRevokeId(null)}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:text-slate-100"
                          >
                            {dict.apiKeys.cancelButton}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRevokeId(item.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
                        >
                          <ShieldOff className="h-3 w-3" />
                          <span>{dict.apiKeys.revokeButton}</span>
                        </button>
                      )}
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
