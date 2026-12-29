"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Bell,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { SeverityBadge } from "@/components/SeverityBadge";
import {
  ApiError,
  createNotificationChannel,
  deleteNotificationChannel,
  listNotificationChannels,
} from "@/lib/api-client";
import type {
  ChannelType,
  FindingSeverity,
  NotificationChannelRecord,
  WorkspaceCredentials,
} from "@/lib/types";

interface NotificationsTabProps {
  credentials: WorkspaceCredentials;
}

export function NotificationsTab({ credentials }: NotificationsTabProps) {
  const [channels, setChannels] = useState<NotificationChannelRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const [name, setName] = useState("");
  const [channelType, setChannelType] = useState<ChannelType>("webhook");
  const [minSeverity, setMinSeverity] = useState<FindingSeverity>("high");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [signingSecret, setSigningSecret] = useState("");
  const [recipientEmail, setRecipientEmail] = useState("");

  const fetchChannels = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listNotificationChannels(credentials);
      setChannels(res.items);
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Failed to load notification channels."),
      );
    } finally {
      setLoading(false);
    }
  }, [credentials]);

  useEffect(() => {
    void fetchChannels();
  }, [fetchChannels]);

  async function handleCreate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!name.trim()) return;
    setSubmitting(true);
    setError(null);

    const config: Record<string, string> = {};
    if (channelType === "email") {
      config["email"] = recipientEmail.trim();
    } else {
      config["url"] = webhookUrl.trim();
      if (signingSecret.trim()) {
        config["secret"] = signingSecret.trim();
      }
    }

    try {
      await createNotificationChannel(credentials, {
        name: name.trim(),
        channel_type: channelType,
        config,
        min_severity: minSeverity,
      });
      setName("");
      setWebhookUrl("");
      setSigningSecret("");
      setRecipientEmail("");
      await fetchChannels();
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Failed to create notification channel."),
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete(channelId: string) {
    setBusyId(channelId);
    setError(null);
    try {
      await deleteNotificationChannel(credentials, channelId);
      await fetchChannels();
    } catch (err) {
      setError(
        err instanceof Error
          ? err
          : new Error("Failed to delete notification channel."),
      );
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleCreate}
        className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Add Encrypted Alert Channel
            </h2>
            <p className="text-xs text-slate-400">
              Secrets and URLs are encrypted at rest with AES-256-GCM and SSRF-validated on registration &amp; dispatch.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void fetchChannels()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-12">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Channel Name (e.g. SOC Slack)"
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-4"
          />

          <select
            value={channelType}
            onChange={(e) => setChannelType(e.target.value as ChannelType)}
            aria-label="Channel type"
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none sm:col-span-4"
          >
            <option value="webhook">HTTPS Webhook (HMAC-SHA256)</option>
            <option value="slack">Slack Incoming Webhook</option>
            <option value="discord">Discord Webhook</option>
            <option value="email">Email (Resend)</option>
          </select>

          <select
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value as FindingSeverity)}
            aria-label="Minimum severity"
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none sm:col-span-4"
          >
            <option value="critical">Min Severity: Critical</option>
            <option value="high">Min Severity: High</option>
            <option value="medium">Min Severity: Medium</option>
            <option value="low">Min Severity: Low</option>
            <option value="info">Min Severity: Info</option>
          </select>

          {channelType === "email" ? (
            <input
              type="email"
              value={recipientEmail}
              onChange={(e) => setRecipientEmail(e.target.value)}
              placeholder="secops@yourdomain.com"
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-9"
            />
          ) : (
            <>
              <input
                type="url"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder="https://hooks.yourdomain.com/secscan"
                className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-5"
              />
              <input
                type="password"
                value={signingSecret}
                onChange={(e) => setSigningSecret(e.target.value)}
                placeholder="Optional HMAC signing secret (8+ chars)"
                className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-4"
              />
            </>
          )}

          <button
            type="submit"
            disabled={submitting || !name.trim()}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:opacity-50 sm:col-span-3"
          >
            {submitting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Plus className="h-3.5 w-3.5" />
            )}
            <span>Add Channel</span>
          </button>
        </div>
      </form>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      <div className="space-y-3">
        {loading && channels.length === 0 ? (
          <div className="h-32 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
        ) : channels.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
            <Bell className="mx-auto h-8 w-8 text-slate-600" />
            <p className="mt-2 text-sm font-medium text-slate-300">
              No notification channels configured.
            </p>
          </div>
        ) : (
          channels.map((ch) => (
            <article
              key={ch.id}
              className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4"
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-100">
                    {ch.name}
                  </h3>
                  <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] uppercase text-cyan-300">
                    {ch.channel_type}
                  </span>
                  <SeverityBadge severity={ch.min_severity} />
                  {ch.has_signing_secret && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                      <KeyRound className="h-2.5 w-2.5" />
                      HMAC Signed
                    </span>
                  )}
                </div>
                <p className="font-mono text-xs text-slate-400">
                  Target (masked): {ch.target_hint}
                </p>
              </div>

              <button
                type="button"
                disabled={busyId === ch.id}
                onClick={() => void handleDelete(ch.id)}
                aria-label={`Delete channel ${ch.name}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
              >
                {busyId === ch.id ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Trash2 className="h-3.5 w-3.5" />
                )}
                <span>Delete</span>
              </button>
            </article>
          ))
        )}
      </div>
    </div>
  );
}
