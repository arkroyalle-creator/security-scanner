"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Bell,
  ChevronDown,
  ChevronUp,
  History,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { SeverityBadge } from "@/components/SeverityBadge";
import {
  ApiError,
  createNotificationChannel,
  deleteNotificationChannel,
  listChannelDeliveries,
  listNotificationChannels,
} from "@/lib/api-client";
import type {
  ChannelType,
  DeliveryStatus,
  FindingSeverity,
  NotificationChannelRecord,
  WebhookDeliveryItem,
  WorkspaceCredentials,
} from "@/lib/types";

interface NotificationsTabProps {
  credentials: WorkspaceCredentials;
}

const DELIVERY_BADGE_STYLES: Record<DeliveryStatus, string> = {
  delivered: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  failed: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  pending: "border-amber-500/40 bg-amber-500/15 text-amber-300",
};

export function NotificationsTab({ credentials }: NotificationsTabProps) {
  const { dict } = useLanguage();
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
  const [telegramBotToken, setTelegramBotToken] = useState("");
  const [telegramChatId, setTelegramChatId] = useState("");

  // Lazy-loaded delivery history state per channelId.
  const [expandedChannels, setExpandedChannels] = useState<Record<string, boolean>>({});
  const [deliveriesByChannel, setDeliveriesByChannel] = useState<
    Record<string, WebhookDeliveryItem[]>
  >({});
  const [deliveriesLoading, setDeliveriesLoading] = useState<Record<string, boolean>>({});
  const [deliveriesError, setDeliveriesError] = useState<Record<string, string | null>>({});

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

  const loadDeliveries = useCallback(
    async (channelId: string) => {
      setDeliveriesLoading((prev) => ({ ...prev, [channelId]: true }));
      setDeliveriesError((prev) => ({ ...prev, [channelId]: null }));
      try {
        const res = await listChannelDeliveries(credentials, channelId, 15);
        setDeliveriesByChannel((prev) => ({ ...prev, [channelId]: res.items }));
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : dict.notifications.loadDeliveriesError;
        setDeliveriesError((prev) => ({ ...prev, [channelId]: msg }));
      } finally {
        setDeliveriesLoading((prev) => ({ ...prev, [channelId]: false }));
      }
    },
    [credentials, dict.notifications.loadDeliveriesError],
  );

  function toggleHistory(channelId: string) {
    const nextOpen = !expandedChannels[channelId];
    setExpandedChannels((prev) => ({ ...prev, [channelId]: nextOpen }));
    if (nextOpen && deliveriesByChannel[channelId] === undefined) {
      void loadDeliveries(channelId);
    }
  }

  async function handleCreate(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!name.trim()) return;
    setSubmitting(true);
    setError(null);

    const config: Record<string, string> = {};
    if (channelType === "email") {
      config["email"] = recipientEmail.trim();
    } else if (channelType === "telegram") {
      config["bot_token"] = telegramBotToken.trim();
      config["chat_id"] = telegramChatId.trim();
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
      setTelegramBotToken("");
      setTelegramChatId("");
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

  function formatDeliveryStatus(status: DeliveryStatus): string {
    if (status === "delivered") return dict.notifications.statusDelivered;
    if (status === "failed") return dict.notifications.statusFailed;
    return dict.notifications.statusPending;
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
            <option value="slack">Slack Incoming Webhook (Block Kit)</option>
            <option value="discord">Discord Webhook (Rich Embed)</option>
            <option value="telegram">Telegram Bot Alert</option>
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
              dir="ltr"
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-9"
            />
          ) : channelType === "telegram" ? (
            <>
              <input
                type="password"
                value={telegramBotToken}
                onChange={(e) => setTelegramBotToken(e.target.value)}
                placeholder="Telegram Bot Token"
                dir="ltr"
                className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-5"
              />
              <input
                type="text"
                value={telegramChatId}
                onChange={(e) => setTelegramChatId(e.target.value)}
                placeholder="Telegram Chat ID (e.g. -1001234567890)"
                dir="ltr"
                className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-4"
              />
            </>
          ) : (
            <>
              <input
                type="url"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder="https://hooks.yourdomain.com/secscan"
                dir="ltr"
                className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none sm:col-span-5"
              />
              <input
                type="password"
                value={signingSecret}
                onChange={(e) => setSigningSecret(e.target.value)}
                placeholder="Optional HMAC signing secret (8+ chars)"
                dir="ltr"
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
          channels.map((ch) => {
            const isExpanded = Boolean(expandedChannels[ch.id]);
            const channelDeliveries = deliveriesByChannel[ch.id] ?? [];
            const isLoadingDeliveries = Boolean(deliveriesLoading[ch.id]);
            const deliveryErr = deliveriesError[ch.id] ?? null;

            return (
              <article
                key={ch.id}
                className="overflow-hidden rounded-2xl border border-slate-800 bg-[#0B1120]/95"
              >
                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-100">
                        {ch.name}
                      </h3>
                      <span
                        dir="ltr"
                        className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] uppercase text-cyan-300"
                      >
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
                    <p dir="ltr" className="font-mono text-xs text-slate-400">
                      Target (masked): {ch.target_hint}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      aria-expanded={isExpanded}
                      onClick={() => toggleHistory(ch.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-200"
                    >
                      <History className="h-3.5 w-3.5 text-cyan-400" />
                      <span>
                        {isExpanded
                          ? dict.notifications.hideHistory
                          : dict.notifications.deliveryHistory}
                      </span>
                      {isExpanded ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </button>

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
                  </div>
                </div>

                {isExpanded && (
                  <div className="border-t border-slate-800/80 bg-slate-950/60 px-4 py-3">
                    <div className="mb-2.5 flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-300">
                        {dict.notifications.deliveryHistory}
                      </span>
                      <button
                        type="button"
                        disabled={isLoadingDeliveries}
                        onClick={() => void loadDeliveries(ch.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-300 hover:text-slate-100 disabled:opacity-50"
                      >
                        <RefreshCw
                          className={`h-3 w-3 ${isLoadingDeliveries ? "animate-spin" : ""}`}
                        />
                        <span>{dict.notifications.refreshDeliveries}</span>
                      </button>
                    </div>

                    {isLoadingDeliveries && channelDeliveries.length === 0 ? (
                      <div className="h-16 animate-pulse rounded-xl bg-slate-900/70" />
                    ) : deliveryErr ? (
                      <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                        {deliveryErr}
                      </p>
                    ) : channelDeliveries.length === 0 ? (
                      <p className="rounded-lg border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                        {dict.notifications.emptyDeliveries}
                      </p>
                    ) : (
                      <div className="overflow-x-auto rounded-xl border border-slate-800">
                        <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
                          <thead className="bg-slate-900/80 text-[10px] uppercase tracking-wider text-slate-400">
                            <tr>
                              <th className="px-3 py-2 text-start">
                                {dict.notifications.colStatus}
                              </th>
                              <th className="px-3 py-2 text-start">
                                {dict.notifications.colHttpStatus}
                              </th>
                              <th className="px-3 py-2 text-start">
                                {dict.notifications.colAttempt}
                              </th>
                              <th className="px-3 py-2 text-start">
                                {dict.notifications.colTime}
                              </th>
                              <th className="px-3 py-2 text-start">
                                {dict.notifications.colDetail}
                              </th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {channelDeliveries.map((d) => (
                              <tr key={d.id} className="hover:bg-slate-900/40">
                                <td className="px-3 py-2">
                                  <span
                                    className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                      DELIVERY_BADGE_STYLES[d.status]
                                    }`}
                                  >
                                    {formatDeliveryStatus(d.status)}
                                  </span>
                                </td>
                                <td
                                  dir="ltr"
                                  className="px-3 py-2 font-mono text-slate-200"
                                >
                                  {d.http_status !== null ? d.http_status : "—"}
                                </td>
                                <td
                                  dir="ltr"
                                  className="px-3 py-2 font-mono text-slate-300"
                                >
                                  #{d.attempt_number}
                                </td>
                                <td
                                  dir="ltr"
                                  className="px-3 py-2 font-mono text-[11px] text-slate-400"
                                >
                                  {new Date(d.created_at).toLocaleString()}
                                </td>
                                <td className="max-w-xs truncate px-3 py-2 text-[11px] text-rose-300">
                                  {d.error_detail ?? (
                                    <span className="text-slate-600">—</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>
    </div>
  );
}
