"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, Clock, ShieldAlert, X } from "lucide-react";

import { ApiError } from "@/lib/api-client";

interface ErrorBannerProps {
  error: ApiError | Error | string | null;
  onDismiss?: () => void;
}

export function ErrorBanner({ error, onDismiss }: ErrorBannerProps) {
  const initialRetry =
    error instanceof ApiError && error.retryAfterSeconds !== undefined
      ? error.retryAfterSeconds
      : 0;
  const [countdown, setCountdown] = useState<number>(initialRetry);

  useEffect(() => {
    setCountdown(initialRetry);
  }, [initialRetry, error]);

  useEffect(() => {
    if (countdown <= 0) return;
    const timer = window.setInterval(() => {
      setCountdown((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [countdown]);

  if (!error) return null;

  const isApi = error instanceof ApiError;
  const status = isApi ? error.status : null;
  const title = isApi ? error.problem.title : "Error";
  const detail = isApi
    ? error.problem.detail
    : typeof error === "string"
      ? error
      : error.message;
  const requestId = isApi ? error.problem.request_id : null;
  const problemType = isApi ? error.problem.type : null;

  let contextualHint: string | null = null;
  if (status === 429) {
    contextualHint =
      countdown > 0
        ? `Rate limit active. You can retry in approximately ${countdown}s.`
        : "Rate limit window reset — you may retry your check now.";
  } else if (problemType?.includes("ssrf-blocked")) {
    contextualHint =
      "SecScan blocks private networks, loopback addresses, CGNAT, and cloud metadata IPs to protect internal infrastructure.";
  } else if (problemType?.includes("domain-not-verified")) {
    contextualHint =
      "Active scans require live cryptographic DNS TXT verification (INV-01). Verify ownership in the Domains tab first.";
  } else if (problemType?.includes("quota-exceeded")) {
    contextualHint =
      "Your organization plan limit has been reached. Wait for active scans to finish or upgrade your tier.";
  } else if (status === 401) {
    contextualHint =
      "Check your Bearer JWT or Local Dev X-User-ID (and ensure JWT_DEV_BYPASS=true in .env for local dev header auth).";
  }

  const isRateLimit = status === 429;
  const Icon = isRateLimit ? Clock : status === 403 ? ShieldAlert : AlertTriangle;

  return (
    <div
      role="alert"
      className={`rounded-xl border p-4 text-sm ${
        isRateLimit
          ? "border-amber-500/40 bg-amber-950/30 text-amber-100"
          : "border-rose-500/40 bg-rose-950/35 text-rose-100"
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Icon
            className={`mt-0.5 h-5 w-5 shrink-0 ${
              isRateLimit ? "text-amber-400" : "text-rose-400"
            }`}
          />
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold">{title}</span>
              {status !== null && status > 0 && (
                <span className="rounded bg-black/30 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                  HTTP {status}
                </span>
              )}
            </div>
            <p className="text-slate-200">{detail}</p>
            {contextualHint && (
              <p className="text-xs text-slate-300/90">{contextualHint}</p>
            )}
            {requestId && (
              <p className="pt-1 font-mono text-[11px] text-slate-400">
                Request ID: {requestId}
              </p>
            )}
          </div>
        </div>
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss error"
            className="rounded-lg p-1 text-slate-400 transition-colors hover:bg-white/10 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>
    </div>
  );
}
