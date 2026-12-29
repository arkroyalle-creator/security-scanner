"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Clock,
  FileText,
  Loader2,
  Lock,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  XCircle,
  Zap,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { ScoreGauge } from "@/components/ScoreGauge";
import { StatusBadge } from "@/components/StatusBadge";
import { ApiError, runPublicInstantCheck } from "@/lib/api-client";
import type { PassiveCheckItem, PublicInstantCheckResponse } from "@/lib/types";
import { extractHostnameInput } from "@/lib/url-input";

function CheckIcon({ status }: { status: PassiveCheckItem["status"] }) {
  if (status === "pass") {
    return <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />;
  }
  if (status === "warn") {
    return <AlertTriangle className="h-5 w-5 shrink-0 text-amber-400" />;
  }
  return <XCircle className="h-5 w-5 shrink-0 text-rose-400" />;
}

export function PassiveCheckerView() {
  const { dict } = useLanguage();
  const [hostname, setHostname] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [result, setResult] = useState<PublicInstantCheckResponse | null>(null);

  async function executeCheck(target: string) {
    const cleaned = extractHostnameInput(target);
    if (!cleaned) return;
    if (cleaned !== target) {
      setHostname(cleaned);
    }
    setLoading(true);
    setError(null);
    try {
      const data = await runPublicInstantCheck(cleaned);
      setResult(data);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err : new Error("Unexpected error"));
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    void executeCheck(hostname);
  }

  return (
    <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:px-8 lg:py-16">
      {/* Hero Section */}
      <section className="mx-auto max-w-4xl text-center">
        <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 text-xs font-semibold text-emerald-300">
          <Sparkles className="h-3.5 w-3.5" />
          <span>{dict.landing.badge}</span>
        </div>

        <h1 className="mt-6 text-3xl font-bold tracking-tight text-slate-50 sm:text-5xl sm:leading-[1.12]">
          {dict.landing.headline}
        </h1>

        <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
          {dict.landing.subheadline}
        </p>

        {/* Instant Scan Form */}
        <form
          onSubmit={handleSubmit}
          className="mx-auto mt-8 flex max-w-2xl flex-col gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/90 p-2.5 shadow-2xl shadow-emerald-950/20 sm:flex-row"
        >
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute start-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder={dict.landing.inputPlaceholder}
              disabled={loading}
              aria-label="Target public domain hostname"
              className="h-12 w-full rounded-xl border border-slate-700/70 bg-slate-950/90 pe-4 ps-10 font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 disabled:opacity-60"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !hostname.trim()}
            className="inline-flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-6 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 transition-all hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>{dict.landing.runningButton}</span>
              </>
            ) : (
              <>
                <Zap className="h-4 w-4" />
                <span>{dict.landing.runButton}</span>
              </>
            )}
          </button>
        </form>

        <p className="mt-3 text-xs text-slate-400">{dict.landing.helperText}</p>
      </section>

      {/* RFC 7807 Error Banner */}
      {error && (
        <div className="mx-auto mt-8 max-w-4xl">
          <ErrorBanner error={error} onDismiss={() => setError(null)} />
        </div>
      )}

      {/* Loading Skeleton */}
      {loading && (
        <section
          aria-live="polite"
          className="mt-10 grid gap-6 lg:grid-cols-12"
        >
          <div className="space-y-6 lg:col-span-4">
            <div className="h-64 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60 p-6" />
            <div className="h-52 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60 p-6" />
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:col-span-8">
            {Array.from({ length: 8 }).map((_, idx) => (
              <div
                key={idx}
                className="h-36 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60 p-5"
              />
            ))}
          </div>
        </section>
      )}

      {/* Live Results Panel */}
      {result && !loading && (
        <section className="mt-10 space-y-6">
          <div className="grid gap-6 lg:grid-cols-12">
            {/* Left Column: Score Gauge + TLS Card */}
            <div className="space-y-6 lg:col-span-4">
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-6 shadow-xl">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                  <span className="truncate font-mono text-sm font-semibold text-cyan-300">
                    {result.hostname}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                        result.cached
                          ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                          : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      }`}
                    >
                      {result.cached
                        ? dict.landing.cachedBadge
                        : dict.landing.liveBadge}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      <Clock className="h-3 w-3 text-slate-400" />
                      {result.duration_ms}ms
                    </span>
                  </div>
                </div>

                <div className="py-2">
                  <ScoreGauge score={result.score} grade={result.grade} />
                </div>

                <p className="mt-4 text-center font-mono text-[11px] text-slate-500">
                  Checked {new Date(result.checked_at).toLocaleString()}
                </p>
              </div>

              {/* TLS Certificate Health Card */}
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-6 shadow-xl">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="h-4 w-4 text-emerald-400" />
                    <h2 className="text-sm font-semibold text-slate-100">
                      {dict.landing.tlsTitle}
                    </h2>
                  </div>
                  <StatusBadge
                    status={
                      result.tls.tls_supported && !result.tls.is_expired
                        ? "pass"
                        : "fail"
                    }
                  />
                </div>

                <dl className="mt-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Protocol</dt>
                    <dd className="font-mono font-semibold text-slate-100">
                      {result.tls.protocol_version ?? "Unavailable"}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Expires In</dt>
                    <dd
                      className={`font-mono font-semibold ${
                        result.tls.is_expired
                          ? "text-rose-400"
                          : (result.tls.days_until_expiry ?? 0) < 14
                            ? "text-amber-400"
                            : "text-emerald-400"
                      }`}
                    >
                      {result.tls.is_expired
                        ? "EXPIRED"
                        : result.tls.days_until_expiry !== null
                          ? `${result.tls.days_until_expiry} days`
                          : "Unknown"}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Issuer CN</dt>
                    <dd className="max-w-[180px] truncate font-mono text-slate-200">
                      {result.tls.issuer_cn ?? "—"}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between">
                    <dt className="text-slate-400">SAN Host Match</dt>
                    <dd>
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
                          result.tls.san_matches
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {result.tls.san_matches ? "MATCHED" : "MISMATCH"}
                      </span>
                    </dd>
                  </div>
                </dl>

                {result.tls.error && (
                  <p className="mt-3 rounded-lg border border-rose-500/30 bg-rose-950/30 p-2.5 text-xs text-rose-200">
                    {result.tls.error}
                  </p>
                )}
              </div>
            </div>

            {/* Right Column: 8 Passive Security Check Cards */}
            <div className="lg:col-span-8">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-base font-semibold text-slate-100">
                  {dict.landing.checksTitle} ({result.checks.length})
                </h2>
                <span className="font-mono text-xs text-slate-400">
                  {result.checks.filter((c) => c.status === "pass").length} pass ·{" "}
                  {result.checks.filter((c) => c.status === "warn").length} warn ·{" "}
                  {result.checks.filter((c) => c.status === "fail").length} fail
                </span>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                {result.checks.map((check) => (
                  <article
                    key={check.check_id}
                    className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0B1120]/90 p-5 transition-colors hover:border-slate-700"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-start gap-2.5">
                          <CheckIcon status={check.status} />
                          <div>
                            <h3 className="text-sm font-semibold text-slate-100">
                              {check.title}
                            </h3>
                            <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                              {check.check_id}
                            </p>
                          </div>
                        </div>
                        <span className="shrink-0 rounded-md border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-xs font-semibold text-slate-200">
                          {check.earned}/{check.weight}
                        </span>
                      </div>

                      <p className="mt-3 text-xs leading-relaxed text-slate-300">
                        {check.detail}
                      </p>
                    </div>

                    {check.recommendation && (
                      <div
                        className={`mt-4 rounded-xl border p-3 text-xs leading-relaxed ${
                          check.status === "pass"
                            ? "border-slate-800 bg-slate-950/60 text-slate-400"
                            : "border-cyan-500/20 bg-cyan-950/20 text-cyan-100"
                        }`}
                      >
                        <span className="font-semibold text-slate-200">
                          Recommendation:{" "}
                        </span>
                        {check.recommendation}
                      </div>
                    )}
                  </article>
                ))}
              </div>
            </div>
          </div>

          {/* Bottom Conversion CTA Banner */}
          <div className="flex flex-col items-start justify-between gap-5 rounded-2xl border border-emerald-500/30 bg-gradient-to-r from-emerald-950/40 via-[#0B1120] to-cyan-950/40 p-6 sm:flex-row sm:items-center sm:p-8">
            <div className="max-w-2xl space-y-1.5">
              <h2 className="text-lg font-bold text-slate-50">
                {dict.landing.ctaTitle}
              </h2>
              <p className="text-sm text-slate-300">
                {result.cta_message || dict.landing.ctaSubtitle}
              </p>
            </div>
            <Link
              href="/dashboard"
              className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 transition-colors hover:bg-emerald-400"
            >
              <span>{dict.landing.ctaButton}</span>
              <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        </section>
      )}

      {/* Architecture & Trust Strip */}
      <section className="mt-16 border-t border-slate-800/80 pt-12">
        <div className="grid gap-6 md:grid-cols-3">
          <div className="rounded-2xl border border-slate-800/90 bg-[#0B1120]/80 p-6">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-sm font-semibold text-slate-100">
              {dict.landing.trust1Title}
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              {dict.landing.trust1Desc}
            </p>
          </div>

          <div className="rounded-2xl border border-slate-800/90 bg-[#0B1120]/80 p-6">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <Bot className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-sm font-semibold text-slate-100">
              {dict.landing.trust2Title}
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              {dict.landing.trust2Desc}
            </p>
          </div>

          <div className="rounded-2xl border border-slate-800/90 bg-[#0B1120]/80 p-6">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-400">
              <FileText className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-sm font-semibold text-slate-100">
              {dict.landing.trust3Title}
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              {dict.landing.trust3Desc}
            </p>
          </div>
        </div>

        <div className="mt-8 flex items-center justify-center gap-2 text-xs text-slate-500">
          <ShieldCheck className="h-4 w-4 text-emerald-500" />
          <span>
            Strict Multi-Tenant PostgreSQL RLS · Zero Destructive Probes · RFC 7807 Error Contracts
          </span>
        </div>
      </section>
    </div>
  );
}
