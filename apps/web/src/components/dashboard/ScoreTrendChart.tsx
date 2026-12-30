"use client";

import { useCallback, useEffect, useState } from "react";
import { Activity, ArrowDownRight, ArrowUpRight, Minus, TrendingUp } from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { ApiError, getDomainTrends } from "@/lib/api-client";
import type {
  DomainTrendsResponse,
  TrendPoint,
  WorkspaceCredentials,
} from "@/lib/types";

interface ScoreTrendChartProps {
  credentials: WorkspaceCredentials;
  domainId: string;
  refreshSignal: number;
}

const VIEW_WIDTH = 640;
const VIEW_HEIGHT = 200;
const PAD_LEFT = 40;
const PAD_RIGHT = 24;
const PAD_TOP = 18;
const PAD_BOTTOM = 28;
const PLOT_WIDTH = VIEW_WIDTH - PAD_LEFT - PAD_RIGHT;
const PLOT_HEIGHT = VIEW_HEIGHT - PAD_TOP - PAD_BOTTOM;
const Y_TICKS = [0, 25, 50, 75, 100] as const;

function scoreToGrade(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function clampScore(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.max(0, Math.min(100, score));
}

function pointX(index: number, total: number): number {
  if (total <= 1) {
    return PAD_LEFT + PLOT_WIDTH / 2;
  }
  return PAD_LEFT + (index / (total - 1)) * PLOT_WIDTH;
}

function pointY(score: number): number {
  const safe = clampScore(score);
  return PAD_TOP + ((100 - safe) / 100) * PLOT_HEIGHT;
}

export function ScoreTrendChart({
  credentials,
  domainId,
  refreshSignal,
}: ScoreTrendChartProps) {
  const { dict } = useLanguage();
  const [trends, setTrends] = useState<DomainTrendsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);

  const fetchTrends = useCallback(async () => {
    if (!domainId) {
      setTrends(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await getDomainTrends(credentials, domainId, 12);
      setTrends(res);
      setSelectedIndex(res.points.length > 0 ? res.points.length - 1 : null);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load score trends."),
      );
    } finally {
      setLoading(false);
    }
  }, [credentials, domainId]);

  useEffect(() => {
    void fetchTrends();
  }, [fetchTrends, refreshSignal]);

  if (!domainId) {
    return null;
  }

  const points: TrendPoint[] = trends?.points ?? [];
  const activeIdx =
    selectedIndex !== null && selectedIndex >= 0 && selectedIndex < points.length
      ? selectedIndex
      : points.length > 0
        ? points.length - 1
        : null;
  const activePoint: TrendPoint | undefined =
    activeIdx !== null ? points[activeIdx] : undefined;

  const polylineCoords = points
    .map((pt, idx) => `${pointX(idx, points.length).toFixed(1)},${pointY(pt.security_score).toFixed(1)}`)
    .join(" ");

  const baselineY = (PAD_TOP + PLOT_HEIGHT).toFixed(1);
  const areaPath =
    points.length >= 2
      ? `M ${pointX(0, points.length).toFixed(1)},${baselineY} ` +
        points
          .map(
            (pt, idx) =>
              `L ${pointX(idx, points.length).toFixed(1)},${pointY(pt.security_score).toFixed(1)}`,
          )
          .join(" ") +
        ` L ${pointX(points.length - 1, points.length).toFixed(1)},${baselineY} Z`
      : "";

  const currentScore = trends?.current_score ?? null;
  const latestDelta = trends?.latest_delta ?? null;
  const breakdown = trends?.open_severity_breakdown;

  return (
    <section className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
      {/* Header Row */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <TrendingUp className="h-4 w-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              {dict.trends.title}
            </h3>
            {trends && (
              <span
                dir="ltr"
                className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
              >
                {trends.hostname}
              </span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            {dict.trends.subtitle}
            {trends ? ` · ${trends.total_completed_scans} ${dict.trends.completedScans}` : ""}
          </p>
        </div>

        {/* Score + Grade + Delta + Open Severity Pills */}
        {trends && (
          <div className="flex flex-wrap items-center gap-2.5">
            {currentScore !== null && (
              <div className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5">
                <span
                  dir="ltr"
                  className={`font-mono text-base font-bold ${
                    currentScore >= 85
                      ? "text-emerald-400"
                      : currentScore >= 60
                        ? "text-amber-400"
                        : "text-rose-400"
                  }`}
                >
                  {currentScore}/100
                </span>
                <span className="rounded-md bg-cyan-500/20 px-2 py-0.5 font-mono text-xs font-bold text-cyan-200">
                  {dict.trends.gradeLabel} {scoreToGrade(currentScore)}
                </span>
              </div>
            )}

            {latestDelta !== null && (
              <span
                dir="ltr"
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 font-mono text-xs font-semibold ${
                  latestDelta > 0
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : latestDelta < 0
                      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      : "border-slate-700 bg-slate-900 text-slate-300"
                }`}
              >
                {latestDelta > 0 ? (
                  <ArrowUpRight className="h-3.5 w-3.5" />
                ) : latestDelta < 0 ? (
                  <ArrowDownRight className="h-3.5 w-3.5" />
                ) : (
                  <Minus className="h-3.5 w-3.5" />
                )}
                <span>
                  {latestDelta > 0 ? `+${latestDelta}` : String(latestDelta)}
                </span>
              </span>
            )}
          </div>
        )}
      </div>

      {/* Open Severity Breakdown Compact Strip */}
      {breakdown && (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
          <span className="font-medium text-slate-400">
            {dict.trends.openBreakdown}:
          </span>
          <span
            dir="ltr"
            className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-rose-300"
          >
            {dict.trends.critical}: {breakdown.critical}
          </span>
          <span
            dir="ltr"
            className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 font-mono text-orange-300"
          >
            {dict.trends.high}: {breakdown.high}
          </span>
          <span
            dir="ltr"
            className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-amber-300"
          >
            {dict.trends.medium}: {breakdown.medium}
          </span>
          <span
            dir="ltr"
            className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-sky-300"
          >
            {dict.trends.low}: {breakdown.low}
          </span>
          <span
            dir="ltr"
            className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-slate-300"
          >
            {dict.trends.info}: {breakdown.info}
          </span>
        </div>
      )}

      {error && (
        <div className="mt-4">
          <ErrorBanner error={error} onDismiss={() => setError(null)} />
        </div>
      )}

      {/* Plot Body */}
      {loading && !trends ? (
        <div className="mt-4 h-48 animate-pulse rounded-xl border border-slate-800 bg-slate-900/50" />
      ) : points.length === 0 ? (
        <div className="mt-4 rounded-xl border border-dashed border-slate-800 bg-slate-950/50 p-8 text-center">
          <Activity className="mx-auto h-7 w-7 text-slate-600" />
          <p className="mt-2 text-xs font-semibold text-slate-300">
            {dict.trends.emptyTitle}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            {dict.trends.emptySubtitle}
          </p>
        </div>
      ) : (
        <div className="mt-4 space-y-3">
          <div
            dir="ltr"
            className="overflow-hidden rounded-xl border border-slate-800/80 bg-slate-950/70 p-2"
          >
            <svg
              viewBox={`0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`}
              className="h-48 w-full"
              role="img"
              aria-label={`${dict.trends.title} for ${trends?.hostname ?? ""}`}
            >
              <title>
                {`${dict.trends.title} (${points.length} ${dict.trends.completedScans})`}
              </title>
              <defs>
                <linearGradient
                  id="secscanScoreAreaGrad"
                  x1="0"
                  y1="0"
                  x2="0"
                  y2="1"
                >
                  <stop offset="0%" stopColor="#10b981" stopOpacity="0.32" />
                  <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {/* Horizontal 0..100 Gridlines & Y-Axis Labels */}
              {Y_TICKS.map((tick) => {
                const y = pointY(tick);
                return (
                  <g key={tick}>
                    <line
                      x1={PAD_LEFT}
                      y1={y}
                      x2={VIEW_WIDTH - PAD_RIGHT}
                      y2={y}
                      stroke="#1e293b"
                      strokeWidth="1"
                      strokeDasharray={tick === 0 ? undefined : "3 3"}
                    />
                    <text
                      x={PAD_LEFT - 8}
                      y={y + 3.5}
                      textAnchor="end"
                      fill="#64748b"
                      fontSize="10"
                      fontFamily="ui-monospace, monospace"
                    >
                      {tick}
                    </text>
                  </g>
                );
              })}

              {/* Area Fill & Score Polyline */}
              {points.length >= 2 && (
                <>
                  <path d={areaPath} fill="url(#secscanScoreAreaGrad)" />
                  <polyline
                    fill="none"
                    stroke="#34d399"
                    strokeWidth="2.5"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    points={polylineCoords}
                  />
                </>
              )}

              {/* Interactive Data Points */}
              {points.map((pt, idx) => {
                const cx = pointX(idx, points.length);
                const cy = pointY(pt.security_score);
                const isSelected = activeIdx === idx;
                const shortDate = new Date(pt.completed_at).toLocaleDateString(
                  undefined,
                  { month: "short", day: "numeric" },
                );
                const showLabel =
                  points.length <= 6 ||
                  idx === 0 ||
                  idx === points.length - 1 ||
                  isSelected;

                return (
                  <g key={pt.scan_job_id}>
                    {isSelected && (
                      <circle
                        cx={cx}
                        cy={cy}
                        r="9"
                        fill="#10b981"
                        fillOpacity="0.2"
                      />
                    )}
                    <circle
                      cx={cx}
                      cy={cy}
                      r={isSelected ? "5.5" : "4"}
                      fill={isSelected ? "#34d399" : "#0f172a"}
                      stroke="#34d399"
                      strokeWidth="2"
                      tabIndex={0}
                      role="button"
                      aria-label={`Scan on ${shortDate}: score ${pt.security_score}/100, delta ${pt.score_delta}`}
                      className="cursor-pointer outline-none focus:stroke-cyan-300"
                      onMouseEnter={() => setSelectedIndex(idx)}
                      onFocus={() => setSelectedIndex(idx)}
                      onClick={() => setSelectedIndex(idx)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          setSelectedIndex(idx);
                        }
                      }}
                    />
                    {showLabel && (
                      <text
                        x={cx}
                        y={VIEW_HEIGHT - 8}
                        textAnchor="middle"
                        fill={isSelected ? "#cbd5e1" : "#64748b"}
                        fontSize="10"
                        fontFamily="ui-monospace, monospace"
                      >
                        {shortDate}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>

          {points.length === 1 && (
            <p className="text-[11px] text-cyan-300/90">
              {dict.trends.singlePointHint}
            </p>
          )}

          {/* Selected Data Point Detail Strip */}
          {activePoint && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-semibold text-slate-300">
                  {dict.trends.selectedScanLabel}:
                </span>
                <span dir="ltr" className="font-mono text-slate-400">
                  {new Date(activePoint.completed_at).toLocaleString()}
                </span>
                <span
                  dir="ltr"
                  className="rounded bg-slate-900 px-2 py-0.5 font-mono font-bold text-emerald-300"
                >
                  {activePoint.security_score}/100 (
                  {activePoint.score_delta > 0
                    ? `+${activePoint.score_delta}`
                    : String(activePoint.score_delta)}
                  )
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-rose-300">
                  {dict.trends.newLabel}: {activePoint.new_findings}
                </span>
                <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
                  {dict.trends.fixedLabel}: {activePoint.fixed_findings}
                </span>
                <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300">
                  {dict.trends.persistingLabel}: {activePoint.persisting_findings}
                </span>
                <span className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                  {dict.trends.reopenedLabel}: {activePoint.reopened_findings}
                </span>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
