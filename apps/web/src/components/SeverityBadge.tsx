"use client";

interface SeverityBadgeProps {
  severity: string;
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  high: "border-orange-500/50 bg-orange-500/20 text-orange-200",
  medium: "border-amber-500/50 bg-amber-500/20 text-amber-200",
  low: "border-sky-500/50 bg-sky-500/20 text-sky-200",
  info: "border-slate-600/70 bg-slate-700/40 text-slate-300",
};

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const key = severity.toLowerCase();
  const classes =
    SEVERITY_STYLES[key] ?? "border-slate-600/70 bg-slate-800 text-slate-300";

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${classes}`}
    >
      {key}
    </span>
  );
}
