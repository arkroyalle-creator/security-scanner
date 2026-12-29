"use client";

import type { SecurityGrade } from "@/lib/types";

interface ScoreGaugeProps {
  score: number;
  grade?: SecurityGrade | string;
  size?: number;
  label?: string;
}

function scoreToGrade(score: number): SecurityGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

export function ScoreGauge({
  score,
  grade,
  size = 168,
  label = "Security Score",
}: ScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const resolvedGrade = grade ?? scoreToGrade(clamped);

  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const palette =
    clamped >= 85
      ? {
          stroke: "#10B981",
          glow: "drop-shadow(0 0 10px rgba(16, 185, 129, 0.35))",
          badge: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
          text: "text-emerald-400",
        }
      : clamped >= 60
        ? {
            stroke: "#F59E0B",
            glow: "drop-shadow(0 0 10px rgba(245, 158, 11, 0.35))",
            badge: "border-amber-500/40 bg-amber-500/15 text-amber-300",
            text: "text-amber-400",
          }
        : {
            stroke: "#F43F5E",
            glow: "drop-shadow(0 0 10px rgba(244, 63, 94, 0.35))",
            badge: "border-rose-500/40 bg-rose-500/15 text-rose-300",
            text: "text-rose-400",
          };

  return (
    <div className="flex flex-col items-center">
      <div
        className="relative flex items-center justify-center"
        style={{ width: size, height: size }}
      >
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="-rotate-90"
          role="img"
          aria-label={`${label}: ${clamped} out of 100, Grade ${resolvedGrade}`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#1E293B"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={palette.stroke}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{
              filter: palette.glow,
              transition: "stroke-dashoffset 600ms ease-out",
            }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-4xl font-bold tracking-tight ${palette.text}`}>
            {clamped}
          </span>
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            / 100
          </span>
        </div>
      </div>

      <div className="mt-3 flex items-center gap-2">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <span
          className={`inline-flex items-center rounded-md border px-2 py-0.5 text-sm font-bold tracking-wide ${palette.badge}`}
        >
          Grade {resolvedGrade}
        </span>
      </div>
    </div>
  );
}
