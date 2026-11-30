"use client";

import type { ReactNode } from "react";

/* ------------------------------------------------------------------ */
/* Shared chart primitives                                             */
/*                                                                     */
/* Lightweight inline-SVG charts styled with the app's theme tokens so */
/* they stay legible in light and dark mode (no chart library needed). */
/* Colours are passed as Tailwind fill-* / text-* classes that map to  */
/* the CSS variables defined in globals.css.                           */
/* ------------------------------------------------------------------ */

export interface Segment {
  label: string;
  value: number;
  /** Tailwind colour class, e.g. "text-destructive" or "text-success". */
  className: string;
}

/** Legend row shared by the charts below. */
function Legend({ segments, total }: { segments: Segment[]; total: number }) {
  return (
    <ul className="space-y-1.5 text-sm">
      {segments.map((s) => (
        <li key={s.label} className="flex items-center justify-between gap-3">
          <span className="flex items-center gap-2 min-w-0">
            <span className={`inline-block size-2.5 shrink-0 rounded-sm bg-current ${s.className}`} aria-hidden />
            <span className="truncate text-muted-foreground">{s.label}</span>
          </span>
          <span className="shrink-0 font-mono tabular-nums">
            {s.value}
            {total > 0 ? <span className="ml-1 text-xs text-muted-foreground">{Math.round((s.value / total) * 100)}%</span> : null}
          </span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Donut chart: proportion of a whole, with a value in the centre and a
 * legend on the side. Falls back to an empty-state message when there is
 * nothing to show.
 */
export function Donut({
  segments,
  centerLabel,
  centerValue,
  empty = "Aucune donnée.",
}: {
  segments: Segment[];
  centerLabel?: string;
  centerValue?: ReactNode;
  empty?: string;
}) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const r = 52;
  const c = 2 * Math.PI * r;
  const size = 140;
  let offset = 0;

  if (total <= 0) {
    return <p className="text-sm text-muted-foreground">{empty}</p>;
  }

  return (
    <div className="flex flex-wrap items-center gap-6">
      <div className="relative shrink-0">
        <svg viewBox={`0 0 ${size} ${size}`} className="size-36 -rotate-90" role="img" aria-label={segments.map((s) => `${s.label}: ${s.value}`).join(", ")}>
          <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth={14} className="stroke-muted" />
          {segments.map((s) => {
            const len = (s.value / total) * c;
            const el = (
              <circle
                key={s.label}
                cx={size / 2}
                cy={size / 2}
                r={r}
                fill="none"
                strokeWidth={14}
                strokeDasharray={`${len} ${c - len}`}
                strokeDashoffset={-offset}
                className={`stroke-current ${s.className}`}
              />
            );
            offset += len;
            return el;
          })}
        </svg>
        {centerValue != null ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="font-mono text-2xl font-semibold leading-none">{centerValue}</span>
            {centerLabel ? <span className="mt-1 text-xs text-muted-foreground">{centerLabel}</span> : null}
          </div>
        ) : null}
      </div>
      <div className="min-w-[8rem] flex-1">
        <Legend segments={segments} total={total} />
      </div>
    </div>
  );
}

export interface BarRow {
  label: string;
  /** Right-aligned secondary text, e.g. a rate or total. */
  hint?: ReactNode;
  segments: Segment[];
}

/**
 * Horizontal stacked bar chart — one row per item, each row split into
 * coloured segments. Bars are scaled against the largest row total so the
 * widest bar fills the track. Good for long category labels (rule ids,
 * repository names) that don't fit a vertical axis.
 */
export function StackedBars({ rows, empty = "Aucune donnée." }: { rows: BarRow[]; empty?: string }) {
  if (!rows.length) return <p className="text-sm text-muted-foreground">{empty}</p>;
  const max = Math.max(1, ...rows.map((r) => r.segments.reduce((a, s) => a + s.value, 0)));

  return (
    <div className="space-y-3">
      {rows.map((row) => {
        const total = row.segments.reduce((a, s) => a + s.value, 0);
        return (
          <div key={row.label}>
            <div className="mb-1 flex items-baseline justify-between gap-3 text-xs">
              <span className="truncate font-mono text-muted-foreground" title={row.label}>{row.label}</span>
              <span className="shrink-0 tabular-nums text-muted-foreground">{row.hint ?? total}</span>
            </div>
            <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted" role="img" aria-label={`${row.label}: ${row.segments.map((s) => `${s.value} ${s.label}`).join(", ")}`}>
              {row.segments.map((s) =>
                s.value > 0 ? (
                  <span
                    key={s.label}
                    className={`block h-full bg-current ${s.className}`}
                    style={{ width: `${(s.value / max) * 100}%` }}
                  />
                ) : null,
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
