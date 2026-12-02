"use client";

import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Card } from "@/components/ui";

/**
 * Hand-drawn SVG charts for the dashboards — no chart library. Rules followed
 * (dataviz method): one y-axis, thin marks (2px lines, bars ≤ 24px with a 4px
 * rounded data-end and square baseline, 2px surface gaps), hairline solid
 * grid, legend for two series or more, sparing direct labels, a hover and
 * keyboard tooltip that never gates (every chart has a table view), text in
 * text tokens — never in the series color. Colors come from the CSS tokens
 * in globals.css (validated for color-vision deficiency in light and dark).
 */

export interface Series {
  key: string;
  label: string;
  /** CSS color, normally a token: var(--chart-1), var(--status-good)… */
  color: string;
}

export interface Point {
  /** X label (a day, YYYY-MM-DD, or any category). */
  x: string;
  values: Record<string, number>;
}

const nf = new Intl.NumberFormat("fr-FR");
export const fmt = (n: number) => nf.format(Math.round(n * 10) / 10);

/** "2026-11-29" → "29 nov." (UTC: the buckets are UTC days). */
export function shortDay(x: string): string {
  const d = new Date(`${x}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return x;
  return d.toLocaleDateString("fr-FR", { day: "numeric", month: "short", timeZone: "UTC" });
}

/** Clean tick step for a max value (1, 2, 5 × 10ⁿ). */
function niceMax(max: number): { top: number; ticks: number[] } {
  if (max <= 0) return { top: 4, ticks: [0, 2, 4] };
  const raw = max / 4;
  const pow = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw) ?? raw;
  const top = Math.ceil(max / step) * step;
  const ticks: number[] = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(Math.round(v * 1000) / 1000);
  return { top, ticks };
}

/** X labels every `every` points, plus the last one; a regular label too close to the last is dropped so they never overlap. */
function showTick(i: number, n: number, every: number): boolean {
  if (i === n - 1) return true;
  return i % every === 0 && n - 1 - i >= Math.ceil(every * 0.6);
}

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T | null>(null);
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.floor(e!.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

// ── Frame: title, legend, chart / table switch ──────────────────────────────

export function ChartCard({
  title,
  subtitle,
  series,
  legendShape = "rect",
  table,
  children,
  className = "",
}: {
  title: string;
  subtitle?: ReactNode;
  /** Legend entries — shown for two series or more (one series: the title says it). */
  series?: Series[];
  legendShape?: "rect" | "line";
  /** The same numbers as a table: always reachable without hovering. */
  table: { columns: string[]; rows: (string | number)[][] };
  children: ReactNode;
  className?: string;
}) {
  const [asTable, setAsTable] = useState(false);
  return (
    <Card className={`flex flex-col p-5 ${className}`}>
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-semibold leading-snug">{title}</h2>
          {subtitle ? <p className="mt-0.5 text-xs text-muted-foreground">{subtitle}</p> : null}
        </div>
        <button
          type="button"
          onClick={() => setAsTable((v) => !v)}
          aria-pressed={asTable}
          className="shrink-0 cursor-pointer rounded-md border border-border px-2 py-1 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {asTable ? "Graphique" : "Tableau"}
        </button>
      </div>
      {series && series.length > 1 ? (
        <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Légende">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              {legendShape === "line" ? (
                <span className="inline-block h-0.5 w-3.5 rounded-full" style={{ background: s.color }} aria-hidden />
              ) : (
                <span className="inline-block size-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />
              )}
              {s.label}
            </li>
          ))}
        </ul>
      ) : null}
      {asTable ? <DataTable {...table} /> : <div className="flex-1">{children}</div>}
    </Card>
  );
}

function DataTable({ columns, rows }: { columns: string[]; rows: (string | number)[][] }) {
  return (
    <div className="max-h-72 overflow-auto rounded-md border border-border">
      <table className="w-full text-xs">
        <thead className="sticky top-0 bg-card">
          <tr className="border-b border-border text-left text-muted-foreground">
            {columns.map((c, i) => (
              <th key={c} className={`px-3 py-1.5 font-medium ${i ? "text-right" : ""}`}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-border/60 last:border-0">
              {r.map((v, j) => (
                <td key={j} className={`px-3 py-1 ${j ? "text-right" : ""}`}>{typeof v === "number" ? fmt(v) : v}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── Tooltip ────────────────────────────────────────────────────────────────

function Tooltip({ x, y, width, title, rows }: { x: number; y: number; width: number; title: string; rows: { label: string; value: string; color: string }[] }) {
  // Keep it inside the chart: flip to the left of the pointer past the middle.
  const left = x > width / 2 ? undefined : x + 12;
  const right = x > width / 2 ? width - x + 12 : undefined;
  return (
    <div
      role="status"
      className="pointer-events-none absolute z-10 min-w-36 rounded-md border border-border bg-card px-3 py-2 text-xs shadow-lg"
      style={{ top: Math.max(0, y - 8), left, right }}
    >
      <p className="mb-1 text-muted-foreground">{title}</p>
      <ul className="space-y-0.5">
        {rows.map((r) => (
          <li key={r.label} className="flex items-center gap-2">
            <span className="inline-block h-0.5 w-3 rounded-full" style={{ background: r.color }} aria-hidden />
            <span className="font-semibold text-foreground">{r.value}</span>
            <span className="text-muted-foreground">{r.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const M = { top: 8, right: 12, bottom: 22, left: 34 };

// ── Line chart (time series, one y-axis) ───────────────────────────────────

export function LineChart({
  data,
  series,
  height = 180,
  yMax,
  formatValue = fmt,
  label,
}: {
  data: Point[];
  series: Series[];
  height?: number;
  /** Fixed top of the axis (e.g. 100 for a score); else a clean max of the data. */
  yMax?: number;
  formatValue?: (n: number) => string;
  /** Accessible summary of the chart. */
  label: string;
}) {
  const [ref, w] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const gradId = useId();
  const max = Math.max(0, ...data.flatMap((d) => series.map((s) => d.values[s.key] ?? 0)));
  const { top, ticks } = yMax != null ? { top: yMax, ticks: [0, yMax / 2, yMax] } : niceMax(max);
  const iw = Math.max(0, w - M.left - M.right);
  const ih = height - M.top - M.bottom;
  const x = (i: number) => M.left + (data.length < 2 ? iw / 2 : (i * iw) / (data.length - 1));
  const y = (v: number) => M.top + ih - (v / top) * ih;
  const pick = (clientX: number, rect: DOMRect) => {
    if (data.length < 2) return 0;
    const rel = (clientX - rect.left - M.left) / iw;
    return Math.max(0, Math.min(data.length - 1, Math.round(rel * (data.length - 1))));
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowRight") setHover((h) => Math.min(data.length - 1, (h ?? -1) + 1));
    else if (e.key === "ArrowLeft") setHover((h) => Math.max(0, (h ?? data.length) - 1));
    else return;
    e.preventDefault();
  };
  const labelEvery = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor(iw / 70))));
  const single = series.length === 1;

  return (
    <div ref={ref} className="relative w-full">
      {w > 0 ? (
        <svg
          width={w}
          height={height}
          role="img"
          aria-label={label}
          tabIndex={0}
          onKeyDown={onKey}
          onBlur={() => setHover(null)}
          onPointerMove={(e) => setHover(pick(e.clientX, e.currentTarget.getBoundingClientRect()))}
          onPointerLeave={() => setHover(null)}
          className="block touch-pan-y outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {ticks.map((t) => (
            <g key={t}>
              <line x1={M.left} x2={w - M.right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" strokeWidth={1} />
              <text x={M.left - 6} y={y(t) + 3} textAnchor="end" className="fill-muted-foreground text-[10px] tabular-nums">{formatValue(t)}</text>
            </g>
          ))}
          <line x1={M.left} x2={w - M.right} y1={y(0)} y2={y(0)} stroke="var(--chart-axis)" strokeWidth={1} />
          {data.map((d, i) =>
            showTick(i, data.length, labelEvery) ? (
              <text key={d.x} x={x(i)} y={height - 6} textAnchor={i === 0 ? "start" : i === data.length - 1 ? "end" : "middle"} className="fill-muted-foreground text-[10px]">
                {shortDay(d.x)}
              </text>
            ) : null,
          )}
          {single ? (
            <>
              <defs>
                <linearGradient id={gradId} x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0" stopColor={series[0]!.color} stopOpacity={0.12} />
                  <stop offset="1" stopColor={series[0]!.color} stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <path
                d={`${data.map((d, i) => `${i ? "L" : "M"}${x(i)},${y(d.values[series[0]!.key] ?? 0)}`).join(" ")} L${x(data.length - 1)},${y(0)} L${x(0)},${y(0)} Z`}
                fill={`url(#${gradId})`}
              />
            </>
          ) : null}
          {series.map((s) => (
            <path
              key={s.key}
              d={data.map((d, i) => `${i ? "L" : "M"}${x(i)},${y(d.values[s.key] ?? 0)}`).join(" ")}
              fill="none"
              stroke={s.color}
              strokeWidth={2}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          ))}
          {hover != null ? (
            <>
              <line x1={x(hover)} x2={x(hover)} y1={M.top} y2={M.top + ih} stroke="var(--chart-axis)" strokeWidth={1} />
              {series.map((s) => (
                <circle key={s.key} cx={x(hover)} cy={y(data[hover]!.values[s.key] ?? 0)} r={4} fill={s.color} stroke="var(--card)" strokeWidth={2} />
              ))}
            </>
          ) : data.length ? (
            series.map((s) => (
              <circle key={s.key} cx={x(data.length - 1)} cy={y(data[data.length - 1]!.values[s.key] ?? 0)} r={4} fill={s.color} stroke="var(--card)" strokeWidth={2} />
            ))
          ) : null}
        </svg>
      ) : (
        <div style={{ height }} />
      )}
      {hover != null && data[hover] ? (
        <Tooltip
          x={x(hover)}
          y={M.top}
          width={w}
          title={shortDay(data[hover]!.x)}
          rows={series.map((s) => ({ label: s.label, value: formatValue(data[hover]!.values[s.key] ?? 0), color: s.color }))}
        />
      ) : null}
    </div>
  );
}

// ── Stacked columns (counts per day, parts of a whole) ─────────────────────

export function StackedColumns({
  data,
  series,
  height = 180,
  label,
}: {
  data: Point[];
  series: Series[];
  height?: number;
  label: string;
}) {
  const [ref, w] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const totals = data.map((d) => series.reduce((s, k) => s + (d.values[k.key] ?? 0), 0));
  const { top, ticks } = niceMax(Math.max(0, ...totals));
  const iw = Math.max(0, w - M.left - M.right);
  const ih = height - M.top - M.bottom;
  const slot = data.length ? iw / data.length : 0;
  const bw = Math.max(2, Math.min(24, slot - 2));
  const y = (v: number) => M.top + ih - (v / top) * ih;
  const labelEvery = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor(iw / 70))));
  const GAP = 2;

  return (
    <div ref={ref} className="relative w-full">
      {w > 0 ? (
        <svg width={w} height={height} role="img" aria-label={label} className="block">
          {ticks.map((t) => (
            <g key={t}>
              <line x1={M.left} x2={w - M.right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" strokeWidth={1} />
              <text x={M.left - 6} y={y(t) + 3} textAnchor="end" className="fill-muted-foreground text-[10px] tabular-nums">{fmt(t)}</text>
            </g>
          ))}
          {data.map((d, i) => {
            const cx = M.left + slot * i + slot / 2;
            let acc = 0;
            const parts = series
              .map((s) => ({ s, v: d.values[s.key] ?? 0 }))
              .filter((p) => p.v > 0);
            return (
              <g
                key={d.x}
                tabIndex={0}
                role="img"
                aria-label={`${shortDay(d.x)} : ${parts.map((p) => `${p.s.label} ${p.v}`).join(", ") || "aucune"}`}
                onPointerEnter={() => setHover(i)}
                onPointerLeave={() => setHover(null)}
                onFocus={() => setHover(i)}
                onBlur={() => setHover(null)}
                className="outline-none"
                opacity={hover == null || hover === i ? 1 : 0.55}
              >
                {/* Hit target: the whole slot, taller than the bar. */}
                <rect x={cx - slot / 2} y={M.top} width={slot} height={ih} fill="transparent" />
                {parts.map((p, j) => {
                  const y0 = y(acc);
                  acc += p.v;
                  const y1 = y(acc);
                  const last = j === parts.length - 1;
                  const h = Math.max(0, y0 - y1 - (j > 0 ? GAP : 0));
                  const yTop = y1;
                  const r = last ? Math.min(4, bw / 2, h) : 0;
                  // Square at the baseline, 4px rounded data-end on the top segment only.
                  const path = `M${cx - bw / 2},${yTop + h} V${yTop + r} Q${cx - bw / 2},${yTop} ${cx - bw / 2 + r},${yTop} H${cx + bw / 2 - r} Q${cx + bw / 2},${yTop} ${cx + bw / 2},${yTop + r} V${yTop + h} Z`;
                  return <path key={p.s.key} d={path} fill={p.s.color} />;
                })}
              </g>
            );
          })}
          <line x1={M.left} x2={w - M.right} y1={y(0)} y2={y(0)} stroke="var(--chart-axis)" strokeWidth={1} />
          {data.map((d, i) =>
            showTick(i, data.length, labelEvery) ? (
              <text key={d.x} x={M.left + slot * i + slot / 2} y={height - 6} textAnchor="middle" className="fill-muted-foreground text-[10px]">
                {shortDay(d.x)}
              </text>
            ) : null,
          )}
        </svg>
      ) : (
        <div style={{ height }} />
      )}
      {hover != null && data[hover] ? (
        <Tooltip
          x={M.left + slot * hover + slot / 2}
          y={M.top}
          width={w}
          title={`${shortDay(data[hover]!.x)} · ${fmt(totals[hover]!)} au total`}
          rows={series.filter((s) => (data[hover]!.values[s.key] ?? 0) > 0).map((s) => ({ label: s.label, value: fmt(data[hover]!.values[s.key] ?? 0), color: s.color }))}
        />
      ) : null}
    </div>
  );
}

// ── Horizontal bars (one series, categories) ───────────────────────────────

export function HBars({
  items,
  color = "var(--chart-1)",
  formatValue = fmt,
  max,
  emptyText = "Aucune donnée.",
}: {
  items: { label: string; value: number; hint?: string; href?: string }[];
  color?: string;
  formatValue?: (n: number) => string;
  /** Fixed scale end (100 for percentages); else the largest value. */
  max?: number;
  emptyText?: string;
}) {
  const top = max ?? Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <p className="text-sm text-muted-foreground">{emptyText}</p>;
  return (
    <ul className="space-y-2.5">
      {items.map((it) => {
        const pct = Math.max(0, Math.min(100, (it.value / top) * 100));
        const name = it.href ? (
          <a href={it.href} className="hover:underline">{it.label}</a>
        ) : (
          it.label
        );
        return (
          <li key={it.label} className="group" title={`${it.label} : ${formatValue(it.value)}${it.hint ? ` — ${it.hint}` : ""}`}>
            <div className="mb-1 flex items-baseline justify-between gap-3 text-sm">
              <span className="min-w-0 truncate">{name}</span>
              <span className="shrink-0 font-medium tabular-nums">{formatValue(it.value)}</span>
            </div>
            <div className="h-2 w-full" aria-hidden>
              {/* Square at the baseline, rounded data-end. */}
              <div
                className="h-2 rounded-r-[4px] transition-opacity group-hover:opacity-80"
                style={{ width: `${pct}%`, minWidth: it.value > 0 ? 3 : 0, background: color }}
              />
            </div>
          </li>
        );
      })}
    </ul>
  );
}

// ── Tall segmented bar (one whole, split into parts) ───────────────────────

export function SegmentedBar({ parts, label }: { parts: { key: string; label: string; value: number; color: string; dark?: boolean }[]; label: string }) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  const [hover, setHover] = useState<string | null>(null);
  if (!total) return <p className="text-sm text-muted-foreground">Aucune vulnérabilité ouverte.</p>;
  const shown = parts.filter((p) => p.value > 0);
  return (
    <div>
      <div className="flex h-7 w-full gap-0.5" role="img" aria-label={`${label} : ${shown.map((p) => `${p.label} ${p.value}`).join(", ")}`}>
        {shown.map((p) => {
          const share = (p.value / total) * 100;
          return (
            <div
              key={p.key}
              tabIndex={0}
              onPointerEnter={() => setHover(p.key)}
              onPointerLeave={() => setHover(null)}
              onFocus={() => setHover(p.key)}
              onBlur={() => setHover(null)}
              title={`${p.label} : ${fmt(p.value)} (${Math.round(share)} %)`}
              className="flex min-w-0 items-center overflow-visible rounded-[4px] px-2 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring"
              style={{ width: `${share}%`, background: p.color, color: p.dark ? "#0b0b0b" : "#ffffff", opacity: hover && hover !== p.key ? 0.6 : 1 }}
            >
              {/* The share is printed only when the block is wide enough for it. */}
              {share >= 9 ? `${Math.round(share)} %` : ""}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── From PR #28: donut and horizontal stacked bars ─────────────────────────
// Colours are Tailwind text-* classes (bg-current / stroke-current), e.g.
// "text-[color:var(--status-critical)]" for a token.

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
