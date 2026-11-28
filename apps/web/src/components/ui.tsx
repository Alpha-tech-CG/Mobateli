import Link from "next/link";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { ChevronLeft } from "lucide-react";
import type { PullRequestStatus, Severity } from "@/lib/types";

/** Data-dense card surface. */
export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div
      className={`rounded-lg border border-border bg-card text-card-foreground shadow-sm ${className}`}
    >
      {children}
    </div>
  );
}

export function KpiCard({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <Card className="p-4">
      <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</p>
      <p className="mt-1 font-mono text-2xl font-semibold">{value}</p>
      {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
    </Card>
  );
}

/* ------------------------------------------------------------------ */
/* Page structure                                                      */
/* ------------------------------------------------------------------ */

/**
 * Common page header: optional back link (detail pages), title, description and
 * right-aligned actions. Every page inside the app shell starts with one.
 */
export function PageHeader({
  title,
  description,
  back,
  actions,
  icon,
}: {
  title: ReactNode;
  description?: ReactNode;
  back?: { href: string; label: string };
  actions?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <header className="mb-6 border-b border-border pb-5">
      {back ? (
        <Link
          href={back.href}
          className="mb-2 inline-flex items-center gap-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
        >
          <ChevronLeft className="size-3.5" aria-hidden />
          {back.label}
        </Link>
      ) : null}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 flex-1 items-start gap-3">
          {icon ? <span className="mt-0.5 text-primary">{icon}</span> : null}
          <div className="min-w-0">
            <h1 className="flex flex-wrap items-center gap-3 text-2xl font-semibold tracking-tight">{title}</h1>
            {description ? (
              <div className="mt-1 max-w-3xl space-y-2 text-sm text-muted-foreground">{description}</div>
            ) : null}
          </div>
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
    </header>
  );
}

/** Section heading inside a page, with an optional action on the right. */
export function SectionTitle({
  children,
  action,
  className = "",
}: {
  children: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={`mb-3 flex flex-wrap items-center justify-between gap-2 ${className}`}>
      <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">{children}</h2>
      {action}
    </div>
  );
}

/** Placeholder for an empty list, with an optional call to action. */
export function EmptyState({
  title,
  description,
  action,
}: {
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-border px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {description ? <p className="mx-auto mt-1 max-w-md text-sm text-muted-foreground">{description}</p> : null}
      {action ? <div className="mt-4 flex justify-center">{action}</div> : null}
    </div>
  );
}

const NOTICE_STYLES = {
  error: "border-destructive/40 bg-destructive/10 text-destructive",
  warning: "border-warning/40 bg-warning/10",
  success: "border-success/40 bg-success/10",
  info: "border-border bg-muted/60",
} as const;

/** Inline message (error, confirmation, information). */
export function Notice({
  tone = "info",
  children,
  className = "",
}: {
  tone?: keyof typeof NOTICE_STYLES;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`rounded-lg border px-4 py-3 text-sm ${NOTICE_STYLES[tone]} ${className}`}
    >
      {children}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Buttons                                                             */
/* ------------------------------------------------------------------ */

export type ButtonVariant = "primary" | "secondary" | "danger" | "ghost";
export type ButtonSize = "sm" | "md";

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary: "bg-primary text-on-primary hover:opacity-90",
  secondary: "border border-border bg-card hover:bg-muted",
  danger: "border border-border bg-card text-destructive hover:bg-destructive/10",
  ghost: "text-muted-foreground hover:bg-muted hover:text-foreground",
};

const BUTTON_SIZES: Record<ButtonSize, string> = {
  sm: "px-2.5 py-1.5 text-xs",
  md: "px-3 py-2 text-sm",
};

/** Class list for a button-looking element (also usable on a Link). */
export function btn(variant: ButtonVariant = "primary", size: ButtonSize = "md"): string {
  return `inline-flex cursor-pointer items-center justify-center gap-2 rounded-md font-medium transition-colors duration-150 disabled:cursor-default disabled:opacity-50 ${BUTTON_VARIANTS[variant]} ${BUTTON_SIZES[size]}`;
}

export function Button({
  variant = "primary",
  size = "md",
  className = "",
  type = "button",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: ButtonSize }) {
  return <button type={type} className={`${btn(variant, size)} ${className}`} {...props} />;
}

/* ------------------------------------------------------------------ */
/* Tables                                                              */
/* ------------------------------------------------------------------ */

/** Horizontally scrollable table inside a card. */
export function Table({
  children,
  minWidth,
  className = "",
}: {
  children: ReactNode;
  minWidth?: number;
  className?: string;
}) {
  return (
    <Card className={`overflow-x-auto ${className}`}>
      <table className="w-full text-sm" style={minWidth ? { minWidth } : undefined}>
        {children}
      </table>
    </Card>
  );
}

export function Th({ children, className = "" }: { children?: ReactNode; className?: string }) {
  return <th className={`px-4 py-2 text-left text-xs font-medium text-muted-foreground ${className}`}>{children}</th>;
}

/* ------------------------------------------------------------------ */
/* Badges                                                              */
/* ------------------------------------------------------------------ */

const STATUS_STYLES: Record<PullRequestStatus, string> = {
  pending: "bg-muted text-muted-foreground",
  analyzing: "bg-secondary/15 text-secondary",
  passed: "bg-success/15 text-success",
  warning: "bg-warning/15 text-warning",
  blocked: "bg-destructive/15 text-destructive",
  escalated: "bg-accent/15 text-accent",
};

export const STATUS_LABEL: Record<PullRequestStatus, string> = {
  pending: "En attente",
  analyzing: "Analyse en cours",
  passed: "Validée",
  warning: "Avertissement",
  blocked: "Bloquée",
  escalated: "Escaladée",
};

export function StatusBadge({ status }: { status: PullRequestStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[status]}`}
    >
      {STATUS_LABEL[status]}
    </span>
  );
}

const SEVERITY_STYLES: Record<Severity, string> = {
  info: "bg-muted text-muted-foreground",
  low: "bg-secondary/15 text-secondary",
  medium: "bg-warning/15 text-warning",
  high: "bg-accent/15 text-accent",
  critical: "bg-destructive/15 text-destructive",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  info: "Info",
  low: "Faible",
  medium: "Moyenne",
  high: "Élevée",
  critical: "Critique",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${SEVERITY_STYLES[severity]}`}
    >
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
