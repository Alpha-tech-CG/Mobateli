import type { Severity } from "@codegate/shared";

/**
 * Vulnerability Hub priority (extension plateforme §4.6). Deterministic and
 * explainable: the score is a sum of named contributions, and that list is
 * stored and shown next to the score — nobody has to trust a black box.
 *
 * Technical severity (or CVSS) sets the base; exploitation signals (CISA KEV,
 * FIRST EPSS), exposure and what the asset means to the business move it up
 * or down.
 */

export interface PriorityInput {
  severity: Severity;
  cvss?: number | null;
  /** FIRST EPSS probability of exploitation in the next 30 days, 0–1. */
  epss?: number | null;
  inKev?: boolean;
  /** Exposure reported by the module (public / internal), if any. */
  exposure?: "public" | "internal" | null;
  /** Exposure of the asset itself, when the module has no opinion. */
  internetFacing?: boolean | null;
  /** 1 = critique … 5 = faible. */
  criticality?: number;
  sensitiveData?: boolean;
  fixAvailable?: boolean | null;
  /** Environment of the asset: production | staging | development (null = not stated, read as production). */
  environment?: string | null;
}

export interface PriorityFactor {
  factor: string;
  label: string;
  points: number;
}

export interface Priority {
  score: number;
  factors: PriorityFactor[];
}

const SEVERITY_BASE: Record<Severity, number> = { critical: 70, high: 50, medium: 30, low: 12, info: 2 };
const CRITICALITY_POINTS: Record<number, number> = { 1: 10, 2: 5, 3: 0, 4: -5, 5: -10 };
const CRITICALITY_LABEL: Record<number, string> = {
  1: "Actif critique",
  2: "Actif important",
  3: "Actif standard",
  4: "Actif secondaire",
  5: "Actif de faible importance",
};

const ENVIRONMENT_POINTS: Record<string, number> = { staging: -10, development: -20 };
const ENVIRONMENT_LABEL: Record<string, string> = {
  staging: "Environnement de préproduction",
  development: "Environnement de développement ou de test",
};

/** production | staging | development; anything unstated counts as production. */
export function environmentOf(env: string | null | undefined): "production" | "staging" | "development" {
  return env === "staging" || env === "development" ? env : "production";
}

export function computePriority(input: PriorityInput): Priority {
  const factors: PriorityFactor[] = [];

  if (input.cvss != null && input.cvss > 0) {
    factors.push({ factor: "cvss", label: `Score CVSS ${input.cvss.toFixed(1)}`, points: Math.round(input.cvss * 7) });
  } else {
    factors.push({ factor: "severity", label: `Sévérité ${input.severity}`, points: SEVERITY_BASE[input.severity] });
  }

  if (input.inKev) {
    factors.push({ factor: "kev", label: "Exploitée activement (catalogue CISA KEV)", points: 20 });
  }
  if (input.epss != null) {
    const pct = (input.epss * 100).toFixed(input.epss < 0.01 ? 2 : 1);
    if (input.epss >= 0.5) factors.push({ factor: "epss", label: `Probabilité d'exploitation EPSS ${pct} %`, points: 12 });
    else if (input.epss >= 0.1) factors.push({ factor: "epss", label: `Probabilité d'exploitation EPSS ${pct} %`, points: 7 });
    else if (input.epss >= 0.01) factors.push({ factor: "epss", label: `Probabilité d'exploitation EPSS ${pct} %`, points: 3 });
  }

  const exposed = input.exposure ? input.exposure === "public" : input.internetFacing;
  if (exposed === true) factors.push({ factor: "exposure", label: "Exposé à Internet", points: 10 });
  else if (exposed === false) factors.push({ factor: "exposure", label: "Accessible uniquement en interne", points: -5 });

  const criticality = input.criticality ?? 3;
  const cPoints = CRITICALITY_POINTS[criticality] ?? 0;
  if (cPoints !== 0) {
    factors.push({ factor: "criticality", label: CRITICALITY_LABEL[criticality] ?? "Criticité", points: cPoints });
  }
  if (input.sensitiveData) factors.push({ factor: "data", label: "Manipule des données sensibles", points: 5 });
  if (input.fixAvailable === true) factors.push({ factor: "fix", label: "Correctif disponible", points: 3 });
  // A development or staging problem is not a production risk (it may become one).
  const envPoints = ENVIRONMENT_POINTS[input.environment ?? ""];
  if (envPoints) factors.push({ factor: "environment", label: ENVIRONMENT_LABEL[input.environment!]!, points: envPoints });

  const raw = factors.reduce((s, f) => s + f.points, 0);
  return { score: Math.max(0, Math.min(100, raw)), factors };
}

/** Weight of one open vulnerability in the organization score. */
const ORG_WEIGHT: Record<Severity, number> = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };

/**
 * Global security score of an organization, 0–100 (higher is better), from
 * its open vulnerabilities. Decays smoothly instead of hitting 0 at the first
 * few criticals, so progress stays visible on large estates.
 */
const ENV_WEIGHT: Record<string, number> = { production: 1, staging: 0.5, development: 0.25 };

export function organizationScore(open: { severity: Severity; priorityScore: number; environment?: string | null }[]): number {
  let penalty = 0;
  // A dev or staging issue weighs less than the same issue in production.
  for (const v of open) penalty += ORG_WEIGHT[v.severity] * (0.5 + v.priorityScore / 200) * ENV_WEIGHT[environmentOf(v.environment)]!;
  return Math.round(100 * Math.exp(-penalty / 150));
}
