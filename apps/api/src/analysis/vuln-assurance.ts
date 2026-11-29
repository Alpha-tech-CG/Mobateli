import type { Severity } from "@codegate/shared";
import type { Assurance } from "./assurance.js";

/**
 * Proof level and confidence score of a Vulnerability Hub entry, distinct
 * from its severity (how bad) and its priority (what to fix first): how sure
 * we are that it is real. A scanner result is never shown as a certainty
 * without proof, a reproducible observation or a human validation.
 *
 * Each module says how its finding was established (`proof`):
 *  - `observed`   seen directly on the target (agent on the host, the
 *                 response of the site, the cloud provider's API): verified
 *                 when the evidence is kept;
 *  - `reproduced` a probe whose effect was checked (redirect followed, file
 *                 whose content matches): verified;
 *  - `indicated`  an indirect sign (reflection without execution, an error
 *                 message, a declared version): likely at best;
 *  - `inferred`   a weak signal without enough context: uncertain.
 * Code findings bring the assurance their engine already computed.
 */

export type ProofKind = "observed" | "reproduced" | "indicated" | "inferred";

export interface AssuranceHints {
  severity: Severity;
  /** Assurance already computed by the module (code findings). */
  assurance?: Assurance;
  proof?: ProofKind;
  evidence?: string | null;
  location?: string | null;
  /** A command or request to check it yourself. */
  reproducible?: boolean;
  /** The finding rests only on a declared version (banner, header). */
  versionOnly?: boolean;
  /** Seen by a second engine or rule (corroboration). */
  corroborated?: boolean;
  /** Outcome of a controlled replay of the request that raised it. */
  replay?: "reproduced" | "not_reproduced";
}

export interface ConfidenceFactor {
  factor: "base" | "evidence" | "location" | "reproducible" | "corroborated" | "version_only" | "no_evidence" | "human" | "replayed" | "replay_failed";
  points: number;
}

export interface VulnConfidence {
  assurance: Assurance;
  confidence: number;
  factors: ConfidenceFactor[];
}

const BASE: Record<Assurance, number> = { verified: 80, likely: 55, uncertain: 30, information: 20 };

function assuranceOf(h: AssuranceHints): Assurance {
  if (h.severity === "info") return "information";
  if (h.assurance) return h.assurance;
  switch (h.proof) {
    case "observed":
    case "reproduced":
      return "verified";
    case "inferred":
      return "uncertain";
    default:
      return "likely";
  }
}

export function vulnConfidence(h: AssuranceHints): VulnConfidence {
  let assurance = assuranceOf(h);
  const hasEvidence = !!h.evidence?.trim();
  // Nobody could check a proof that was not kept.
  if (assurance === "verified" && !hasEvidence && h.assurance === undefined) assurance = "likely";
  // A declared version is a hint, never a proof.
  if (h.versionOnly && assurance === "verified") assurance = "likely";
  // Two independent engines on the same line, with the line kept: confirmed.
  if (h.corroborated && assurance === "likely" && hasEvidence && h.location && !h.versionOnly && !h.replay) assurance = "verified";
  // A replay that no longer shows it: possibly fixed, possibly a fluke — to check.
  if (h.replay === "not_reproduced" && assurance !== "information") assurance = "uncertain";

  const factors: ConfidenceFactor[] = [{ factor: "base", points: BASE[assurance] }];
  if (hasEvidence) factors.push({ factor: "evidence", points: 8 });
  else factors.push({ factor: "no_evidence", points: -10 });
  if (h.location) factors.push({ factor: "location", points: 4 });
  if (h.reproducible) factors.push({ factor: "reproducible", points: 8 });
  if (h.corroborated) factors.push({ factor: "corroborated", points: 10 });
  if (h.versionOnly) factors.push({ factor: "version_only", points: -15 });
  if (h.replay === "reproduced") factors.push({ factor: "replayed", points: 12 });
  if (h.replay === "not_reproduced") factors.push({ factor: "replay_failed", points: -30 });

  const raw = factors.reduce((s, f) => s + f.points, 0);
  // Each level keeps its band, so the score never contradicts the label.
  const band: Record<Assurance, [number, number]> = {
    verified: [75, 99],
    likely: [45, 74],
    uncertain: [10, 44],
    information: [0, 30],
  };
  const [min, max] = band[assurance];
  return { assurance, confidence: Math.max(min, Math.min(max, raw)), factors };
}

/** A person confirmed the entry: proof level verified, score 100. */
export function humanConfirmed(): VulnConfidence {
  return { assurance: "verified", confidence: 100, factors: [{ factor: "human", points: 100 }] };
}

/**
 * High or critical without a verified proof: shown with a "to confirm" mark
 * and counted apart, so a scanner result never reads as a certainty.
 */
export function needsReview(v: { severity: Severity; assurance: string }): boolean {
  return (v.severity === "high" || v.severity === "critical") && v.assurance !== "verified";
}

/** The wording of the validation status (confirmed / likely / needs_review). */
export function validationLabel(assurance: string): "confirmed" | "likely" | "needs_review" | "information" {
  return assurance === "verified" ? "confirmed" : assurance === "likely" ? "likely" : assurance === "information" ? "information" : "needs_review";
}
