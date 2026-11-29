/**
 * BruteForce Shield grading (extension §4, US03). Pure functions: the runner
 * collects HTTP observations, these decide what they mean.
 */

export interface Observation {
  attempt: number;
  status: number;
  ms: number;
  /** Lowercased, truncated response body (never stored with secrets). */
  body: string;
  retryAfter: string | null;
}

export type TestResult = "pass" | "warn" | "fail";

const BLOCK_PATTERN =
  /too[ _-]?many|rate[ _-]?limit|locked|lockout|temporarily blocked|try again later|trop de tentatives|verrouill|captcha|turnstile|hcaptcha|recaptcha/;

/** Did the target refuse this attempt because of anti brute force? */
export function isBlocked(o: Pick<Observation, "status" | "body" | "retryAfter">): boolean {
  if (o.status === 429 || o.status === 423) return true;
  if (o.retryAfter) return true;
  return o.status >= 400 && BLOCK_PATTERN.test(o.body);
}

export function firstBlocked(observations: Observation[]): number | null {
  const hit = observations.find((o) => isBlocked(o));
  return hit ? hit.attempt : null;
}

/**
 * Grade a lockout test. `blockedAfter` is the attempt number that was refused
 * (so failures tolerated = blockedAfter - 1). Compared to the org policy when
 * one exists, else to the §4.4 baseline of 5 failures.
 */
export function gradeLockout(
  blockedAfter: number | null,
  attempts: number,
  policyMax: number | null,
  scope: "account" | "ip" | null,
): { result: TestResult; summary: string } {
  const expected = policyMax ?? 5;
  if (blockedAfter === null) {
    return {
      result: "fail",
      summary: `Aucun blocage après ${attempts} échecs consécutifs : l'endpoint est exposé au brute force (CWE-307).`,
    };
  }
  const tolerated = blockedAfter - 1;
  const by = scope === "account" ? "par compte" : scope === "ip" ? "par IP uniquement" : "";
  if (tolerated > expected) {
    return {
      result: "warn",
      summary: `Blocage ${by} après ${tolerated} échecs, au-delà de la politique (${expected}).`,
    };
  }
  if (scope === "ip") {
    return {
      result: "warn",
      summary: `Blocage après ${tolerated} échecs, mais par IP uniquement : une attaque distribuée sur un compte passe (OWASP recommande un compteur par compte).`,
    };
  }
  return {
    result: "pass",
    summary: `Blocage ${by} après ${tolerated} échec${tolerated > 1 ? "s" : ""}, conforme à la politique (${expected}).`,
  };
}

const median = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.floor(s.length / 2)]! : 0;
};

/** Strip volatile parts (ids, timestamps, numbers) before comparing bodies. */
export function normalizeBody(body: string): string {
  return body
    .replace(/"(request_?id|trace_?id|timestamp|time|date)"\s*:\s*"[^"]*"/g, "")
    .replace(/[0-9a-f]{8}-[0-9a-f-]{27}/g, "<uuid>")
    .replace(/\d+/g, "<n>")
    .trim();
}

/**
 * Account enumeration (§4.3): compare responses for the existing test account
 * vs. a non-existent one. Different status/body, or a stable timing gap,
 * reveals whether an account exists.
 */
export function gradeEnumeration(
  existing: Observation[],
  missing: Observation[],
): { result: TestResult; summary: string; signals: string[] } {
  const signals: string[] = [];
  const statusesA = new Set(existing.map((o) => o.status));
  const statusesB = new Set(missing.map((o) => o.status));
  if ([...statusesA].join() !== [...statusesB].join()) {
    signals.push(`codes HTTP différents (${[...statusesA].join("/")} vs ${[...statusesB].join("/")})`);
  }
  const bodiesA = new Set(existing.map((o) => normalizeBody(o.body)));
  const bodiesB = new Set(missing.map((o) => normalizeBody(o.body)));
  if ([...bodiesA].sort().join("|") !== [...bodiesB].sort().join("|")) {
    signals.push("messages d'erreur différents");
  }
  const gap = median(existing.map((o) => o.ms)) - median(missing.map((o) => o.ms));
  if (Math.abs(gap) >= 150) {
    signals.push(`écart de temps de réponse de ${Math.round(Math.abs(gap))} ms`);
  }

  if (!signals.length) {
    return {
      result: "pass",
      summary: "Réponses identiques pour un compte existant et inexistant : pas d'énumération détectée.",
      signals,
    };
  }
  const onlyTiming = signals.length === 1 && signals[0]!.startsWith("écart");
  return {
    result: onlyTiming ? "warn" : "fail",
    summary: `L'endpoint révèle si un compte existe : ${signals.join(", ")}.`,
    signals,
  };
}

// ─── OTP and password reset (extension §4.3, §4.4, US04) ──────────────────

/** §4.4 baseline when the organization has no policy for the endpoint. */
export const OTP_DEFAULT_MAX = 3;
export const RESET_DEFAULT_MAX = 3;

/** The answer says the code was invalidated or a new one was sent (§4.5). */
const OTP_INVALIDATED = /otp[ _-]?invalidated|code[ _-]?(invalidated|expired|invalide|expiré)|new code|nouveau code/;

export function otpInvalidated(o: Pick<Observation, "body">): boolean {
  return OTP_INVALIDATED.test(o.body);
}

/** A 2xx answer: the endpoint accepted the code / token. */
export const accepted = (o: Pick<Observation, "status">) => o.status >= 200 && o.status < 300;

export interface ReuseCheck {
  /** The valid value was accepted the first time (else the check says nothing). */
  firstAccepted: boolean;
  /** …and accepted again the second time. */
  reused: boolean;
}

/**
 * OTP (US04): how many wrong codes are tolerated before blocking or
 * invalidation, and — when the user gave a fresh valid code — whether it can
 * be used twice. A 6-digit code has a million values: without a limit it is
 * found in hours. Expiry is not measured (it would mean waiting minutes).
 */
export function gradeOtp(
  observations: Observation[],
  policyMax: number | null,
  reuse: ReuseCheck | null,
): { result: TestResult; summary: string; blockedAfter: number | null; invalidated: boolean; notes: string[] } {
  const expected = policyMax ?? OTP_DEFAULT_MAX;
  const stop = observations.find((o) => isBlocked(o) || otpInvalidated(o));
  const blockedAfter = stop?.attempt ?? null;
  const invalidated = !!stop && otpInvalidated(stop);
  const notes: string[] = [];
  let result: TestResult = "pass";

  if (reuse && !reuse.firstAccepted) notes.push("Le code fourni n'a pas été accepté : la réutilisation n'a pas pu être vérifiée.");
  if (reuse?.firstAccepted && reuse.reused) {
    result = "fail";
    notes.push("Un code déjà utilisé est accepté une seconde fois (CWE-294).");
  } else if (reuse?.firstAccepted) {
    notes.push("Un code déjà utilisé est refusé.");
  }

  if (blockedAfter === null) {
    result = "fail";
    notes.unshift(`Aucun blocage ni invalidation après ${observations.length} codes faux : un code à 6 chiffres peut être deviné (CWE-307).`);
  } else {
    // A refused reuse (or a refused first use) is a failed code too: the
    // endpoint counts it, so does the grade.
    const prior = reuse ? (reuse.firstAccepted ? 0 : 1) + (reuse.reused ? 0 : 1) : 0;
    const tolerated = blockedAfter - 1 + prior;
    const how = invalidated ? "code invalidé" : "blocage";
    if (tolerated > expected) {
      if (result === "pass") result = "warn";
      notes.unshift(`${how[0]!.toUpperCase()}${how.slice(1)} après ${tolerated} codes faux, au-delà de la politique (${expected}).`);
    } else {
      notes.unshift(`${how[0]!.toUpperCase()}${how.slice(1)} après ${tolerated} code${tolerated > 1 ? "s" : ""} faux, conforme à la politique (${expected}).`);
    }
  }
  notes.push("Expiration du code non mesurée (elle demande d'attendre la durée de validité).");
  return { result, summary: notes.join(" "), blockedAfter, invalidated, notes };
}

/**
 * Password reset (§4.3, §4.4): requests for the test account are limited,
 * the answer does not reveal whether an account exists, and — when the user
 * gave an already used reset token — that token is refused.
 */
export function gradeReset(p: {
  requests: Observation[];
  policyMax: number | null;
  enumeration: { result: TestResult; signals: string[] } | null;
  usedToken: { accepted: boolean } | null;
  tokenBits: number | null;
}): { result: TestResult; summary: string; blockedAfter: number | null } {
  const expected = p.policyMax ?? RESET_DEFAULT_MAX;
  const blockedAfter = firstBlocked(p.requests);
  const parts: string[] = [];
  const worst = (a: TestResult, b: TestResult): TestResult => (a === "fail" || b === "fail" ? "fail" : a === "warn" || b === "warn" ? "warn" : "pass");
  let result: TestResult = "pass";

  if (blockedAfter === null) {
    result = "fail";
    parts.push(`Aucune limite après ${p.requests.length} demandes de réinitialisation : la boîte mail de la victime peut être inondée et l'endpoint sert à tester des comptes.`);
  } else if (blockedAfter - 1 > expected) {
    result = "warn";
    parts.push(`Demandes limitées après ${blockedAfter - 1}, au-delà de la politique (${expected}).`);
  } else {
    parts.push(`Demandes limitées après ${blockedAfter - 1}, conforme à la politique (${expected}).`);
  }

  if (p.enumeration) {
    result = worst(result, p.enumeration.result);
    parts.push(p.enumeration.signals.length ? `La réponse révèle si un compte existe : ${p.enumeration.signals.join(", ")}.` : "Même réponse pour un compte existant ou non.");
  }
  if (p.usedToken) {
    if (p.usedToken.accepted) {
      result = "fail";
      parts.push("Un lien de réinitialisation déjà utilisé est encore accepté.");
    } else {
      parts.push("Un lien déjà utilisé est refusé.");
    }
  }
  if (p.tokenBits !== null) {
    if (p.tokenBits < 128) {
      result = worst(result, "warn");
      parts.push(`Jeton d'environ ${p.tokenBits} bits d'entropie : 128 bits au moins sont recommandés (OWASP).`);
    } else {
      parts.push(`Jeton d'environ ${p.tokenBits} bits d'entropie.`);
    }
  }
  return { result, summary: parts.join(" "), blockedAfter };
}

/**
 * Rough upper bound of a token's entropy from its length and alphabet. Only
 * the shape is used: the token itself is never stored.
 */
export function tokenEntropyBits(token: string): number {
  const t = token.trim();
  if (!t) return 0;
  const alphabet = /^[0-9]+$/.test(t) ? 10 : /^[0-9a-f]+$/i.test(t) ? 16 : /^[A-Za-z0-9_-]+$/.test(t) ? 64 : /^[A-Za-z0-9+/=]+$/.test(t) ? 64 : 94;
  return Math.floor(t.length * Math.log2(alphabet));
}
