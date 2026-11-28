import type { Severity } from "@codegate/shared";

/**
 * Detection engine (extension plateforme §4.7). Deterministic evaluation of
 * rules over normalized events (ECS-like):
 *  - single     : one matching event is enough (e.g. audit logging turned off);
 *  - threshold  : ≥ N matching events in a window, per group (IP, account…);
 *  - distinct   : ≥ N distinct values of a field in a window (port scan);
 *  - sequence   : ≥ N events of a first kind, then one of a second kind for
 *                 the same group within the window (brute force then success);
 *  - novelty    : behavioural — a value of a field never seen for that group
 *                 during the baseline (a login from a new address);
 *  - spike      : behavioural — the count in the window is far above the
 *                 group's usual count per window over the baseline.
 * Behavioural rules stay deterministic and explainable: the incident states
 * the baseline it was compared with.
 * Pure: the caller loads the events and stores the incidents.
 */

export const GROUP_FIELDS = ["sourceIp", "userRef", "hostRef", "destinationIp"] as const;
export type GroupField = (typeof GROUP_FIELDS)[number];
export const DISTINCT_FIELDS = ["destinationPort", "destinationIp", "userRef", "hostRef", "sourceIp"] as const;
export type DistinctField = (typeof DISTINCT_FIELDS)[number];

export interface DetectionEvent {
  id: string;
  eventTime: Date;
  source: string;
  eventType: string;
  outcome: string | null;
  severity: Severity;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  userRef: string | null;
  hostRef: string | null;
}

export interface Match {
  eventType?: string | string[];
  source?: string | string[];
  outcome?: string;
  minSeverity?: Severity;
}

export type RuleDefinition =
  | { kind: "single"; match: Match; groupBy?: GroupField[] }
  | { kind: "threshold"; match: Match; count: number; windowMinutes: number; groupBy: GroupField[] }
  | { kind: "distinct"; match: Match; field: DistinctField; count: number; windowMinutes: number; groupBy: GroupField[] }
  | { kind: "sequence"; first: Match; firstCount: number; then: Match; windowMinutes: number; groupBy: GroupField[] }
  | { kind: "novelty"; match: Match; field: DistinctField; windowMinutes: number; baselineDays: number; minBaseline: number; groupBy: GroupField[] }
  | { kind: "spike"; match: Match; windowMinutes: number; baselineDays: number; factor: number; minCount: number; groupBy: GroupField[] };

export const isBehavioural = (d: RuleDefinition): d is Extract<RuleDefinition, { kind: "novelty" | "spike" }> => d.kind === "novelty" || d.kind === "spike";

export interface EvaluationContext {
  /** Events before the window, over the rule's baseline (behavioural rules). */
  baseline?: DetectionEvent[];
  /** End of the window (defaults to the latest event). */
  now?: Date;
}

export interface DetectionRuleSpec {
  code: string;
  name: string;
  severity: Severity;
  mitre: string[];
  definition: RuleDefinition;
  /** Shown in the incident: what to check first. */
  playbook?: string;
}

export interface Detection {
  ruleCode: string;
  groupKey: string;
  eventIds: string[];
  firstAt: Date;
  lastAt: Date;
  summary: string;
}

const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const asList = (v: string | string[] | undefined) => (v === undefined ? null : Array.isArray(v) ? v : [v]);

export function matchesEvent(m: Match, e: DetectionEvent): boolean {
  const types = asList(m.eventType);
  if (types && !types.includes(e.eventType)) return false;
  const sources = asList(m.source);
  if (sources && !sources.includes(e.source)) return false;
  if (m.outcome && e.outcome !== m.outcome) return false;
  if (m.minSeverity && RANK[e.severity] < RANK[m.minSeverity]) return false;
  return true;
}

function groupOf(e: DetectionEvent, fields: readonly GroupField[] | undefined): string | null {
  if (!fields?.length) return "*";
  const parts: string[] = [];
  for (const f of fields) {
    const v = e[f];
    // An event without the grouping field cannot be attributed: ignored.
    if (v == null || v === "") return null;
    parts.push(`${f}=${v}`);
  }
  return parts.join("|");
}

function byGroup(events: DetectionEvent[], m: Match, fields: readonly GroupField[] | undefined) {
  const groups = new Map<string, DetectionEvent[]>();
  for (const e of events) {
    if (!matchesEvent(m, e)) continue;
    const key = groupOf(e, fields);
    if (key === null) continue;
    groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  return groups;
}

/** Earliest window of `minutes` holding ≥ count events (sorted input). */
function firstDenseWindow(events: DetectionEvent[], count: number, minutes: number): DetectionEvent[] | null {
  const span = minutes * 60_000;
  let start = 0;
  for (let end = 0; end < events.length; end++) {
    while (events[end]!.eventTime.getTime() - events[start]!.eventTime.getTime() > span) start++;
    if (end - start + 1 >= count) {
      // Extend to every event of that burst (still within the window).
      let last = end;
      while (last + 1 < events.length && events[last + 1]!.eventTime.getTime() - events[start]!.eventTime.getTime() <= span) last++;
      return events.slice(start, last + 1);
    }
  }
  return null;
}

const describe = (key: string) => (key === "*" ? "" : ` (${key.replace(/\|/g, ", ").replace(/=/g, " ")})`);

export function evaluateRule(rule: DetectionRuleSpec, input: DetectionEvent[], ctx: EvaluationContext = {}): Detection[] {
  const events = [...input].sort((a, b) => a.eventTime.getTime() - b.eventTime.getTime());
  const d = rule.definition;
  const out: Detection[] = [];
  const push = (groupKey: string, hits: DetectionEvent[], summary: string) =>
    out.push({ ruleCode: rule.code, groupKey, eventIds: hits.map((e) => e.id), firstAt: hits[0]!.eventTime, lastAt: hits[hits.length - 1]!.eventTime, summary });

  if (d.kind === "single") {
    for (const [key, hits] of byGroup(events, d.match, d.groupBy)) push(key, hits, `${hits.length} événement(s) « ${hits[0]!.eventType} »${describe(key)}`);
    return out;
  }

  if (d.kind === "threshold") {
    for (const [key, list] of byGroup(events, d.match, d.groupBy)) {
      const burst = firstDenseWindow(list, d.count, d.windowMinutes);
      if (burst) push(key, burst, `${burst.length} événement(s) « ${burst[0]!.eventType} » en moins de ${d.windowMinutes} min${describe(key)}`);
    }
    return out;
  }

  if (d.kind === "distinct") {
    const span = d.windowMinutes * 60_000;
    for (const [key, list] of byGroup(events, d.match, d.groupBy)) {
      let start = 0;
      for (let end = 0; end < list.length; end++) {
        while (list[end]!.eventTime.getTime() - list[start]!.eventTime.getTime() > span) start++;
        const window = list.slice(start, end + 1);
        const values = new Set(window.map((e) => e[d.field]).filter((v) => v != null));
        if (values.size >= d.count) {
          push(key, window, `${values.size} valeur(s) distincte(s) de ${d.field} en moins de ${d.windowMinutes} min${describe(key)}`);
          break;
        }
      }
    }
    return out;
  }

  if (d.kind === "novelty" || d.kind === "spike") {
    const end = (ctx.now ?? events[events.length - 1]?.eventTime ?? new Date()).getTime();
    const start = end - d.windowMinutes * 60_000;
    const from = start - d.baselineDays * 86_400_000;
    const current = events.filter((e) => e.eventTime.getTime() > start && e.eventTime.getTime() <= end);
    const past = byGroup(
      (ctx.baseline ?? []).filter((e) => e.eventTime.getTime() > from && e.eventTime.getTime() <= start),
      d.match,
      d.groupBy,
    );
    for (const [key, list] of byGroup(current, d.match, d.groupBy)) {
      const before = past.get(key) ?? [];
      if (d.kind === "novelty") {
        // A group without history (new account) has nothing to compare with.
        if (before.length < d.minBaseline) continue;
        const known = new Set(before.map((e) => e[d.field]).filter((v) => v != null).map(String));
        const fresh = list.filter((e) => e[d.field] != null && !known.has(String(e[d.field])));
        if (!fresh.length) continue;
        const values = [...new Set(fresh.map((e) => String(e[d.field])))];
        push(key, fresh, `${d.field} jamais vu en ${d.baselineDays} j (${before.length} événement(s) de référence) : ${values.slice(0, 5).join(", ")}${describe(key)}`);
      } else {
        const windows = (d.baselineDays * 1440) / d.windowMinutes;
        const usual = before.length / windows;
        if (list.length < d.minCount || list.length < d.factor * Math.max(usual, 1)) continue;
        push(key, list, `${list.length} événement(s) « ${list[0]!.eventType} » en ${d.windowMinutes} min, contre ${usual.toFixed(1)} en moyenne sur ${d.baselineDays} j${describe(key)}`);
      }
    }
    return out;
  }

  // sequence
  const span = d.windowMinutes * 60_000;
  const firsts = byGroup(events, d.first, d.groupBy);
  const thens = byGroup(events, d.then, d.groupBy);
  for (const [key, list] of firsts) {
    const follow = thens.get(key);
    if (!follow) continue;
    for (const success of follow) {
      const t = success.eventTime.getTime();
      const before = list.filter((e) => e.eventTime.getTime() <= t && t - e.eventTime.getTime() <= span);
      if (before.length >= d.firstCount) {
        push(key, [...before, success], `${before.length} « ${before[0]!.eventType} » puis « ${success.eventType} » en moins de ${d.windowMinutes} min${describe(key)}`);
        break;
      }
    }
  }
  return out;
}

/** Longest window a rule needs, to know how far back to load events. */
export function windowOf(d: RuleDefinition): number {
  return d.kind === "single" ? 60 : d.windowMinutes;
}

/** Days of history a behavioural rule compares with (0 for the others). */
export function baselineOf(d: RuleDefinition): number {
  return isBehavioural(d) ? d.baselineDays : 0;
}

/** Built-in rules, always available (an organization may switch one off). */
export const BUILTIN_RULES: DetectionRuleSpec[] = [
  {
    code: "AUTH-001",
    name: "Force brute suivie d'une connexion réussie",
    severity: "high",
    mitre: ["T1110"],
    definition: {
      kind: "sequence",
      first: { eventType: "authentication_failed" },
      firstCount: 10,
      then: { eventType: "authentication_success" },
      windowMinutes: 10,
      groupBy: ["sourceIp", "userRef"],
    },
    playbook: "Vérifiez la connexion réussie avec le titulaire du compte ; si elle n'est pas de lui, désactivez le compte, révoquez ses sessions et jetons, puis bloquez l'adresse source.",
  },
  {
    code: "AUTH-002",
    name: "Force brute sur un compte",
    severity: "medium",
    mitre: ["T1110.001"],
    definition: { kind: "threshold", match: { eventType: "authentication_failed" }, count: 20, windowMinutes: 5, groupBy: ["userRef"] },
    playbook: "Vérifiez que le verrouillage progressif est actif et que le compte a la MFA.",
  },
  {
    code: "AUTH-003",
    name: "Pulvérisation de mots de passe depuis une adresse",
    severity: "high",
    mitre: ["T1110.003"],
    definition: { kind: "distinct", match: { eventType: "authentication_failed" }, field: "userRef", count: 10, windowMinutes: 15, groupBy: ["sourceIp"] },
    playbook: "Bloquez l'adresse source et vérifiez qu'aucun des comptes visés ne s'est connecté ensuite.",
  },
  {
    code: "NET-001",
    name: "Balayage de ports",
    severity: "medium",
    mitre: ["T1046"],
    definition: { kind: "distinct", match: { eventType: ["connection_attempt", "port_probe", "firewall_drop"] }, field: "destinationPort", count: 20, windowMinutes: 5, groupBy: ["sourceIp", "destinationIp"] },
    playbook: "Vérifiez que seuls les ports attendus répondent (Infra Shield) ; bloquez l'adresse si le balayage persiste.",
  },
  {
    code: "WEB-001",
    name: "Attaque applicative bloquée en rafale par le WAF",
    severity: "medium",
    mitre: ["T1190"],
    definition: { kind: "threshold", match: { eventType: "waf_block" }, count: 50, windowMinutes: 5, groupBy: ["sourceIp"] },
    playbook: "Regardez les règles WAF déclenchées : une faille ciblée peut être en cours d'exploitation sur une route non protégée.",
  },
  {
    code: "CLOUD-001",
    name: "Journalisation d'audit cloud désactivée",
    severity: "critical",
    mitre: ["T1562.008"],
    definition: { kind: "single", match: { eventType: ["cloudtrail_stop_logging", "cloudtrail_delete_trail", "audit_log_disabled"] } },
    playbook: "Réactivez immédiatement la journalisation et identifiez qui l'a coupée : c'est souvent la première étape d'une compromission.",
  },
  {
    code: "CLOUD-002",
    name: "Clé d'accès cloud créée",
    severity: "low",
    mitre: ["T1098.001"],
    definition: { kind: "single", match: { eventType: "access_key_created" }, groupBy: ["userRef"] },
    playbook: "Vérifiez que la création était attendue ; préférez des rôles temporaires aux clés statiques.",
  },
  {
    code: "PRIV-001",
    name: "Élévation de privilèges",
    severity: "high",
    mitre: ["T1098"],
    definition: { kind: "single", match: { eventType: ["role_granted_admin", "user_added_to_admin_group"] }, groupBy: ["userRef"] },
    playbook: "Confirmez la demande d'élévation avec son auteur et son bénéficiaire.",
  },
  {
    code: "BEHAV-001",
    name: "Connexion réussie depuis une adresse inhabituelle pour ce compte",
    severity: "low",
    mitre: ["T1078"],
    definition: { kind: "novelty", match: { eventType: "authentication_success" }, field: "sourceIp", windowMinutes: 60, baselineDays: 30, minBaseline: 5, groupBy: ["userRef"] },
    playbook: "Demandez au titulaire s'il s'est bien connecté depuis cette adresse (déplacement, nouveau réseau) ; sinon, révoquez ses sessions et changez ses secrets.",
  },
  {
    code: "BEHAV-002",
    name: "Accès d'un compte à un hôte qu'il n'utilise jamais",
    severity: "medium",
    mitre: ["T1021"],
    definition: { kind: "novelty", match: { eventType: "authentication_success" }, field: "hostRef", windowMinutes: 60, baselineDays: 30, minBaseline: 10, groupBy: ["userRef"] },
    playbook: "Un compte qui se connecte à une machine nouvelle peut signaler un déplacement latéral : vérifiez la raison avec son titulaire.",
  },
  {
    code: "BEHAV-003",
    name: "Pic inhabituel d'échecs d'authentification",
    severity: "medium",
    mitre: ["T1110"],
    definition: { kind: "spike", match: { eventType: "authentication_failed" }, windowMinutes: 60, baselineDays: 14, factor: 5, minCount: 30, groupBy: [] },
    playbook: "Regardez les adresses et comptes en cause (règles AUTH-002, AUTH-003) : une campagne de force brute ou un service mal configuré.",
  },
];
