import type { Severity } from "@codegate/shared";
import type { FindingResult } from "./types.js";

/**
 * Checkov and KICS reports (extension plateforme §4.5, phase B). Both run in
 * the scanner worker on the IaC files of a repository snapshot; their output
 * is normalised to CodeGate findings here, never shown raw. Then the merge:
 * a tool finding that is the same issue as an in-house IaC rule finding
 * corroborates it (like Semgrep does for code rules) instead of appearing
 * twice; the others are added. Pure.
 */

export type IacTool = "checkov" | "kics";

export class IacToolFormatError extends Error {}

/** A tool finding, with the line range its resource spans. */
export interface IacToolFinding extends FindingResult {
  tool: IacTool;
  toolCheckId: string;
  /** In-house rule describing the same misconfiguration, if any. */
  sameAs: string | null;
  lines: [number, number];
}

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown, max = 500): string => (typeof v === "string" ? v.trim().slice(0, max) : typeof v === "number" ? String(v) : "");

const SEVERITY: Record<string, Severity> = { critical: "critical", high: "high", medium: "medium", low: "low", info: "info", informational: "info", trace: "info" };

/** Checkov check id → in-house rule (iac.ts) checking the same thing. */
const CHECKOV_SAME_AS: [RegExp, string][] = [
  [/^CKV_AWS_(24|25|277)$/, "IAC_OPEN_ADMIN_PORT"],
  [/^CKV_AWS_260$/, "IAC_OPEN_INGRESS"],
  [/^CKV_AWS_(20|57)$/, "IAC_PUBLIC_BUCKET"],
  [/^CKV_AWS_(53|54|55|56)$/, "IAC_PUBLIC_ACCESS_BLOCK_DISABLED"],
  [/^CKV_AWS_(3|8|16)$/, "IAC_UNENCRYPTED_STORAGE"],
  [/^CKV_AWS_17$/, "IAC_PUBLIC_DATABASE"],
  [/^CKV_AWS_(1|62|63|286|287|288|289|290|355)$/, "IAC_IAM_WILDCARD_ACTION"],
  [/^CKV_AWS_(70|93)$/, "IAC_PUBLIC_PRINCIPAL"],
  [/^(CKV_AWS_(41|46)|CKV_SECRET_\d+)$/, "IAC_HARDCODED_SECRET"],
  [/^CKV_AWS_79$/, "IAC_IMDSV1_ALLOWED"],
  [/^CKV_K8S_16$/, "K8S_PRIVILEGED_CONTAINER"],
  [/^CKV_K8S_20$/, "K8S_ALLOW_PRIVILEGE_ESCALATION"],
  [/^CKV_K8S_(17|18|19)$/, "K8S_HOST_NAMESPACE"],
  [/^CKV_K8S_27$/, "K8S_HOSTPATH_MOUNT"],
  [/^CKV_K8S_23$/, "K8S_RUN_AS_ROOT"],
  [/^CKV_K8S_(25|39)$/, "K8S_DANGEROUS_CAPABILITY"],
  [/^CKV_K8S_(14|43)$/, "K8S_UNPINNED_IMAGE"],
];

/**
 * KICS query name → in-house rule. KICS ids are UUIDs that differ per
 * platform; the names are stable and explicit. First match wins, so the
 * narrower patterns come first.
 */
const KICS_SAME_AS: [RegExp, string][] = [
  [/privilege escalation/i, "K8S_ALLOW_PRIVILEGE_ESCALATION"],
  [/(privileged container|container is privileged)/i, "K8S_PRIVILEGED_CONTAINER"],
  [/(shared host (network|pid|ipc)|host (network|pid|ipc))/i, "K8S_HOST_NAMESPACE"],
  [/(hostpath|docker daemon socket|volume mount with os directory)/i, "K8S_HOSTPATH_MOUNT"],
  [/(running as root|runs as root|runasnonroot|admission of root containers)/i, "K8S_RUN_AS_ROOT"],
  // Added dangerous capabilities only: "capabilities not dropped" is a different check.
  [/(sys_admin capabilit|added capabilit|capabilities added)/i, "K8S_DANGEROUS_CAPABILITY"],
  [/(image tag|image version|latest tag|without digest)/i, "K8S_UNPINNED_IMAGE"],
  [/(ssh|rdp|remote desktop|sensitive port|unrestricted access to (ssh|rdp))/i, "IAC_OPEN_ADMIN_PORT"],
  [/(http port open|unrestricted security group ingress|open to (the )?(internet|world))/i, "IAC_OPEN_INGRESS"],
  [/block public|public access block/i, "IAC_PUBLIC_ACCESS_BLOCK_DISABLED"],
  [/s3 bucket.*(acl|public)/i, "IAC_PUBLIC_BUCKET"],
  [/(rds|db instance|database).*publicly accessible/i, "IAC_PUBLIC_DATABASE"],
  [/(not encrypted|without encryption|encryption disabled|unencrypted|storage encrypted)/i, "IAC_UNENCRYPTED_STORAGE"],
  [/(full (admin )?privileges|allows all actions|wildcard.*action|action.*wildcard)/i, "IAC_IAM_WILDCARD_ACTION"],
  [/(all principals|principal.*wildcard|wildcard.*principal)/i, "IAC_PUBLIC_PRINCIPAL"],
  [/(hardcoded|passwords and secrets|generic (password|secret|token))/i, "IAC_HARDCODED_SECRET"],
  [/(imdsv1|instance metadata service)/i, "IAC_IMDSV1_ALLOWED"],
];

const sameAs = (table: [RegExp, string][], key: string) => table.find(([re]) => re.test(key))?.[1] ?? null;

/** Severity of the in-house rule a tool check maps to (iac.ts). */
const IN_HOUSE_SEVERITY: Record<string, Severity> = {
  IAC_OPEN_ADMIN_PORT: "critical",
  IAC_OPEN_INGRESS: "medium",
  IAC_PUBLIC_BUCKET: "high",
  IAC_PUBLIC_ACCESS_BLOCK_DISABLED: "high",
  IAC_UNENCRYPTED_STORAGE: "medium",
  IAC_PUBLIC_DATABASE: "high",
  IAC_IAM_WILDCARD_ACTION: "high",
  IAC_PUBLIC_PRINCIPAL: "high",
  IAC_HARDCODED_SECRET: "critical",
  IAC_IMDSV1_ALLOWED: "medium",
  K8S_PRIVILEGED_CONTAINER: "critical",
  K8S_ALLOW_PRIVILEGE_ESCALATION: "high",
  K8S_HOST_NAMESPACE: "high",
  K8S_HOSTPATH_MOUNT: "medium",
  K8S_RUN_AS_ROOT: "medium",
  K8S_DANGEROUS_CAPABILITY: "high",
  K8S_UNPINNED_IMAGE: "low",
};

/** Tool paths are absolute inside the container (/src/…): make them repository-relative. */
export function relativePath(path: string): string {
  return path
    .replace(/\\/g, "/")
    // Checkov: "/main.tf" or "/src/main.tf"; KICS (run from /tmp): "../src/main.tf".
    .replace(/^(\.\.\/)+/, "/")
    .replace(/^\.?\/+/, "")
    .replace(/^src\//, "");
}

const MAX_FINDINGS = 1000;

export function parseCheckov(text: string): IacToolFinding[] {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new IacToolFormatError("invalid_json");
  }
  // One framework: an object; several: an array; nothing scanned: a summary.
  const reports = Array.isArray(doc) ? doc.map(obj) : [obj(doc)];
  if (!reports.every((r) => "results" in r || "summary" in r || "passed" in r)) throw new IacToolFormatError("not_checkov_report");
  const out: IacToolFinding[] = [];
  for (const r of reports) {
    const failed = obj(r.results).failed_checks;
    for (const raw of Array.isArray(failed) ? failed : []) {
      const c = obj(raw);
      const checkId = str(c.check_id, 60);
      const file = relativePath(str(c.repo_file_path) || str(c.file_path));
      if (!checkId || !file) continue;
      const range = Array.isArray(c.file_line_range) ? c.file_line_range.map(Number) : [];
      const start = Number.isFinite(range[0]) && range[0]! > 0 ? range[0]! : 1;
      const end = Number.isFinite(range[1]) && range[1]! >= start ? range[1]! : start;
      const mapped = sameAs(CHECKOV_SAME_AS, checkId);
      // Open-source Checkov leaves severity empty: borrow the in-house rule's,
      // else "low" — an unmapped best-practice check is not an emergency.
      const severity = SEVERITY[str(c.severity).toLowerCase()] ?? (mapped ? IN_HOUSE_SEVERITY[mapped] : undefined) ?? "low";
      const resource = str(c.resource, 200);
      const name = str(c.check_name, 300) || checkId;
      out.push({
        type: "config",
        severity,
        title: `${name}${resource ? ` (${resource})` : ""}`.slice(0, 300),
        description: `Contrôle Checkov ${checkId} en échec sur ${resource || "la ressource"}, lignes ${start}–${end}.`,
        filePath: file,
        line: start,
        ruleId: `checkov/${checkId}`,
        remediation: str(c.guideline) ? `Voir la documentation du contrôle : ${str(c.guideline)}` : "Corrigez la ressource pour satisfaire ce contrôle Checkov.",
        confidence: mapped ? "high" : "medium",
        tool: "checkov",
        toolCheckId: checkId,
        sameAs: mapped,
        lines: [start, end],
      });
      if (out.length >= MAX_FINDINGS) return out;
    }
  }
  return out;
}

export function parseKics(text: string): IacToolFinding[] {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new IacToolFormatError("invalid_json");
  }
  const d = obj(doc);
  if (!Array.isArray(d.queries)) throw new IacToolFormatError("not_kics_report");
  const out: IacToolFinding[] = [];
  for (const rawQ of d.queries) {
    const q = obj(rawQ);
    const queryId = str(q.query_id, 80);
    const name = str(q.query_name, 300);
    const severity = SEVERITY[str(q.severity).toLowerCase()];
    // KICS "INFO" and "TRACE" are observations, not misconfigurations.
    if (!queryId || !name || !severity || severity === "info") continue;
    const mapped = sameAs(KICS_SAME_AS, name);
    const cwe = str(q.cwe, 10);
    for (const rawF of Array.isArray(q.files) ? q.files : []) {
      const f = obj(rawF);
      const file = relativePath(str(f.file_name));
      const line = Number(f.line);
      if (!file) continue;
      const at = Number.isFinite(line) && line > 0 ? line : 1;
      const resource = str(f.resource_name, 200) || str(f.search_key, 200);
      const expected = str(f.expected_value, 400);
      out.push({
        type: "config",
        severity,
        title: `${name}${resource ? ` (${resource})` : ""}`.slice(0, 300),
        description: (str(q.description, 1000) || `Requête KICS ${name} en échec.`) + (str(f.actual_value, 400) ? ` Constaté : ${str(f.actual_value, 400)}.` : ""),
        filePath: file,
        line: at,
        ruleId: `kics/${queryId}`,
        remediation: expected ? `Attendu : ${expected}.` : "Corrigez la ressource pour satisfaire cette requête KICS.",
        ...(/^\d+$/.test(cwe) ? { cwe: `CWE-${cwe}` } : {}),
        confidence: mapped ? "high" : "medium",
        tool: "kics",
        toolCheckId: queryId,
        sameAs: mapped,
        // KICS points at the offending attribute or the resource start.
        lines: [at, at],
      });
      if (out.length >= MAX_FINDINGS) return out;
    }
  }
  return out;
}

/**
 * In-house rules that are one issue seen two ways: an open CIDR is reported
 * as IAC_OPEN_ADMIN_PORT or IAC_OPEN_INGRESS depending on the port, while a
 * tool may report the generic "open ingress" on the same rule.
 */
const FAMILY: Record<string, string> = { IAC_OPEN_ADMIN_PORT: "open_ingress", IAC_OPEN_INGRESS: "open_ingress" };
const family = (rule: string | undefined) => (rule ? FAMILY[rule] ?? rule : undefined);

export interface IacMerge {
  /** In-house findings, the corroborated ones marked with the tool. */
  inHouse: FindingResult[];
  /** Tool findings that are not an in-house finding: new issues. */
  added: FindingResult[];
  corroborated: number;
}

/**
 * Same issue = same file and the in-house rule the tool check maps to (the
 * closest such finding, by line, when there are several). Several tool findings on
 * one in-house finding corroborate it once; a tool finding with no
 * counterpart is added (deduplicated on rule, file and line).
 */
export function mergeIacToolFindings(inHouse: FindingResult[], tool: IacToolFinding[]): IacMerge {
  const merged = inHouse.map((f) => ({ ...f }));
  const added: FindingResult[] = [];
  const seen = new Set<string>();
  let corroborated = 0;
  for (const t of tool) {
    const [from, to] = t.lines;
    const candidates = t.sameAs ? merged.filter((f) => family(f.ruleId) === family(t.sameAs!) && f.filePath === t.filePath) : [];
    // Same resource first; else the nearest one of the file. Tools anchor on
    // the resource block or the attribute, and a bucket ACL may sit in its
    // own resource: the Hub identifies an issue by rule and file anyway.
    const distance = (f: FindingResult) => (f.line == null ? Number.MAX_SAFE_INTEGER : f.line < from ? from - f.line : f.line > to ? f.line - to : 0);
    const match = candidates.sort((a, b) => distance(a) - distance(b))[0];
    if (match) {
      const list = match.corroboratedBy ?? [];
      if (!list.includes(t.tool)) {
        match.corroboratedBy = [...list, t.tool];
        corroborated++;
      }
      continue;
    }
    const key = `${t.ruleId} ${t.filePath}:${t.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const { tool: _tool, toolCheckId: _id, sameAs: _same, lines: _lines, ...finding } = t;
    added.push(finding);
  }
  return { inHouse: merged, added, corroborated };
}
