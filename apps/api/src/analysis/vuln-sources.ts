import { fixVersionFor } from "./remediation.js";
import { createHash } from "node:crypto";
import type { Severity } from "@codegate/shared";
import type { DependencyResult, FindingResult, SecretResult } from "./types.js";
import type { InfraFinding } from "./infra.js";
import type { BackupCheck } from "./backup.js";
import { dependencyAssurance, findingAssurance, secretAssurance, type Assurance } from "./assurance.js";
import type { ProofKind } from "./vuln-assurance.js";

/**
 * Adapters from each module's findings to the Vulnerability Hub's common
 * shape (extension plateforme §4.6). Pure: no database, no network.
 */

export type VulnSource = "pr" | "repo_scan" | "infra" | "backup" | "web" | "cloud";

export interface VulnInput {
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  /** Stable place of the problem (file, port, container, package) — part of the dedup key. */
  location?: string | null;
  cveIds?: string[];
  cvss?: number | null;
  cwe?: string | null;
  owaspRef?: string | null;
  evidence?: string | null;
  remediation?: string | null;
  fixAvailable?: boolean | null;
  exposure?: "public" | "internal" | null;
  /** Pointer to the detailed proof in the module's own table. */
  sourceRef: Record<string, unknown>;
  /** A human verdict already recorded in the module (suppression, acceptance). */
  initialStatus?: "false_positive" | "accepted";
  /** Proof level computed by the module (code findings). */
  assurance?: Assurance;
  /** How the module established it (see vuln-assurance.ts). */
  proof?: ProofKind;
  /** A command or request lets anyone check it. */
  reproducible?: boolean;
  /** Rests only on a declared version. */
  versionOnly?: boolean;
  /** Reported by a second, independent engine. */
  corroborated?: boolean;
}

export function vulnFingerprint(p: {
  assetId: string;
  source: VulnSource;
  scopeKey: string;
  ruleId: string;
  location?: string | null | undefined;
  title: string;
}): string {
  return createHash("sha256")
    .update([p.assetId, p.source, p.scopeKey, p.ruleId, p.location ?? p.title].join("\u001f"))
    .digest("hex");
}

/** CWE and OWASP Top 10 2021 of the code rules shared by the TS and Rust engines. */
const CODE_REFS: Record<string, { cwe: string; owasp: string }> = {
  SQL_STRING_CONCAT: { cwe: "CWE-89", owasp: "A03" },
  DANGEROUS_EVAL: { cwe: "CWE-95", owasp: "A03" },
  CHILD_PROCESS_INJECTION: { cwe: "CWE-78", owasp: "A03" },
  XSS_INNERHTML: { cwe: "CWE-79", owasp: "A03" },
  WEAK_HASH: { cwe: "CWE-328", owasp: "A02" },
  TLS_VERIFICATION_DISABLED: { cwe: "CWE-295", owasp: "A02" },
  GHA_WRITE_ALL: { cwe: "CWE-250", owasp: "A05" },
  GHA_SECRET_ECHO: { cwe: "CWE-532", owasp: "A09" },
  GHA_UNPINNED_ACTION: { cwe: "CWE-829", owasp: "A08" },
  REMOTE_SCRIPT_PIPE: { cwe: "CWE-494", owasp: "A08" },
  COMPOSE_PRIVILEGED: { cwe: "CWE-250", owasp: "A05" },
  COMPOSE_DOCKER_SOCKET: { cwe: "CWE-250", owasp: "A05" },
  COMPOSE_DB_EXPOSED: { cwe: "CWE-668", owasp: "A05" },
  COMPOSE_HOST_NETWORK: { cwe: "CWE-668", owasp: "A05" },
  DOCKER_LATEST_TAG: { cwe: "CWE-1104", owasp: "A06" },
  VERCEL_CORS_WILDCARD: { cwe: "CWE-942", owasp: "A05" },
};

const TYPE_REFS: Partial<Record<FindingResult["type"], { cwe?: string; owasp: string }>> = {
  prompt_injection: { owasp: "LLM01" },
  auth: { cwe: "CWE-287", owasp: "A07" },
  config: { owasp: "A05" },
};

function slug(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_")
    .replace(/^_|_$/g, "")
    .slice(0, 60);
}

export interface CodeAnalysis {
  findings: FindingResult[];
  /** Dismissed by a team verdict (false positive or accepted risk). */
  suppressed?: FindingResult[];
  /** Covered by an approved exception. */
  excepted?: FindingResult[];
  secrets: SecretResult[];
  dependencies: DependencyResult[];
}

/** Team verdict per alert fingerprint (FindingFeedback.verdict). */
export type VerdictOf = (fingerprint: string | undefined) => string | undefined;

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

/** PR diff or repository snapshot → hub items. */
export function fromCodeAnalysis(
  analysis: CodeAnalysis,
  ref: Record<string, unknown>,
  verdictOf: VerdictOf = () => undefined,
): VulnInput[] {
  const items: VulnInput[] = [];

  const finding = (f: FindingResult, initialStatus?: "false_positive" | "accepted"): VulnInput => {
    const refs = (f.ruleId ? CODE_REFS[f.ruleId] : undefined) ?? TYPE_REFS[f.type];
    return {
      ruleId: f.ruleId ?? slug(f.title),
      title: f.title,
      severity: f.severity,
      category: f.type,
      // The file, not the line: a finding that moves with the code stays the same one.
      location: f.filePath ?? null,
      cwe: f.cwe ?? refs?.cwe ?? null,
      owaspRef: f.owasp ?? refs?.owasp ?? null,
      evidence: f.line != null ? `ligne ${f.line}` : null,
      remediation: f.remediation ?? null,
      sourceRef: {
        ...ref,
        findingFingerprint: f.fingerprint ?? null,
        filePath: f.filePath ?? null,
        line: f.line ?? null,
        ...(f.corroboratedBy?.length ? { corroboratedBy: f.corroboratedBy } : {}),
      },
      assurance: findingAssurance(f),
      ...(f.corroboratedBy?.length ? { corroborated: true } : {}),
      ...(initialStatus ? { initialStatus } : {}),
    };
  };
  for (const f of analysis.findings) items.push(finding(f));
  for (const f of analysis.suppressed ?? []) {
    items.push(finding(f, verdictOf(f.fingerprint) === "accepted_risk" ? "accepted" : "false_positive"));
  }
  // An approved exception is a controlled, accepted risk.
  for (const f of analysis.excepted ?? []) items.push(finding(f, "accepted"));

  for (const s of analysis.secrets) {
    items.push({
      ruleId: `SECRET_${slug(s.secretType)}`,
      title: `Secret exposé : ${s.secretType}`,
      severity: s.severity,
      category: "secret",
      location: s.location,
      cwe: "CWE-798",
      owaspRef: "A07",
      evidence: s.maskedPreview,
      remediation: "Révoquez le secret chez le fournisseur, remplacez-le, puis retirez-le du code et de l'historique.",
      sourceRef: { ...ref, location: s.location },
      assurance: secretAssurance(s),
    });
  }

  for (const d of analysis.dependencies) {
    if (d.riskLevel === "low") continue;
    // Advisories come from the OSV pass (advisories / cveIds) or the SCA
    // full-tree pass (vulnerabilities): merge both.
    const known = d.vulnerabilities ?? [];
    const advisories = [...new Set([...(d.advisories ?? []), ...known.map((v) => v.id)])];
    const cveIds = [...new Set([...(d.cveIds ?? []), ...known.map((v) => v.id).filter((id) => CVE_ID.test(id))])];
    const fixAvailable = d.fixAvailable ?? (known.length ? known.every((v) => !!v.fixedVersion) : undefined);
    const vulnerable = advisories.length > 0;
    items.push({
      ruleId: vulnerable ? "DEPENDENCY_VULNERABLE" : "DEPENDENCY_UNTRUSTED",
      title: vulnerable
        ? `Dépendance vulnérable : ${d.name}@${d.version}`
        : `Dépendance peu fiable : ${d.name}@${d.version}`,
      severity: d.riskLevel,
      category: "dependency",
      // Package, not version: an upgrade that is still vulnerable stays the same problem.
      location: `${d.ecosystem}:${d.name}`,
      cveIds,
      cwe: vulnerable ? "CWE-1395" : "CWE-1357",
      owaspRef: vulnerable ? "A06" : "A08",
      evidence: [`version ${d.version}`, advisories.length ? `avis ${advisories.slice(0, 5).join(", ")}` : null]
        .filter(Boolean)
        .join(" · "),
      remediation: vulnerable
        ? fixAvailable
          ? "Mettez à jour vers une version corrigée."
          : "Aucune version corrigée connue : remplacez la dépendance ou isolez son usage."
        : (d.reason ?? "Vérifiez la légitimité du paquet avant de l'utiliser."),
      fixAvailable: fixAvailable ?? null,
      sourceRef: { ...ref, ecosystem: d.ecosystem, name: d.name, version: d.version, trustScore: d.trustScore, fixedVersion: vulnerable ? fixVersionFor(known, d.ecosystem) : null },
      assurance: dependencyAssurance(d),
    });
  }
  return items;
}

/** Infra Shield findings of one server report → hub items. */
export function fromInfra(
  findings: (Pick<InfraFinding, "category" | "checkId" | "severity" | "title" | "detail" | "recommendation" | "evidence" | "exposure"> & { verifyCommand?: string | null | undefined })[],
  accepted: ReadonlySet<string>,
  ref: Record<string, unknown>,
): VulnInput[] {
  return findings
    .filter((f) => f.severity !== "info")
    .map((f) => ({
      ruleId: f.checkId,
      title: f.title,
      severity: f.severity,
      category: f.category === "secrets" ? "secret" : "infra",
      // Several findings share a checkId (one per port, per container): the title names the subject.
      location: f.title,
      owaspRef: f.category === "updates" ? "A06" : "A05",
      evidence: f.evidence ?? f.detail,
      remediation: f.recommendation,
      exposure: f.exposure ?? null,
      sourceRef: { ...ref, checkId: f.checkId, ...(f.verifyCommand ? { verifyCommand: f.verifyCommand } : {}) },
      // The agent read it on the host; with its own evidence it is observed.
      proof: f.evidence ? ("observed" as const) : ("indicated" as const),
      reproducible: !!f.verifyCommand,
      ...(accepted.has(f.checkId) ? { initialStatus: "accepted" as const } : {}),
    }));
}

/** Failed Backup Shield checks of one job → hub items. */
export function fromBackup(checks: BackupCheck[], ref: Record<string, unknown>): VulnInput[] {
  return checks
    .filter((c) => !c.ok && c.severity !== "info")
    .map((c) => ({
      ruleId: `backup.${c.id}`,
      title: c.label,
      severity: c.severity,
      category: "backup",
      location: c.id,
      evidence: c.detail,
      remediation: c.recommendation,
      sourceRef: { ...ref, checkId: c.id },
      proof: "observed" as const,
    }));
}
