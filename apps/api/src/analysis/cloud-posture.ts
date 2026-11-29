import type { Severity } from "@codegate/shared";
import type { VulnInput } from "./vuln-sources.js";

/**
 * Cloud posture from a direct, read-only connector (extension plateforme
 * §4.5, phase C). The AWS / Azure / GCP collectors reduce what the provider
 * reports to one provider-neutral shape holding only security-relevant facts;
 * the checks below turn those facts into findings. Pure and deterministic:
 * the same inventory always yields the same findings, each with the fact that
 * triggered it. Rule ids follow the Prowler families (cloud.<family>.<check>)
 * so the compliance mapping treats both sources alike.
 */

export type CloudProvider = "aws" | "azure" | "gcp";
export type CloudKind = "compute" | "bucket" | "database" | "firewall" | "iam_user";

/** One ingress rule open to the whole Internet (0.0.0.0/0, ::/0, "*", "Internet"). */
export interface WorldOpenRule {
  protocol: string;
  fromPort: number;
  toPort: number;
}

export interface AccessKeyFact {
  /** Last four characters only: the key id is not a secret, but nothing more is needed. */
  suffix: string;
  ageDays: number;
  active: boolean;
}

/**
 * Security attributes. `null` = the provider did not say (or the call was not
 * allowed): unknown is never read as safe nor as unsafe.
 */
export interface SecurityAttributes {
  public?: boolean | null;
  encrypted?: boolean | null;
  versioning?: boolean | null;
  worldOpen?: WorldOpenRule[] | null;
  mfa?: boolean | null;
  consoleAccess?: boolean | null;
  accessKeys?: AccessKeyFact[] | null;
}

export interface CloudResource {
  provider: CloudProvider;
  kind: CloudKind;
  /** ARN, Azure resource id or GCP resource name: stable and unique in the account. */
  uid: string;
  /** Name as written in IaC (bucket name, SG name, tag Name…): the drift join key. */
  name: string;
  region: string | null;
  /** Provider type, e.g. AwsS3Bucket, Microsoft.Storage/storageAccounts. */
  resourceType: string;
  attributes: SecurityAttributes;
}

export interface CloudInventory {
  provider: CloudProvider;
  accountId: string;
  resources: CloudResource[];
  /** Cut short by a cap or the call budget: findings are added, none closed. */
  partial: boolean;
  /** Calls that failed (permission denied, region disabled…), summarised. */
  warnings: string[];
  calls: number;
}

/** Same list as the IaC rules: never open to the whole Internet. */
export const ADMIN_PORTS = new Map<number, string>([
  [22, "SSH"],
  [3389, "RDP"],
  [5432, "PostgreSQL"],
  [3306, "MySQL"],
  [1433, "SQL Server"],
  [6379, "Redis"],
  [27017, "MongoDB"],
  [9200, "Elasticsearch"],
  [2375, "Docker API"],
  [2376, "Docker API"],
  [6443, "API Kubernetes"],
  [10250, "kubelet"],
  [5601, "Kibana"],
  [11211, "Memcached"],
]);

/** Ports that are normally public behind a load balancer. */
const WEB_PORTS = new Set([80, 443]);

export const ACCESS_KEY_MAX_DAYS = 90;
const ACCESS_KEY_STALE_DAYS = 365;

export const WORLD = new Set(["0.0.0.0/0", "::/0", "*", "internet", "any"]);
export const isWorld = (cidr: string | null | undefined) => !!cidr && WORLD.has(cidr.trim().toLowerCase());

function adminPortsIn(rule: WorldOpenRule): string[] {
  const out: string[] = [];
  for (const [port, label] of ADMIN_PORTS) if (port >= rule.fromPort && port <= rule.toPort) out.push(`${label} (${port})`);
  return out;
}

const fmtRule = (r: WorldOpenRule) => `${r.protocol}/${r.fromPort === r.toPort ? r.fromPort : `${r.fromPort}-${r.toPort}`}`;

interface Check {
  ruleId: string;
  severity: Severity;
  title: string;
  remediation: string;
  exposure?: "public" | null;
  location: string;
  evidence: string;
}

function checksFor(r: CloudResource): Check[] {
  const a = r.attributes;
  const out: Check[] = [];
  switch (r.kind) {
    case "bucket":
      if (a.public === true) {
        out.push({
          ruleId: "cloud.storage.bucket_public",
          severity: "high",
          title: "Stockage objet accessible publiquement",
          remediation: "Activez le blocage d'accès public (S3 Block Public Access, allowBlobPublicAccess=false, publicAccessPrevention=enforced) et servez les fichiers publics par un CDN.",
          exposure: "public",
          location: "public",
          evidence: "Le fournisseur indique un accès public (ACL, politique ou paramètre du compte de stockage).",
        });
      }
      if (a.encrypted === false) {
        out.push({ ruleId: "cloud.encryption.bucket_unencrypted", severity: "medium", title: "Stockage objet sans chiffrement par défaut", remediation: "Activez le chiffrement par défaut (SSE-S3 ou SSE-KMS).", location: "encryption", evidence: "Aucune configuration de chiffrement par défaut." });
      }
      if (a.versioning === false) {
        out.push({ ruleId: "cloud.config.bucket_versioning_disabled", severity: "low", title: "Versionnement du stockage désactivé", remediation: "Activez le versionnement pour pouvoir restaurer un objet supprimé ou chiffré par un rançongiciel.", location: "versioning", evidence: "Versionnement désactivé ou jamais activé." });
      }
      break;
    case "database":
      if (a.public === true) {
        out.push({ ruleId: "cloud.network.database_public", severity: "high", title: "Base de données joignable depuis Internet", remediation: "Désactivez l'accès public et passez par un réseau privé (VPC, Private Endpoint, IP privée).", exposure: "public", location: "public", evidence: "Accès public activé sur l'instance." });
      }
      if (a.encrypted === false) {
        out.push({ ruleId: "cloud.encryption.database_unencrypted", severity: "medium", title: "Base de données non chiffrée au repos", remediation: "Recréez l'instance avec le chiffrement du stockage activé (restauration d'un instantané chiffré).", location: "encryption", evidence: "Chiffrement du stockage désactivé." });
      }
      break;
    case "firewall":
      for (const rule of a.worldOpen ?? []) {
        const admin = rule.protocol === "udp" ? [] : adminPortsIn(rule);
        const all = rule.fromPort <= 0 && rule.toPort >= 65535;
        if (admin.length || all) {
          out.push({
            ruleId: "cloud.network.admin_port_open",
            severity: "critical",
            title: "Port d'administration ouvert à tout Internet",
            remediation: "Limitez la source à vos adresses (VPN, bastion) ou utilisez un accès sans port public (SSM, Bastion, IAP).",
            exposure: "public",
            location: fmtRule(rule),
            evidence: all ? `Tous les ports ouverts à 0.0.0.0/0 (${fmtRule(rule)}).` : `${admin.join(", ")} ouvert(s) à 0.0.0.0/0 (${fmtRule(rule)}).`,
          });
        } else if (!(rule.fromPort === rule.toPort && WEB_PORTS.has(rule.fromPort))) {
          out.push({ ruleId: "cloud.network.ingress_open", severity: "medium", title: "Règle d'entrée ouverte à tout Internet", remediation: "Vérifiez que ce port doit être public ; sinon restreignez la source.", exposure: "public", location: fmtRule(rule), evidence: `${fmtRule(rule)} ouvert à 0.0.0.0/0.` });
        }
      }
      break;
    case "iam_user":
      if (a.consoleAccess === true && a.mfa === false) {
        out.push({ ruleId: "cloud.mfa.user_without_mfa", severity: "high", title: "Utilisateur IAM avec console sans MFA", remediation: "Imposez un appareil MFA, ou supprimez le mot de passe console si l'utilisateur n'en a pas besoin.", location: "mfa", evidence: "Mot de passe console actif, aucun appareil MFA." });
      }
      for (const k of a.accessKeys ?? []) {
        if (!k.active || k.ageDays <= ACCESS_KEY_MAX_DAYS) continue;
        out.push({
          ruleId: "cloud.iam.access_key_old",
          severity: k.ageDays > ACCESS_KEY_STALE_DAYS ? "high" : "medium",
          title: `Clé d'accès active de plus de ${ACCESS_KEY_MAX_DAYS} jours`,
          remediation: "Faites tourner la clé (créez-en une nouvelle, basculez, désactivez l'ancienne) ou remplacez-la par un rôle.",
          location: `key:…${k.suffix}`,
          evidence: `Clé …${k.suffix} active depuis ${k.ageDays} jours.`,
        });
      }
      break;
    case "compute":
      break;
  }
  return out;
}

/** Findings of one resource, in the Vulnerability Hub shape (same as the Prowler import). */
export function evaluateResource(r: CloudResource, accountId: string): VulnInput[] {
  return checksFor(r).map((c) => ({
    ruleId: c.ruleId,
    title: c.title,
    severity: c.severity,
    category: "cloud",
    location: c.location,
    evidence: [r.region, r.resourceType, c.evidence].filter(Boolean).join(" · ").slice(0, 2000),
    remediation: c.remediation,
    exposure: c.exposure ?? null,
    sourceRef: { provider: r.provider, account: accountId, resource: r.uid, check: c.ruleId, via: "connector" },
    // Read from the provider's own API.
    proof: "observed" as const,
  }));
}

export function evaluateInventory(inv: CloudInventory): Map<string, VulnInput[]> {
  const out = new Map<string, VulnInput[]>();
  for (const r of inv.resources) out.set(r.uid, evaluateResource(r, inv.accountId));
  return out;
}

/** Merge adjacent / duplicate world-open rules so the evidence stays readable. */
export function normalizeRules(rules: WorldOpenRule[]): WorldOpenRule[] {
  const key = (r: WorldOpenRule) => `${r.protocol}:${r.fromPort}:${r.toPort}`;
  const seen = new Map<string, WorldOpenRule>();
  for (const r of rules) seen.set(key(r), r);
  return [...seen.values()].sort((a, b) => a.fromPort - b.fromPort || a.protocol.localeCompare(b.protocol));
}

/** Parse "22", "8000-8080", "*" into a port range. */
export function portRange(spec: string | number | null | undefined): { from: number; to: number } | null {
  if (spec == null) return { from: 0, to: 65535 };
  const s = String(spec).trim();
  if (s === "" || s === "*") return { from: 0, to: 65535 };
  const m = /^(\d+)(?:-(\d+))?$/.exec(s);
  if (!m) return null;
  const from = Number(m[1]);
  const to = m[2] ? Number(m[2]) : from;
  return from <= to && to <= 65535 ? { from, to } : null;
}

export function normProtocol(p: string | number | null | undefined): string {
  const s = String(p ?? "all").toLowerCase();
  if (s === "-1" || s === "*" || s === "all") return "all";
  if (s === "6") return "tcp";
  if (s === "17") return "udp";
  return s;
}
