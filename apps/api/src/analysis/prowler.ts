import type { Severity } from "@codegate/shared";

/**
 * Prowler report reader (extension plateforme §4.5, phase C). The
 * organization runs Prowler (AWS, Azure, GCP, Kubernetes) with its own
 * read-only credentials and sends CodeGate the JSON report: no cloud
 * credential ever leaves its environment. Accepts the OCSF output
 * (`--output-formats json-ocsf`, Prowler ≥ 4) and the classic JSON output
 * (Prowler 3). Pure.
 */

export class ProwlerFormatError extends Error {}

export interface CloudFinding {
  checkId: string;
  /** cloud.<family>.<checkId> — family drives the compliance mapping. */
  ruleId: string;
  status: "FAIL" | "PASS" | "MANUAL";
  severity: Severity;
  title: string;
  description: string | null;
  remediation: string | null;
  resourceUid: string;
  resourceType: string | null;
  region: string | null;
  exposure: "public" | null;
}

export interface CloudReport {
  provider: string;
  accountUid: string;
  accountName: string | null;
  findings: CloudFinding[];
  passed: number;
}

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown, max = 500): string | null => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : typeof v === "number" ? String(v) : null);

const SEVERITY: Record<string, Severity> = { critical: "critical", high: "high", medium: "medium", low: "low", informational: "info", info: "info" };

export function familyOf(checkId: string): string {
  const c = checkId.toLowerCase();
  if (/mfa|multi_factor|2fa/.test(c)) return "mfa";
  if (/(s3|bucket|storage|blob|gcs)/.test(c) && /(public|acl|policy|access)/.test(c)) return "storage";
  if (/encrypt|kms|cmk|_ssl|tls|https|cipher/.test(c)) return "encryption";
  if (/securitygroup|security_group|network|vpc|nacl|ingress|egress|firewall|_port|0_0_0_0|internet/.test(c)) return "network";
  if (/iam|policy|role|root|access_key|password|privilege|admin|service_account|user/.test(c)) return "iam";
  if (/public|shared|anonymous/.test(c)) return "access";
  return "config";
}

function finding(raw: Json, ocsf: boolean): CloudFinding | null {
  const status = String(ocsf ? raw.status_code : (raw.Status ?? raw.status)).toUpperCase();
  if (status !== "FAIL" && status !== "PASS" && status !== "MANUAL") return null;
  const meta = obj(raw.metadata);
  const info = obj(raw.finding_info);
  const res = Array.isArray(raw.resources) ? obj(raw.resources[0]) : {};
  const checkId = (ocsf ? str(meta.event_code, 200) : str(raw.CheckID, 200)) ?? str(info.uid, 200);
  if (!checkId) return null;
  const resourceUid = (ocsf ? str(res.uid, 500) ?? str(res.name, 500) : str(raw.ResourceArn, 500) ?? str(raw.ResourceId, 500)) ?? "account";
  const title = (ocsf ? str(info.title) : str(raw.CheckTitle)) ?? checkId;
  const remediation = ocsf
    ? str(obj(raw.remediation).desc, 1000)
    : str(obj(obj(raw.Remediation).Recommendation).Text, 1000);
  const sevText = String((ocsf ? raw.severity : raw.Severity) ?? "").toLowerCase();
  return {
    checkId,
    ruleId: `cloud.${familyOf(checkId)}.${checkId}`.slice(0, 250),
    status,
    severity: SEVERITY[sevText] ?? "medium",
    title,
    description: ocsf ? str(info.desc, 1000) : str(raw.Description, 1000),
    remediation,
    resourceUid,
    resourceType: ocsf ? str(res.type, 120) : str(raw.ResourceType, 120),
    region: ocsf ? str(res.region, 60) : str(raw.Region, 60),
    exposure: /public|internet|0_0_0_0|anonymous|world/i.test(checkId) ? "public" : null,
  };
}

export function parseProwler(text: string): CloudReport {
  if (text.length > 20_000_000) throw new ProwlerFormatError("report_too_large");
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new ProwlerFormatError("invalid_json");
  }
  const list = Array.isArray(doc) ? doc : Array.isArray(obj(doc).findings) ? (obj(doc).findings as unknown[]) : null;
  if (!list?.length) throw new ProwlerFormatError("no_findings");
  const first = obj(list[0]);
  const ocsf = "status_code" in first || "finding_info" in first;
  if (!ocsf && !("CheckID" in first)) throw new ProwlerFormatError("not_prowler");

  const cloud = obj(first.cloud);
  const account = obj(cloud.account);
  const provider = (ocsf ? str(cloud.provider, 40) : str(first.Provider, 40))?.toLowerCase() ?? "cloud";
  const accountUid = (ocsf ? str(account.uid, 120) : str(first.AccountId, 120)) ?? "unknown";
  const accountName = ocsf ? str(account.name, 200) : null;

  const findings: CloudFinding[] = [];
  let passed = 0;
  for (const item of list.slice(0, 50_000)) {
    const f = finding(obj(item), ocsf);
    if (!f) continue;
    if (f.status === "PASS") passed++;
    else if (f.status === "FAIL") findings.push(f);
  }
  return { provider, accountUid, accountName, findings, passed };
}
