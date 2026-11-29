import type { Severity } from "@codegate/shared";
import { isWorld, normProtocol, portRange, type CloudKind, type CloudProvider, type CloudResource, type SecurityAttributes, type WorldOpenRule } from "./cloud-posture.js";
import { bool, isRef, list, lit, type TfBlock, type TfResource, type TfValue } from "./terraform.js";

/**
 * IaC ↔ real drift (extension plateforme §3.4, phase D). The repository's
 * Terraform says what should exist; the read-only connector says what does.
 * Three answers, each explainable from one file line and one API fact:
 *  - missing: declared, absent from the account (never applied, or deleted by hand);
 *  - extra: present in the account, declared in no linked repository (click-ops);
 *  - changed: both exist but a security attribute differs (public access,
 *    encryption, versioning, ports open to the Internet).
 * Only literal values are compared: a name or a CIDR computed by Terraform is
 * reported as "unresolved", never guessed. Pure.
 */

export interface DeclaredResource {
  provider: CloudProvider;
  kind: CloudKind;
  /** Terraform address, e.g. aws_s3_bucket.logs. */
  address: string;
  file: string;
  line: number;
  /** Cloud-side name when written literally; null when computed. */
  name: string | null;
  /** Only what the file states for certain; absent = not managed by this code. */
  attributes: SecurityAttributes;
}

const KIND: Record<string, { provider: CloudProvider; kind: CloudKind; nameAttr: string | ((b: TfBlock) => TfValue | undefined) }> = {
  aws_s3_bucket: { provider: "aws", kind: "bucket", nameAttr: "bucket" },
  aws_db_instance: { provider: "aws", kind: "database", nameAttr: "identifier" },
  aws_instance: { provider: "aws", kind: "compute", nameAttr: (b) => tagName(b) },
  aws_security_group: { provider: "aws", kind: "firewall", nameAttr: "name" },
  aws_iam_user: { provider: "aws", kind: "iam_user", nameAttr: "name" },
  azurerm_storage_account: { provider: "azure", kind: "bucket", nameAttr: "name" },
  azurerm_mssql_server: { provider: "azure", kind: "database", nameAttr: "name" },
  azurerm_linux_virtual_machine: { provider: "azure", kind: "compute", nameAttr: "name" },
  azurerm_windows_virtual_machine: { provider: "azure", kind: "compute", nameAttr: "name" },
  azurerm_virtual_machine: { provider: "azure", kind: "compute", nameAttr: "name" },
  azurerm_network_security_group: { provider: "azure", kind: "firewall", nameAttr: "name" },
  google_storage_bucket: { provider: "gcp", kind: "bucket", nameAttr: "name" },
  google_sql_database_instance: { provider: "gcp", kind: "database", nameAttr: "name" },
  google_compute_instance: { provider: "gcp", kind: "compute", nameAttr: "name" },
  google_compute_firewall: { provider: "gcp", kind: "firewall", nameAttr: "name" },
};

export const DRIFT_TYPES = Object.keys(KIND);

function tagName(b: TfBlock): TfValue | undefined {
  const tags = b.attrs.tags;
  if (tags && typeof tags === "object" && !Array.isArray(tags) && !isRef(tags)) return (tags as Record<string, TfValue>).Name;
  return tags === undefined ? undefined : { ref: "tags" };
}

const first = (b: TfBlock, name: string): TfBlock | undefined => b.blocks[name]?.[0];

/** `aws_s3_bucket.logs.id` → `aws_s3_bucket.logs`. */
function targetAddress(v: TfValue | undefined): string | null {
  const text = isRef(v) ? v.ref : null;
  if (!text) return null;
  const m = /\b([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)\.(id|name|bucket|arn)\b/.exec(text);
  return m ? `${m[1]}.${m[2]}` : null;
}

/** Find the declared resource an auxiliary resource points at (by reference or literal name). */
function resolveTarget(byAddress: Map<string, DeclaredResource>, byName: Map<string, DeclaredResource>, v: TfValue | undefined): DeclaredResource | null {
  const addr = targetAddress(v);
  if (addr) return byAddress.get(addr) ?? null;
  const name = lit(v);
  return name ? (byName.get(name.toLowerCase()) ?? null) : null;
}

/** Ingress rules open to the world, or null when a source or port is computed. */
function worldRules(entries: { cidrs: TfValue | undefined; protocol: TfValue | undefined; from: TfValue | undefined; to: TfValue | undefined }[]): WorldOpenRule[] | null {
  const out: WorldOpenRule[] = [];
  for (const e of entries) {
    const cidrs = list(e.cidrs);
    if (e.cidrs !== undefined && cidrs === null) return null;
    if (!cidrs) continue;
    if (cidrs.some((c) => typeof c !== "string")) return null;
    if (!cidrs.some((c) => isWorld(c as string))) continue;
    const protocol = lit(e.protocol) ?? (e.protocol === undefined ? "all" : null);
    if (protocol === null) return null;
    const p = normProtocol(protocol);
    if (p === "all" && e.from === undefined) {
      out.push({ protocol: p, fromPort: 0, toPort: 65535 });
      continue;
    }
    const from = lit(e.from);
    const to = lit(e.to ?? e.from);
    if (from === null || to === null) return null;
    let range = { from: Number(from), to: Number(to) };
    // AWS: from_port = 0, to_port = 0 with protocol -1 means every port.
    if (p === "all" && range.from === 0 && range.to === 0) range = { from: 0, to: 65535 };
    out.push({ protocol: p, fromPort: range.from, toPort: range.to });
  }
  return out;
}

/** GCP and Azure express ports as lists of "22" / "8000-8080". */
function portListRules(protocol: string, ports: TfValue | undefined): WorldOpenRule[] | null {
  if (ports === undefined) return [{ protocol, fromPort: 0, toPort: 65535 }];
  const items = list(ports);
  if (!items) return null;
  const out: WorldOpenRule[] = [];
  for (const p of items) {
    if (typeof p !== "string" && typeof p !== "number") return null;
    const r = portRange(p);
    if (!r) return null;
    out.push({ protocol, fromPort: r.from, toPort: r.to });
  }
  return out;
}

function azureRule(rule: TfBlock): WorldOpenRule[] | null {
  const a = rule.attrs;
  if (lit(a.direction)?.toLowerCase() !== "inbound" || lit(a.access)?.toLowerCase() !== "allow") return [];
  const prefixes = a.source_address_prefixes !== undefined ? list(a.source_address_prefixes) : list(a.source_address_prefix);
  if (!prefixes || prefixes.some((p) => typeof p !== "string")) return null;
  if (!prefixes.some((p) => isWorld(p as string))) return [];
  const protocol = normProtocol(lit(a.protocol) ?? "*");
  const ports = a.destination_port_ranges !== undefined ? a.destination_port_ranges : a.destination_port_range;
  return portListRules(protocol, ports);
}

const appendRules = (d: DeclaredResource, rules: WorldOpenRule[] | null) => {
  if (d.attributes.worldOpen === null) return;
  d.attributes.worldOpen = rules === null ? null : [...(d.attributes.worldOpen ?? []), ...rules];
};

/** Turn parsed Terraform into the resources the connectors can check. */
export function declaredResources(resources: TfResource[]): DeclaredResource[] {
  const out: DeclaredResource[] = [];
  const byAddress = new Map<string, DeclaredResource>();
  const byName = new Map<string, DeclaredResource>();
  const blocks = new Map<string, TfResource>();

  for (const r of resources) {
    const spec = KIND[r.type];
    if (!spec) continue;
    const rawName = typeof spec.nameAttr === "string" ? r.attrs[spec.nameAttr] : spec.nameAttr(r);
    const d: DeclaredResource = { provider: spec.provider, kind: spec.kind, address: `${r.type}.${r.name}`, file: r.file, line: r.line, name: lit(rawName), attributes: {} };
    const a = d.attributes;
    switch (r.type) {
      case "aws_s3_bucket": {
        const acl = lit(r.attrs.acl);
        if (acl) a.public = /^public-read/.test(acl);
        const v = first(r, "versioning");
        if (v) a.versioning = bool(v.attrs.enabled);
        if (first(r, "server_side_encryption_configuration")) a.encrypted = true;
        break;
      }
      case "aws_db_instance":
        // Terraform applies the provider default when the attribute is absent.
        a.public = r.attrs.publicly_accessible === undefined ? false : bool(r.attrs.publicly_accessible);
        a.encrypted = r.attrs.storage_encrypted === undefined ? false : bool(r.attrs.storage_encrypted);
        break;
      case "aws_security_group":
        a.worldOpen = worldRules(
          (r.blocks.ingress ?? []).flatMap((i) => [
            { cidrs: i.attrs.cidr_blocks, protocol: i.attrs.protocol, from: i.attrs.from_port, to: i.attrs.to_port },
            { cidrs: i.attrs.ipv6_cidr_blocks, protocol: i.attrs.protocol, from: i.attrs.from_port, to: i.attrs.to_port },
          ]),
        );
        break;
      case "azurerm_storage_account": {
        const pub = r.attrs.allow_nested_items_to_be_public ?? r.attrs.allow_blob_public_access;
        if (pub !== undefined) a.public = bool(pub);
        const bp = first(r, "blob_properties");
        if (bp && bp.attrs.versioning_enabled !== undefined) a.versioning = bool(bp.attrs.versioning_enabled);
        break;
      }
      case "azurerm_mssql_server":
        a.public = r.attrs.public_network_access_enabled === undefined ? true : bool(r.attrs.public_network_access_enabled);
        break;
      case "azurerm_network_security_group": {
        let rules: WorldOpenRule[] | null = [];
        for (const sr of r.blocks.security_rule ?? []) {
          const one = azureRule(sr);
          rules = one === null || rules === null ? null : [...rules, ...one];
        }
        a.worldOpen = rules;
        break;
      }
      case "google_storage_bucket": {
        const pap = lit(r.attrs.public_access_prevention);
        if (pap === "enforced") a.public = false;
        const v = first(r, "versioning");
        if (v) a.versioning = bool(v.attrs.enabled);
        break;
      }
      case "google_sql_database_instance": {
        const ip = first(first(r, "settings") ?? { attrs: {}, blocks: {} }, "ip_configuration");
        if (ip) {
          const ipv4 = ip.attrs.ipv4_enabled === undefined ? true : bool(ip.attrs.ipv4_enabled);
          const nets = ip.blocks.authorized_networks ?? [];
          const values = nets.map((n) => n.attrs.value);
          if (ipv4 === null || values.some((v) => typeof v !== "string")) a.public = null;
          else a.public = ipv4 && values.some((v) => isWorld(v as string));
        }
        break;
      }
      case "google_compute_firewall": {
        const dir = lit(r.attrs.direction) ?? "INGRESS";
        if (dir.toUpperCase() !== "INGRESS" || bool(r.attrs.disabled) === true) {
          a.worldOpen = [];
          break;
        }
        const ranges = list(r.attrs.source_ranges);
        if (r.attrs.source_ranges !== undefined && (!ranges || ranges.some((c) => typeof c !== "string"))) {
          a.worldOpen = null;
          break;
        }
        if (!ranges?.some((c) => isWorld(c as string))) {
          a.worldOpen = [];
          break;
        }
        let rules: WorldOpenRule[] | null = [];
        for (const allow of r.blocks.allow ?? []) {
          const proto = lit(allow.attrs.protocol);
          const one = proto === null ? null : portListRules(normProtocol(proto), allow.attrs.ports);
          rules = one === null || rules === null ? null : [...rules, ...one];
        }
        a.worldOpen = rules;
        break;
      }
    }
    out.push(d);
    byAddress.set(d.address, d);
    if (d.name) byName.set(d.name.toLowerCase(), d);
    blocks.set(d.address, r);
  }

  // Auxiliary resources that complete a declared one.
  for (const r of resources) {
    switch (r.type) {
      case "aws_s3_bucket_public_access_block": {
        const t = resolveTarget(byAddress, byName, r.attrs.bucket);
        if (!t) break;
        const flags = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"].map((k) => bool(r.attrs[k]));
        if (flags.every((f) => f === true)) t.attributes.public = false;
        else if (flags.some((f) => f === null)) t.attributes.public = t.attributes.public ?? null;
        break;
      }
      case "aws_s3_bucket_versioning": {
        const t = resolveTarget(byAddress, byName, r.attrs.bucket);
        const status = lit(first(r, "versioning_configuration")?.attrs.status);
        if (t) t.attributes.versioning = status === null ? null : status === "Enabled";
        break;
      }
      case "aws_s3_bucket_server_side_encryption_configuration": {
        const t = resolveTarget(byAddress, byName, r.attrs.bucket);
        if (t) t.attributes.encrypted = true;
        break;
      }
      case "aws_s3_bucket_acl": {
        const t = resolveTarget(byAddress, byName, r.attrs.bucket);
        const acl = lit(r.attrs.acl);
        if (t && acl && /^public-read/.test(acl)) t.attributes.public = true;
        break;
      }
      case "aws_security_group_rule": {
        if (lit(r.attrs.type) !== "ingress") break;
        const t = resolveTarget(byAddress, byName, r.attrs.security_group_id);
        if (!t) break;
        appendRules(t, worldRules([
          { cidrs: r.attrs.cidr_blocks, protocol: r.attrs.protocol, from: r.attrs.from_port, to: r.attrs.to_port },
          { cidrs: r.attrs.ipv6_cidr_blocks, protocol: r.attrs.protocol, from: r.attrs.from_port, to: r.attrs.to_port },
        ]));
        break;
      }
      case "aws_vpc_security_group_ingress_rule": {
        const t = resolveTarget(byAddress, byName, r.attrs.security_group_id);
        if (!t) break;
        const cidr = r.attrs.cidr_ipv4 ?? r.attrs.cidr_ipv6;
        appendRules(t, worldRules([{ cidrs: cidr, protocol: r.attrs.ip_protocol, from: r.attrs.from_port, to: r.attrs.to_port }]));
        break;
      }
      case "azurerm_network_security_rule": {
        const t = resolveTarget(byAddress, byName, r.attrs.network_security_group_name);
        if (t) appendRules(t, azureRule(r));
        break;
      }
    }
  }
  return out;
}

// ─── Comparison ───────────────────────────────────────────────────────────

export type DriftField = "public" | "encrypted" | "versioning" | "worldOpen";

export interface DriftChange {
  field: DriftField;
  declared: unknown;
  actual: unknown;
  /** high: reality is less safe than the code; low: reality is stricter (the next apply undoes it). */
  severity: Severity;
  message: string;
}

export interface DriftReport {
  matched: number;
  missing: DeclaredResource[];
  changed: { address: string; file: string; line: number; uid: string; name: string; kind: CloudKind; changes: DriftChange[] }[];
  unresolved: DeclaredResource[];
}

const LABEL: Record<Exclude<DriftField, "worldOpen">, { on: string; off: string; worseWhen: boolean }> = {
  public: { on: "public", off: "privé", worseWhen: true },
  encrypted: { on: "chiffré", off: "non chiffré", worseWhen: false },
  versioning: { on: "versionné", off: "non versionné", worseWhen: false },
};

const ruleKey = (r: WorldOpenRule) => `${r.protocol}/${r.fromPort === r.toPort ? r.fromPort : `${r.fromPort}-${r.toPort}`}`;

export const joinKey = (provider: string, kind: string, name: string) => `${provider}:${kind}:${name.toLowerCase()}`;

export function compareAttributes(declared: SecurityAttributes, actual: SecurityAttributes): DriftChange[] {
  const out: DriftChange[] = [];
  for (const field of ["public", "encrypted", "versioning"] as const) {
    const d = declared[field];
    const r = actual[field];
    if (d == null || r == null || d === r) continue;
    const l = LABEL[field];
    const worse = r === l.worseWhen;
    out.push({
      field,
      declared: d,
      actual: r,
      severity: worse ? "high" : "low",
      message: worse
        ? `Le code le déclare ${d ? l.on : l.off}, le compte le montre ${r ? l.on : l.off} : modifié hors Terraform, moins sûr que prévu.`
        : `Le code le déclare ${d ? l.on : l.off}, le compte le montre ${r ? l.on : l.off} : plus strict que le code, le prochain apply le défera.`,
    });
  }
  if (declared.worldOpen != null && actual.worldOpen != null) {
    const d = new Set(declared.worldOpen.map(ruleKey));
    const r = new Set(actual.worldOpen.map(ruleKey));
    const opened = [...r].filter((k) => !d.has(k)).sort();
    const closed = [...d].filter((k) => !r.has(k)).sort();
    if (opened.length) {
      out.push({ field: "worldOpen", declared: [...d].sort(), actual: [...r].sort(), severity: "high", message: `Ouvert à Internet dans le compte mais pas dans le code : ${opened.join(", ")}.` });
    }
    if (closed.length) {
      out.push({ field: "worldOpen", declared: [...d].sort(), actual: [...r].sort(), severity: "low", message: `Ouvert à Internet dans le code mais fermé dans le compte : ${closed.join(", ")} (le prochain apply le rouvrira).` });
    }
  }
  return out;
}

/** Drift of one repository's declarations against one account's inventory. */
export function computeDrift(declared: DeclaredResource[], inventory: CloudResource[], provider: CloudProvider): DriftReport {
  const actual = new Map<string, CloudResource>();
  for (const r of inventory) actual.set(joinKey(r.provider, r.kind, r.name), r);
  const report: DriftReport = { matched: 0, missing: [], changed: [], unresolved: [] };
  for (const d of declared) {
    if (d.provider !== provider) continue;
    if (!d.name) {
      report.unresolved.push(d);
      continue;
    }
    const r = actual.get(joinKey(d.provider, d.kind, d.name));
    if (!r) {
      report.missing.push(d);
      continue;
    }
    report.matched++;
    const changes = compareAttributes(d.attributes, r.attributes);
    if (changes.length) report.changed.push({ address: d.address, file: d.file, line: d.line, uid: r.uid, name: r.name, kind: r.kind, changes });
  }
  return report;
}

/** Account resources no linked repository declares (by name, same kind). */
export function extraResources(declared: DeclaredResource[], inventory: CloudResource[]): CloudResource[] {
  const known = new Set(declared.filter((d) => d.name).map((d) => joinKey(d.provider, d.kind, d.name!)));
  return inventory.filter((r) => !known.has(joinKey(r.provider, r.kind, r.name)));
}
