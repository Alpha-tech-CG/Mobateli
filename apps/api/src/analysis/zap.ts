import type { Severity } from "@codegate/shared";
import type { WebFinding } from "./web.js";

/**
 * OWASP ZAP report import (extension plateforme §4.3 phase D). ZAP runs on
 * the customer's side (baseline, full or API scan); CodeGate reads its JSON
 * report ("traditional-json" / `-J report.json`) and keeps only the alerts
 * of sites that match the verified target's origin. Pure.
 */

export class ZapFormatError extends Error {}

export interface ZapAlert extends WebFinding {
  pluginId: string;
  confidence: "low" | "medium" | "high" | "confirmed";
  instances: { uri: string; method: string; param: string | null }[];
  count: number;
}

export interface ZapReport {
  version: string | null;
  /** Origins found in the report. */
  sites: string[];
  /** Alerts of the matching site(s) only. */
  alerts: ZapAlert[];
  /** Alerts ignored (other origin, informational, marked false positive). */
  ignored: number;
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");

const RISK: Record<string, Severity> = { "3": "high", "2": "medium", "1": "low", "0": "info" };
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const CONFIDENCE: Record<string, ZapAlert["confidence"] | null> = { "0": null, "1": "low", "2": "medium", "3": "high", "4": "confirmed" };

/** ZAP descriptions are HTML paragraphs: keep plain text, bounded. */
export function plain(html: string, max = 1500): string {
  return html
    .replace(/<\/p>\s*<p>/gi, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .trim()
    .slice(0, max);
}

function originOf(name: string): string | null {
  try {
    return new URL(name).origin;
  } catch {
    return null;
  }
}

export function parseZap(text: string, targetOrigin: string): ZapReport {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new ZapFormatError("invalid_json");
  }
  if (!isObj(doc) || !Array.isArray(doc.site)) throw new ZapFormatError("not_zap_report");
  const wanted = new URL(targetOrigin).origin;
  const sites: string[] = [];
  const alerts: ZapAlert[] = [];
  let ignored = 0;
  const byKey = new Map<string, ZapAlert>();

  for (const site of doc.site) {
    if (!isObj(site)) continue;
    const origin = originOf(str(site["@name"]));
    if (origin) sites.push(origin);
    const list = Array.isArray(site.alerts) ? site.alerts : [];
    if (origin !== wanted) {
      ignored += list.length;
      continue;
    }
    for (const a of list) {
      if (!isObj(a)) continue;
      const severity = RISK[str(a.riskcode)];
      const confidence = CONFIDENCE[str(a.confidence)];
      // Informational alerts and those a reviewer marked as false positive in ZAP.
      if (!severity || severity === "info" || !confidence) {
        ignored++;
        continue;
      }
      const pluginId = str(a.pluginid) || str(a.alertRef) || "unknown";
      const name = plain(str(a.alert) || str(a.name), 200) || `Alerte ZAP ${pluginId}`;
      const instances = (Array.isArray(a.instances) ? a.instances : [])
        .filter(isObj)
        .slice(0, 50)
        .map((i) => ({ uri: str(i.uri).slice(0, 500), method: str(i.method) || "GET", param: str(i.param) || null }));
      const first = instances[0];
      const cwe = Number(str(a.cweid));
      const alert: ZapAlert = {
        checkId: `ZAP_${pluginId.replace(/[^\w-]/g, "")}`,
        category: "dast",
        severity,
        title: name,
        detail: plain(str(a.desc)) || name,
        recommendation: plain(str(a.solution)) || "Voir la documentation ZAP de cette alerte.",
        evidence: first ? `${first.method} ${first.uri}${first.param ? ` (paramètre ${first.param})` : ""} — ${instances.length} occurrence(s), confiance ${confidence}` : `confiance ${confidence}`,
        // One hub entry per alert type and per path.
        subject: first ? safePath(first.uri) : name,
        ...(cwe > 0 ? { cwe: `CWE-${cwe}` } : {}),
        pluginId,
        confidence,
        instances,
        count: Number(str(a.count)) || instances.length,
      };
      // Same alert type on the same path (several parameters): one entry.
      const key = `${alert.checkId} ${alert.subject}`;
      const prev = byKey.get(key);
      if (prev) {
        prev.count += alert.count;
        prev.instances = [...prev.instances, ...alert.instances].slice(0, 50);
        if (RANK[alert.severity] > RANK[prev.severity]) prev.severity = alert.severity;
        continue;
      }
      byKey.set(key, alert);
      alerts.push(alert);
    }
  }
  if (!sites.length) throw new ZapFormatError("no_site");
  return { version: str(doc["@version"]) || null, sites: [...new Set(sites)], alerts, ignored };
}

function safePath(uri: string): string {
  try {
    return new URL(uri).pathname.slice(0, 300) || "/";
  } catch {
    return uri.slice(0, 300);
  }
}
