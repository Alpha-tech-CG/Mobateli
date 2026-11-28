import { prisma } from "@codegate/db";

/**
 * Exploitation signals for CVEs (extension plateforme §4.6): FIRST EPSS
 * (probability of exploitation in the next 30 days) and the CISA Known
 * Exploited Vulnerabilities catalogue. Both are public feeds; only CVE ids are
 * sent, never anything about the organization. Best effort: when a feed is
 * unreachable the previous values stay and priorities simply ignore it.
 */

const EPSS_URL = "https://api.first.org/data/v1/epss";
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_BATCH = 100;
const CVE = /^CVE-\d{4}-\d{4,}$/;

async function getJson<T>(fetchImpl: typeof fetch, url: string, timeoutMs: number): Promise<T | null> {
  try {
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs), headers: { accept: "application/json" } });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

export async function fetchEpss(
  cveIds: string[],
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 8000,
): Promise<Map<string, number>> {
  const scores = new Map<string, number>();
  const ids = [...new Set(cveIds.filter((id) => CVE.test(id)))];
  for (let i = 0; i < ids.length; i += EPSS_BATCH) {
    const batch = ids.slice(i, i + EPSS_BATCH);
    const body = await getJson<{ data?: { cve: string; epss: string }[] }>(
      fetchImpl,
      `${EPSS_URL}?cve=${batch.join(",")}`,
      timeoutMs,
    );
    for (const row of body?.data ?? []) {
      const value = Number(row.epss);
      if (Number.isFinite(value)) scores.set(row.cve, value);
    }
  }
  return scores;
}

/** The KEV catalogue as a set of CVE ids, or null if it could not be fetched. */
export async function fetchKev(fetchImpl: typeof fetch = fetch, timeoutMs = 20_000): Promise<Set<string> | null> {
  const body = await getJson<{ vulnerabilities?: { cveID: string }[] }>(fetchImpl, KEV_URL, timeoutMs);
  if (!body?.vulnerabilities) return null;
  return new Set(body.vulnerabilities.map((v) => v.cveID));
}

export interface CveSignal {
  epss: number | null;
  inKev: boolean;
}

/** Stored signals for the given CVEs (no network). */
export async function storedSignals(cveIds: string[]): Promise<Map<string, CveSignal>> {
  const out = new Map<string, CveSignal>();
  if (!cveIds.length) return out;
  const rows = await prisma.cveIntel.findMany({ where: { cveId: { in: [...new Set(cveIds)] } } });
  for (const r of rows) out.set(r.cveId, { epss: r.epss == null ? null : Number(r.epss), inKev: r.inKev });
  return out;
}

/** Worst signal across the CVEs of one vulnerability. */
export function combineSignals(cveIds: string[], signals: Map<string, CveSignal>): CveSignal {
  let epss: number | null = null;
  let inKev = false;
  for (const id of cveIds) {
    const s = signals.get(id);
    if (!s) continue;
    if (s.epss != null) epss = Math.max(epss ?? 0, s.epss);
    inKev ||= s.inKev;
  }
  return { epss, inKev };
}

/**
 * Fetch and store EPSS (and KEV when `withKev`) for the given CVEs. Returns
 * the CVEs whose stored values changed.
 */
export async function refreshCveIntel(
  cveIds: string[],
  opts: { withKev?: boolean; fetchImpl?: typeof fetch; timeoutMs?: number } = {},
): Promise<string[]> {
  const ids = [...new Set(cveIds.filter((id) => CVE.test(id)))];
  if (!ids.length) return [];
  const fetchImpl = opts.fetchImpl ?? fetch;
  const [epss, kev, before] = await Promise.all([
    fetchEpss(ids, fetchImpl, opts.timeoutMs),
    opts.withKev ? fetchKev(fetchImpl) : Promise.resolve(null),
    storedSignals(ids),
  ]);

  const changed: string[] = [];
  for (const id of ids) {
    const prev = before.get(id);
    const nextEpss = epss.get(id) ?? prev?.epss ?? null;
    const nextKev = kev ? kev.has(id) : (prev?.inKev ?? false);
    if (prev && prev.epss === nextEpss && prev.inKev === nextKev) continue;
    await prisma.cveIntel.upsert({
      where: { cveId: id },
      create: { cveId: id, epss: nextEpss, inKev: nextKev },
      update: { epss: nextEpss, inKev: nextKev },
    });
    changed.push(id);
  }
  return changed;
}
