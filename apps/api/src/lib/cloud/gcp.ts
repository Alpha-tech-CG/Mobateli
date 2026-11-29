import { FirewallsClient, InstancesClient } from "@google-cloud/compute";
import { Storage } from "@google-cloud/storage";
import { GoogleAuth } from "google-auth-library";
import { isWorld, normProtocol, normalizeRules, portRange, type CloudInventory, type CloudResource, type WorldOpenRule } from "../../analysis/cloud-posture.js";
import type { CallBudget } from "./budget.js";

/**
 * GCP connector: a service account key (JSON) for an account holding the
 * basic Viewer role on the project. Compute and Storage clients are created
 * with the `cloud-platform.read-only` OAuth scope, so their tokens cannot
 * write whatever the role. The key is stored encrypted and its private part
 * is never returned by the API.
 */

const READ_ONLY_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only";
// Cloud SQL Admin does not accept the read-only scope; the Viewer role is the guard there.
const SQL_SCOPE = "https://www.googleapis.com/auth/cloud-platform";

export interface GcpInstance {
  id?: unknown;
  name?: string | null;
  zone?: string | null;
  selfLink?: string | null;
  status?: string | null;
  networkInterfaces?: { accessConfigs?: { natIP?: string | null }[] | null }[] | null;
}
export interface GcpFirewall {
  name?: string | null;
  selfLink?: string | null;
  direction?: string | null;
  disabled?: boolean | null;
  sourceRanges?: string[] | null;
  allowed?: { IPProtocol?: string | null; ports?: string[] | null }[] | null;
}
export interface GcpBucket {
  name?: string;
  location?: string;
  iamConfiguration?: { publicAccessPrevention?: string };
  versioning?: { enabled?: boolean };
}
export interface GcpSqlInstance {
  name?: string;
  region?: string;
  selfLink?: string;
  settings?: { ipConfiguration?: { ipv4Enabled?: boolean; authorizedNetworks?: { value?: string }[] } };
}

export interface GcpApi {
  instances(): AsyncIterable<[string, { instances?: GcpInstance[] | null }]>;
  firewalls(): AsyncIterable<GcpFirewall>;
  buckets(pageToken?: string): Promise<{ items: GcpBucket[]; nextPageToken?: string }>;
  bucketPolicy(name: string): Promise<{ bindings?: { role?: string; members?: string[] }[] }>;
  sqlInstances(pageToken?: string): Promise<{ items?: GcpSqlInstance[]; nextPageToken?: string }>;
}

export interface GcpServiceAccountKey {
  // Key-file shape check: the type literal, not a key (the key itself is a parameter).
  type: "service_account"; // nosemgrep: generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account
  project_id: string;
  client_email: string;
  private_key: string;
  private_key_id?: string;
  token_uri?: string;
}

/** Validate a pasted key file; the result is what gets encrypted. */
export function parseServiceAccountKey(raw: string): GcpServiceAccountKey | null {
  try {
    const k = JSON.parse(raw) as Partial<GcpServiceAccountKey>;
    if (k.type !== "service_account" || typeof k.client_email !== "string" || typeof k.private_key !== "string" || typeof k.project_id !== "string") return null;
    if (!/-----BEGIN PRIVATE KEY-----/.test(k.private_key)) return null;
    // Key-file shape check: the type literal, not a key (the key itself is a parameter).
    return { type: "service_account", project_id: k.project_id, client_email: k.client_email, private_key: k.private_key, ...(k.private_key_id ? { private_key_id: k.private_key_id } : {}), ...(k.token_uri ? { token_uri: k.token_uri } : {}) }; // nosemgrep: generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account
  } catch {
    return null;
  }
}

export function gcpApiFor(key: GcpServiceAccountKey, projectId: string): GcpApi {
  const credentials = { client_email: key.client_email, private_key: key.private_key };
  const instances = new InstancesClient({ credentials, projectId, scopes: [READ_ONLY_SCOPE] });
  const firewalls = new FirewallsClient({ credentials, projectId, scopes: [READ_ONLY_SCOPE] });
  const storage = new Storage({ projectId, credentials, scopes: [READ_ONLY_SCOPE] } as ConstructorParameters<typeof Storage>[0]);
  const sqlAuth = new GoogleAuth({ credentials, scopes: [SQL_SCOPE] });
  return {
    instances: () => instances.aggregatedListAsync({ project: projectId, maxResults: 500 }) as AsyncIterable<[string, { instances?: GcpInstance[] | null }]>,
    firewalls: () => firewalls.listAsync({ project: projectId, maxResults: 500 }) as AsyncIterable<GcpFirewall>,
    buckets: async (pageToken) => {
      const [items, next] = await storage.getBuckets({ autoPaginate: false, maxResults: 500, ...(pageToken ? { pageToken } : {}) });
      const token = (next as { pageToken?: string } | null)?.pageToken;
      return { items: items.map((b) => b.metadata as GcpBucket), ...(token ? { nextPageToken: token } : {}) };
    },
    bucketPolicy: async (name) => {
      const [policy] = await storage.bucket(name).iam.getPolicy({ requestedPolicyVersion: 3 });
      return { bindings: (policy.bindings ?? []).map((b) => ({ role: b.role, members: b.members })) };
    },
    sqlInstances: async (pageToken) => {
      const url = `https://sqladmin.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/instances?maxResults=500${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`;
      const res = await sqlAuth.request<{ items?: GcpSqlInstance[]; nextPageToken?: string }>({ url, method: "GET" });
      return res.data;
    },
  };
}

export function gcpWorldRules(f: GcpFirewall): WorldOpenRule[] {
  if ((f.direction ?? "INGRESS").toUpperCase() !== "INGRESS" || f.disabled) return [];
  if (!(f.sourceRanges ?? []).some((r) => isWorld(r))) return [];
  const out: WorldOpenRule[] = [];
  for (const a of f.allowed ?? []) {
    const protocol = normProtocol(a.IPProtocol ?? "all");
    const ports = a.ports?.length ? a.ports : ["*"];
    for (const p of ports) {
      const range = portRange(p);
      if (range) out.push({ protocol, fromPort: range.from, toPort: range.to });
    }
  }
  return normalizeRules(out);
}

const lastSegment = (url: string | null | undefined) => (url ?? "").split("/").filter(Boolean).pop() ?? null;

export async function collectGcp(api: GcpApi, p: { projectId: string; budget: CallBudget }): Promise<CloudInventory> {
  const { budget, projectId } = p;
  const resources: CloudResource[] = [];
  const add = (r: CloudResource) => {
    if (!budget.admit()) return false;
    resources.push(r);
    return true;
  };

  await budget.iterate("compute:instances.aggregatedList", api.instances(), ([, scoped]) => {
    for (const i of scoped?.instances ?? []) {
      if (!i.name || i.status === "TERMINATED") continue;
      const zone = lastSegment(i.zone);
      const publicIp = (i.networkInterfaces ?? []).some((n) => (n.accessConfigs ?? []).some((c) => !!c.natIP));
      if (!add({ provider: "gcp", kind: "compute", uid: i.selfLink ?? `projects/${projectId}/zones/${zone}/instances/${i.name}`, name: i.name, region: zone, resourceType: "compute.googleapis.com/Instance", attributes: { public: publicIp } })) return false;
    }
  });

  await budget.iterate("compute:firewalls.list", api.firewalls(), (f) => {
    if (!f.name) return;
    return add({ provider: "gcp", kind: "firewall", uid: f.selfLink ?? `projects/${projectId}/global/firewalls/${f.name}`, name: f.name, region: "global", resourceType: "compute.googleapis.com/Firewall", attributes: { worldOpen: gcpWorldRules(f) } });
  });

  const buckets: GcpBucket[] = [];
  let token: string | undefined;
  for (let page = 0; page < budget.limits.maxPages; page++) {
    const res = await budget.call("storage:buckets.list", () => api.buckets(token), { listing: true });
    if (!res.ok) break;
    buckets.push(...res.value.items);
    token = res.value.nextPageToken;
    if (!token) break;
    if (page === budget.limits.maxPages - 1) budget.partial = true;
  }
  for (const b of buckets) {
    if (!b.name) continue;
    if (budget.exhausted) {
      budget.partial = true;
      break;
    }
    const enforced = b.iamConfiguration?.publicAccessPrevention === "enforced";
    let pub: boolean | null = enforced ? false : null;
    if (!enforced) {
      const policy = await budget.call(`storage:buckets.getIamPolicy ${b.name}`, () => api.bucketPolicy(b.name!));
      if (policy.ok) pub = (policy.value.bindings ?? []).some((x) => (x.members ?? []).some((m) => m === "allUsers" || m === "allAuthenticatedUsers"));
    }
    if (!add({ provider: "gcp", kind: "bucket", uid: `projects/_/buckets/${b.name}`, name: b.name, region: b.location?.toLowerCase() ?? null, resourceType: "storage.googleapis.com/Bucket", attributes: { public: pub, encrypted: true, versioning: b.versioning?.enabled === true } })) break;
  }

  token = undefined;
  for (let page = 0; page < budget.limits.maxPages; page++) {
    const res = await budget.call("sqladmin:instances.list", () => api.sqlInstances(token), { listing: true });
    if (!res.ok) break;
    for (const s of res.value.items ?? []) {
      if (!s.name) continue;
      const ip = s.settings?.ipConfiguration;
      const pub = ip ? ip.ipv4Enabled !== false && (ip.authorizedNetworks ?? []).some((n) => isWorld(n.value)) : null;
      add({ provider: "gcp", kind: "database", uid: s.selfLink ?? `projects/${projectId}/instances/${s.name}`, name: s.name, region: s.region ?? null, resourceType: "sqladmin.googleapis.com/Instance", attributes: { public: pub, encrypted: true } });
    }
    token = res.value.nextPageToken;
    if (!token) break;
    if (page === budget.limits.maxPages - 1) budget.partial = true;
  }

  return { provider: "gcp", accountId: projectId, resources, partial: budget.partial, warnings: budget.warnings, calls: budget.calls };
}
