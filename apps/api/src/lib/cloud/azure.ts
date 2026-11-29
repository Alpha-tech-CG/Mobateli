import { ClientSecretCredential } from "@azure/identity";
import { ComputeManagementClient } from "@azure/arm-compute";
import { StorageManagementClient } from "@azure/arm-storage";
import { NetworkManagementClient } from "@azure/arm-network";
import { SqlManagementClient } from "@azure/arm-sql";
import { isWorld, normProtocol, normalizeRules, portRange, type CloudInventory, type CloudResource, type WorldOpenRule } from "../../analysis/cloud-posture.js";
import type { CallBudget } from "./budget.js";

/**
 * Azure connector: a service principal (app registration + client secret)
 * holding the built-in Reader role on the subscription — nothing else. Only
 * list / get calls of the Resource Manager SDKs are used. The secret is
 * stored encrypted and only decrypted for the duration of a sync.
 */

export interface AzRule {
  name?: string;
  direction?: string;
  access?: string;
  protocol?: string;
  priority?: number;
  sourceAddressPrefix?: string;
  sourceAddressPrefixes?: string[];
  destinationPortRange?: string;
  destinationPortRanges?: string[];
}
interface AzBase {
  id?: string;
  name?: string;
  location?: string;
}
export interface AzureClients {
  virtualMachines(): AsyncIterable<AzBase>;
  storageAccounts(): AsyncIterable<AzBase & { allowBlobPublicAccess?: boolean; encryption?: { services?: { blob?: { enabled?: boolean } } } }>;
  blobServiceProperties(resourceGroup: string, account: string): Promise<{ isVersioningEnabled?: boolean }>;
  networkSecurityGroups(): AsyncIterable<AzBase & { securityRules?: AzRule[] }>;
  sqlServers(): AsyncIterable<AzBase & { publicNetworkAccess?: string }>;
}

export interface AzureSecretConfig {
  tenantId: string;
  clientId: string;
  clientSecret: string;
}

const READER_SCOPE = "https://management.azure.com/.default";

export function azureCredential(c: AzureSecretConfig) {
  return new ClientSecretCredential(c.tenantId, c.clientId, c.clientSecret);
}

/** Obtain a token: proves tenant, client id and secret are valid. */
export async function azureToken(c: AzureSecretConfig): Promise<void> {
  const token = await azureCredential(c).getToken(READER_SCOPE);
  if (!token?.token) throw Object.assign(new Error("no token"), { code: "AzureNoToken" });
}

export function azureClientsFor(c: AzureSecretConfig, subscriptionId: string): AzureClients {
  const cred = azureCredential(c);
  const compute = new ComputeManagementClient(cred, subscriptionId);
  const storage = new StorageManagementClient(cred, subscriptionId);
  const network = new NetworkManagementClient(cred, subscriptionId);
  const sql = new SqlManagementClient(cred, subscriptionId);
  return {
    virtualMachines: () => compute.virtualMachines.listAll(),
    storageAccounts: () => storage.storageAccounts.list(),
    blobServiceProperties: (rg, account) => storage.blobServices.getServiceProperties(rg, account),
    networkSecurityGroups: () => network.networkSecurityGroups.listAll(),
    sqlServers: () => sql.servers.list(),
  };
}

export const resourceGroupOf = (id: string | undefined) => /\/resourceGroups\/([^/]+)/i.exec(id ?? "")?.[1] ?? null;

/** Inbound Allow rules whose source is the whole Internet. Deny rules of higher priority are not subtracted: an Allow rule open to the world is reported as written. */
export function azureWorldRules(rules: AzRule[] | undefined): WorldOpenRule[] {
  const out: WorldOpenRule[] = [];
  for (const r of rules ?? []) {
    if (r.direction?.toLowerCase() !== "inbound" || r.access?.toLowerCase() !== "allow") continue;
    const sources = r.sourceAddressPrefixes?.length ? r.sourceAddressPrefixes : [r.sourceAddressPrefix];
    if (!sources.some((s) => isWorld(s))) continue;
    const protocol = normProtocol(r.protocol ?? "*");
    const ports = r.destinationPortRanges?.length ? r.destinationPortRanges : [r.destinationPortRange ?? "*"];
    for (const p of ports) {
      const range = portRange(p);
      if (range) out.push({ protocol, fromPort: range.from, toPort: range.to });
    }
  }
  return normalizeRules(out);
}

export async function collectAzure(clients: AzureClients, p: { subscriptionId: string; budget: CallBudget }): Promise<CloudInventory> {
  const { budget, subscriptionId } = p;
  const resources: CloudResource[] = [];
  const add = (r: CloudResource) => {
    if (!budget.admit()) return false;
    resources.push(r);
    return true;
  };

  await budget.iterate("compute:virtualMachines.listAll", clients.virtualMachines(), (vm) => {
    if (!vm.id || !vm.name) return;
    return add({ provider: "azure", kind: "compute", uid: vm.id, name: vm.name, region: vm.location ?? null, resourceType: "Microsoft.Compute/virtualMachines", attributes: {} });
  });

  const accounts: { id: string; name: string; location: string | null; public: boolean | null; encrypted: boolean | null }[] = [];
  await budget.iterate("storage:storageAccounts.list", clients.storageAccounts(), (s) => {
    if (!s.id || !s.name) return;
    accounts.push({
      id: s.id,
      name: s.name,
      location: s.location ?? null,
      public: typeof s.allowBlobPublicAccess === "boolean" ? s.allowBlobPublicAccess : null,
      // Azure Storage encryption at rest is always on; a false here would be explicit.
      encrypted: s.encryption?.services?.blob?.enabled ?? true,
    });
  });
  for (const s of accounts) {
    if (budget.exhausted) {
      budget.partial = true;
      break;
    }
    const rg = resourceGroupOf(s.id);
    const props = rg ? await budget.call(`storage:blobServices.getServiceProperties ${s.name}`, () => clients.blobServiceProperties(rg, s.name)) : null;
    const ok = add({
      provider: "azure",
      kind: "bucket",
      uid: s.id,
      name: s.name,
      region: s.location,
      resourceType: "Microsoft.Storage/storageAccounts",
      attributes: { public: s.public, encrypted: s.encrypted, versioning: props?.ok ? props.value.isVersioningEnabled === true : null },
    });
    if (!ok) break;
  }

  await budget.iterate("network:networkSecurityGroups.listAll", clients.networkSecurityGroups(), (g) => {
    if (!g.id || !g.name) return;
    return add({ provider: "azure", kind: "firewall", uid: g.id, name: g.name, region: g.location ?? null, resourceType: "Microsoft.Network/networkSecurityGroups", attributes: { worldOpen: azureWorldRules(g.securityRules) } });
  });

  await budget.iterate("sql:servers.list", clients.sqlServers(), (s) => {
    if (!s.id || !s.name) return;
    return add({
      provider: "azure",
      kind: "database",
      uid: s.id,
      name: s.name,
      region: s.location ?? null,
      resourceType: "Microsoft.Sql/servers",
      // Transparent Data Encryption is per database and on by default: not read here.
      attributes: { public: s.publicNetworkAccess ? s.publicNetworkAccess.toLowerCase() === "enabled" : null },
    });
  });

  return { provider: "azure", accountId: subscriptionId, resources, partial: budget.partial, warnings: budget.warnings, calls: budget.calls };
}
