import type { AgentReport } from "@codegate/shared";
import { isPublicBind } from "./infra.js";

/**
 * Child assets of a server, derived from an agent report (extension
 * plateforme §4.1): its containers and the services listening on a
 * non-loopback address. Pure — the inventory sync stores them.
 */

export interface ChildSeed {
  type: "container" | "service";
  key: string;
  name: string;
  internetFacing: boolean | null;
  attributes: Record<string, unknown>;
}

/** Containers and non-loopback listening services from an agent report. Pure. */
export function childrenOf(serverId: string, report: AgentReport): ChildSeed[] {
  const children: ChildSeed[] = [];
  const ufwActive = report.firewall.ufw === "active";
  const allowed = new Set(report.firewall.ufwAllowed ?? []);

  for (const c of report.docker?.containers ?? []) {
    const published = c.publishedPorts.filter((p) => isPublicBind(p.hostIp));
    children.push({
      type: "container",
      key: `server:${serverId}/container:${c.name}`,
      name: c.name,
      // Docker bypasses UFW: a port published on all interfaces is public.
      internetFacing: published.length > 0 || (c.routedHosts?.length ?? 0) > 0,
      attributes: {
        image: c.image,
        publishedPorts: c.publishedPorts.map((p) => `${p.hostIp}:${p.hostPort}`),
        routedHosts: c.routedHosts ?? [],
        privileged: c.privileged,
      },
    });
  }

  const seen = new Set<string>();
  for (const l of report.listening) {
    if (!isPublicBind(l.address)) continue;
    const key = `server:${serverId}/${l.proto}:${l.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    children.push({
      type: "service",
      key,
      name: `${l.process ?? "service"} ${l.port}/${l.proto}`,
      internetFacing: ufwActive ? (report.firewall.ufwAllowed ? allowed.has(l.port) : null) : true,
      attributes: { address: l.address, port: l.port, proto: l.proto, process: l.process },
    });
  }
  return children;
}
