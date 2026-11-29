import { prisma } from "@codegate/db";
import type { AppConfig } from "../config.js";
import { openSecret } from "./crypto.js";
import { createLinearIssue } from "./linear.js";
import { createJiraIssue } from "./jira.js";
import { getInstallationOctokit } from "./github.js";

/**
 * Remediation ticket for one Vulnerability Hub entry (extension plateforme
 * §4.6): Linear, Jira or GitHub Issues. Same content everywhere — what, where,
 * why it is prioritised, what to do, and the deadline. Evidence is already
 * masked by the modules; no secret value ever reaches a tracker.
 */

export type TicketProvider = "linear" | "jira" | "github";

export class TicketError extends Error {
  constructor(public code: string) {
    super(code);
  }
}

interface VulnForTicket {
  id: string;
  title: string;
  severity: string;
  priorityScore: number;
  priorityDetail: unknown;
  location: string | null;
  evidence: string | null;
  remediation: string | null;
  cveIds: string[];
  cwe: string | null;
  dueAt: Date | null;
  asset: { name: string; type: string; repositoryId: string | null };
}

export function ticketContent(v: VulnForTicket, webOrigin: string): { title: string; lines: string[] } {
  const factors = Array.isArray(v.priorityDetail)
    ? (v.priorityDetail as { label: string; points: number }[]).map((f) => `${f.label} (${f.points >= 0 ? "+" : ""}${f.points})`)
    : [];
  const lines = [
    `Actif : ${v.asset.name} (${v.asset.type})`,
    `Sévérité : ${v.severity} — priorité ${v.priorityScore}/100`,
    ...(v.location ? [`Emplacement : ${v.location}`] : []),
    ...(v.evidence ? [`Constat : ${v.evidence}`] : []),
    ...(v.cveIds.length ? [`CVE : ${v.cveIds.join(", ")}`] : []),
    ...(v.cwe ? [`Faiblesse : ${v.cwe}`] : []),
    ...(factors.length ? [`Pourquoi cette priorité : ${factors.join(" ; ")}`] : []),
    ...(v.remediation ? [`À faire : ${v.remediation}`] : []),
    ...(v.dueAt ? [`Échéance (SLA) : ${v.dueAt.toISOString().slice(0, 10)}`] : []),
    `Suivi dans CodeGate : ${webOrigin.replace(/\/+$/, "")}/vulnerabilities?id=${v.id}`,
  ];
  return { title: `[CodeGate] ${v.title}`.slice(0, 250), lines };
}

export async function createVulnerabilityTicket(
  config: AppConfig,
  organizationId: string,
  vulnerabilityId: string,
  provider: TicketProvider,
): Promise<{ provider: TicketProvider; url: string; identifier: string }> {
  const v = await prisma.vulnerability.findFirst({
    where: { id: vulnerabilityId, organizationId },
    include: { asset: { select: { name: true, type: true, repositoryId: true } } },
  });
  if (!v) throw new TicketError("not_found");
  if (v.ticketUrl) throw new TicketError("ticket_exists");
  const { title, lines } = ticketContent(v, config.WEB_ORIGIN);

  let ref: { url: string; identifier: string };
  if (provider === "linear") {
    const conn = await prisma.linearConnection.findUnique({ where: { organizationId } });
    if (!conn) throw new TicketError("linear_not_connected");
    const issue = await createLinearIssue(await openSecret(conn.apiKeyEncrypted, config.ENCRYPTION_KEY), conn.teamId, {
      title,
      description: lines.map((l) => `- ${l}`).join("\n"),
    });
    ref = { url: issue.url, identifier: issue.identifier };
  } else if (provider === "jira") {
    const conn = await prisma.jiraConnection.findUnique({ where: { organizationId } });
    if (!conn) throw new TicketError("jira_not_connected");
    const issue = await createJiraIssue(
      {
        baseUrl: conn.baseUrl,
        email: conn.email,
        apiToken: await openSecret(conn.apiTokenEncrypted, config.ENCRYPTION_KEY),
        projectKey: conn.projectKey,
      },
      {
        summary: title,
        description: {
          type: "doc",
          version: 1,
          content: lines.map((text) => ({ type: "paragraph", content: [{ type: "text", text }] })),
        },
      },
    );
    ref = { url: issue.url, identifier: issue.key };
  } else {
    // GitHub Issues: only for an asset that is (or belongs to) a GitHub repository.
    const repo = v.asset.repositoryId
      ? await prisma.repository.findUnique({ where: { id: v.asset.repositoryId } })
      : null;
    if (!repo || repo.provider !== "github" || repo.installationId == null) throw new TicketError("github_repository_required");
    const [owner, name] = repo.name.split("/") as [string, string];
    const octokit = await getInstallationOctokit(config, Number(repo.installationId));
    const res = await octokit.request("POST /repos/{owner}/{repo}/issues", {
      owner,
      repo: name,
      title,
      body: lines.map((l) => `- ${l}`).join("\n") + "\n\n_Issue créée par CodeGate._",
      labels: ["security"],
    });
    ref = { url: res.data.html_url, identifier: `#${res.data.number}` };
  }

  await prisma.vulnerability.update({
    where: { id: v.id },
    data: { ticketProvider: provider, ticketUrl: ref.url, ...(v.status === "open" ? { status: "in_progress" } : {}) },
  });
  return { provider, ...ref };
}
