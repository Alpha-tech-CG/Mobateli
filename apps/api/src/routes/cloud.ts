import type { FastifyInstance } from "fastify";
import { prisma, Prisma, type CloudConnection } from "@codegate/db";
import { cloudConnectionCreateSchema, cloudConnectionUpdateSchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { encrypt } from "../lib/crypto.js";
import { recordAudit } from "../lib/audit.js";
import { parseServiceAccountKey } from "../lib/cloud/gcp.js";
import { driftForConnection, newExternalId, publicConnection, syncConnection, testConnection } from "../lib/cloud/connections.js";
import type { CloudResource } from "../analysis/cloud-posture.js";

/**
 * Direct cloud connectors (extension plateforme §4.5 phase C) and IaC drift
 * (§3.4 phase D). Read-only by construction: the routes create and manage
 * the connection record; every provider call is a list / get / describe.
 */

const MANAGE = ["owner", "admin", "security_manager", "devops"] as const;

export async function cloudRoutes(app: FastifyInstance, config: AppConfig) {
  const view = (row: CloudConnection) => publicConnection(row, config.CLOUD_AWS_PRINCIPAL_ARN);
  const load = (orgId: string, id: string) => prisma.cloudConnection.findFirst({ where: { id, organizationId: orgId } });
  const audit = (req: { principal: { organizationId: string; userId: string | null } }, action: string, id: string, metadata: Prisma.InputJsonObject) =>
    recordAudit({ organizationId: req.principal.organizationId, actorType: "user", actorId: req.principal.userId, action, resourceType: "cloud_connection", resourceId: id, metadata });

  app.get("/api/v1/cloud/connections", { preHandler: [app.authenticate] }, async (req) => {
    const rows = await prisma.cloudConnection.findMany({ where: { organizationId: req.principal.organizationId }, orderBy: { createdAt: "asc" } });
    return { connections: rows.map(view), awsPrincipalConfigured: !!config.CLOUD_AWS_PRINCIPAL_ARN };
  });

  app.post("/api/v1/cloud/connections", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const body = cloudConnectionCreateSchema.parse(req.body);
    const orgId = req.principal.organizationId;
    let data: Prisma.CloudConnectionUncheckedCreateInput;
    switch (body.provider) {
      case "aws":
        if (body.roleArn.split(":")[4] !== body.accountId) return reply.code(422).send({ error: "role_account_mismatch" });
        data = { organizationId: orgId, provider: "aws", name: body.name, accountId: body.accountId, settings: { roleArn: body.roleArn, externalId: newExternalId(), regions: body.regions } };
        break;
      case "azure":
        data = {
          organizationId: orgId,
          provider: "azure",
          name: body.name,
          accountId: body.subscriptionId.toLowerCase(),
          settings: { tenantId: body.tenantId, clientId: body.clientId },
          secretEncrypted: encrypt(body.clientSecret, config.ENCRYPTION_KEY),
        };
        break;
      case "gcp": {
        const key = parseServiceAccountKey(body.serviceAccountKey);
        if (!key) return reply.code(422).send({ error: "invalid_service_account_key" });
        if (key.project_id !== body.projectId) return reply.code(422).send({ error: "key_project_mismatch" });
        data = { organizationId: orgId, provider: "gcp", name: body.name, accountId: body.projectId, settings: { clientEmail: key.client_email }, secretEncrypted: encrypt(JSON.stringify(key), config.ENCRYPTION_KEY) };
        break;
      }
    }
    try {
      const row = await prisma.cloudConnection.create({ data: { ...data, createdById: req.principal.userId } });
      await audit(req, "cloud.connection_created", row.id, { provider: row.provider, account: row.accountId });
      return reply.code(201).send({ connection: view(row) });
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") return reply.code(409).send({ error: "connection_exists" });
      throw err;
    }
  });

  app.patch("/api/v1/cloud/connections/:id", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    const body = cloudConnectionUpdateSchema.parse(req.body);
    const data: Prisma.CloudConnectionUpdateInput = {};
    if (body.name) data.name = body.name;
    if (body.repositoryIds) {
      const repos = await prisma.repository.findMany({ where: { id: { in: body.repositoryIds }, organizationId: row.organizationId }, select: { id: true } });
      if (repos.length !== new Set(body.repositoryIds).size) return reply.code(422).send({ error: "unknown_repository" });
      data.repositoryIds = [...new Set(body.repositoryIds)];
    }
    if (body.regions) {
      if (row.provider !== "aws") return reply.code(422).send({ error: "regions_aws_only" });
      data.settings = { ...(row.settings as Record<string, unknown>), regions: body.regions };
    }
    if (body.clientSecret) {
      if (row.provider !== "azure") return reply.code(422).send({ error: "secret_azure_only" });
      data.secretEncrypted = encrypt(body.clientSecret, config.ENCRYPTION_KEY);
      data.status = "pending";
    }
    if (body.serviceAccountKey) {
      const key = row.provider === "gcp" ? parseServiceAccountKey(body.serviceAccountKey) : null;
      if (!key || key.project_id !== row.accountId) return reply.code(422).send({ error: "invalid_service_account_key" });
      data.secretEncrypted = encrypt(JSON.stringify(key), config.ENCRYPTION_KEY);
      data.settings = { clientEmail: key.client_email };
      data.status = "pending";
    }
    const updated = await prisma.cloudConnection.update({ where: { id: row.id }, data });
    // Field names only: a rotated secret is never written to the audit trail.
    await audit(req, "cloud.connection_updated", row.id, { fields: Object.keys(body) });
    return { connection: view(updated) };
  });

  app.delete("/api/v1/cloud/connections/:id", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    await prisma.cloudConnection.delete({ where: { id: row.id } });
    await audit(req, "cloud.connection_deleted", row.id, { provider: row.provider, account: row.accountId });
    return reply.code(204).send();
  });

  app.post("/api/v1/cloud/connections/:id/test", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    const result = await testConnection(config, row);
    await audit(req, "cloud.connection_tested", row.id, { ok: result.ok, ...(result.ok ? {} : { code: result.code }) });
    return result;
  });

  app.post("/api/v1/cloud/connections/:id/sync", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    const result = await syncConnection(config, row, req.principal.userId);
    await audit(req, "cloud.inventory_synced", row.id, result.ok ? { resources: result.summary.resources, created: result.summary.created, fixed: result.summary.fixed, partial: result.summary.partial, calls: result.summary.calls } : { ok: false });
    if (!result.ok) return reply.code(502).send({ error: "sync_failed", message: result.message });
    return result.summary;
  });

  app.get("/api/v1/cloud/connections/:id/inventory", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    return { syncedAt: row.lastSyncAt, resources: (row.inventory as unknown as CloudResource[] | null) ?? [] };
  });

  app.get("/api/v1/cloud/connections/:id/drift", { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await load(req.principal.organizationId, id);
    if (!row) return reply.code(404).send({ error: "not_found" });
    return driftForConnection(row);
  });
}
