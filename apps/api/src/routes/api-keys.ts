import type { FastifyInstance } from "fastify";
import { randomBytes } from "node:crypto";
import { prisma } from "@codegate/db";
import { createApiKeySchema } from "@codegate/shared";
import { recordAudit } from "../lib/audit.js";
import { API_KEY_PREFIX, hashApiKey } from "../plugins/auth.js";

/**
 * Organization API keys (extension plateforme §8.2): for exports and
 * integrations. The key is shown once; only its SHA-256 is stored. Keys are
 * never owner/admin, so a leaked key cannot create other keys, manage members
 * or change connectors. Owner/admin only, with MFA.
 */
const ADMIN = ["owner", "admin"] as const;

export async function apiKeyRoutes(app: FastifyInstance) {
  app.get("/api/v1/api-keys", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req) => {
    const keys = await prisma.apiKey.findMany({
      where: { organizationId: req.principal.organizationId },
      select: { id: true, name: true, prefix: true, scope: true, expiresAt: true, lastUsedAt: true, revokedAt: true, createdAt: true, createdById: true },
      orderBy: { createdAt: "desc" },
    });
    return { apiKeys: keys };
  });

  app.post("/api/v1/api-keys", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req, reply) => {
    if (req.principal.apiKeyId) return reply.code(403).send({ error: "forbidden" });
    const body = createApiKeySchema.parse(req.body);
    const key = API_KEY_PREFIX + randomBytes(32).toString("base64url");
    const created = await prisma.apiKey.create({
      data: {
        organizationId: req.principal.organizationId,
        name: body.name,
        prefix: key.slice(0, API_KEY_PREFIX.length + 6),
        keyHash: hashApiKey(key),
        scope: body.scope,
        createdById: req.principal.userId,
        expiresAt: body.expiresInDays ? new Date(Date.now() + body.expiresInDays * 86_400_000) : null,
      },
      select: { id: true, name: true, prefix: true, scope: true, expiresAt: true, createdAt: true },
    });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "api_key.created",
      resourceType: "api_key",
      resourceId: created.id,
      metadata: { name: created.name, scope: created.scope, expiresAt: created.expiresAt?.toISOString() ?? null },
    });
    return reply.code(201).send({ apiKey: created, key });
  });

  app.delete("/api/v1/api-keys/:id", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const res = await prisma.apiKey.updateMany({
      where: { id, organizationId: req.principal.organizationId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
    if (!res.count) return reply.code(404).send({ error: "not_found" });
    await recordAudit({
      organizationId: req.principal.organizationId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "api_key.revoked",
      resourceType: "api_key",
      resourceId: id,
    });
    return reply.code(204).send();
  });
}
