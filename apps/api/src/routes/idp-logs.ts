import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { prisma, Prisma } from "@codegate/db";
import { connectEntraLogsSchema, connectOktaLogsSchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { decrypt, encrypt } from "../lib/crypto.js";
import { recordAudit } from "../lib/audit.js";
import { IdpError, testIdp, type EntraSettings, type OktaSettings } from "../lib/idp-client.js";
import { pullConnection, type IdpProvider } from "../lib/idp-logs.js";

/**
 * Identity-provider log connectors (extension plateforme phase C): one Okta
 * and one Entra ID connection per organization. Secrets are encrypted at rest
 * and never returned; the connection test reads one event and stores nothing.
 */

const MANAGE = ["owner", "admin", "security_manager"] as const;
const VIEW = ["owner", "admin", "security_manager", "soc_analyst", "auditor"] as const;
/** A manual sync at most once a minute: the provider's quota is shared with the tenant. */
const MANUAL_PULL_INTERVAL_MS = 60_000;

const providerParam = z.object({ provider: z.enum(["okta", "entra"]) });
const toggleSchema = z.object({ enabled: z.boolean() });

function view(c: { provider: string; settings: unknown; enabled: boolean; lastPullAt: Date | null; lastStatus: string | null; lastError: string | null; lastCount: number; createdAt: Date; cursor: unknown }) {
  const s = c.settings as Record<string, unknown>;
  return {
    provider: c.provider,
    enabled: c.enabled,
    // Non-secret settings only.
    settings: c.provider === "okta" ? { domain: s.domain, authMode: s.authMode, clientId: s.clientId ?? null } : { tenantId: s.tenantId, clientId: s.clientId },
    lastPullAt: c.lastPullAt,
    lastStatus: c.lastStatus,
    lastError: c.lastError,
    lastCount: c.lastCount,
    createdAt: c.createdAt,
    hasCursor: c.cursor != null,
  };
}

export async function idpLogRoutes(app: FastifyInstance, config: AppConfig) {
  app.get("/api/v1/integrations/idp-logs", { preHandler: [app.authenticate, app.requireRole(...VIEW)] }, async (req) => {
    const rows = await prisma.idpLogConnection.findMany({ where: { organizationId: req.principal.organizationId }, orderBy: { provider: "asc" } });
    return { connections: rows.map(view) };
  });

  async function save(organizationId: string, actorId: string, provider: IdpProvider, settings: Record<string, unknown>, secret: string, scopeKey: string) {
    const existing = await prisma.idpLogConnection.findUnique({ where: { organizationId_provider: { organizationId, provider } } });
    const prevKey = existing ? String((existing.settings as Record<string, unknown>)[provider === "okta" ? "domain" : "tenantId"] ?? "") : null;
    const data = {
      settings: settings as Prisma.InputJsonValue,
      secretEncrypted: encrypt(secret, config.ENCRYPTION_KEY),
      lastStatus: null,
      lastError: null,
      // Another tenant is another log: start over instead of reusing its cursor.
      ...(prevKey !== null && prevKey !== scopeKey ? { cursor: Prisma.DbNull, lastCount: 0, lastPullAt: null } : {}),
    };
    const row = await prisma.idpLogConnection.upsert({
      where: { organizationId_provider: { organizationId, provider } },
      create: { organizationId, provider, settings: data.settings, secretEncrypted: data.secretEncrypted },
      update: data,
    });
    await recordAudit({ organizationId, actorType: "user", actorId, action: "integration.idp_logs_connected", resourceType: "idp_log_connection", resourceId: row.id, metadata: { provider, scope: scopeKey } });
    return row;
  }

  app.put("/api/v1/integrations/idp-logs/okta", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const body = connectOktaLogsSchema.parse(req.body);
    const settings: OktaSettings = body.authMode === "api_token" ? { domain: body.domain, authMode: "api_token" } : { domain: body.domain, authMode: "oauth", clientId: body.clientId, ...(body.keyId ? { keyId: body.keyId } : {}) };
    const row = await save(req.principal.organizationId, req.principal.userId, "okta", settings as unknown as Record<string, unknown>, body.authMode === "api_token" ? body.apiToken : body.privateKey, body.domain);
    return reply.code(201).send(view(row));
  });

  app.put("/api/v1/integrations/idp-logs/entra", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const body = connectEntraLogsSchema.parse(req.body);
    const settings: EntraSettings = { tenantId: body.tenantId.toLowerCase(), clientId: body.clientId.toLowerCase() };
    const row = await save(req.principal.organizationId, req.principal.userId, "entra", settings as unknown as Record<string, unknown>, body.clientSecret, settings.tenantId);
    return reply.code(201).send(view(row));
  });

  async function find(organizationId: string, provider: IdpProvider) {
    return prisma.idpLogConnection.findUnique({ where: { organizationId_provider: { organizationId, provider } } });
  }

  app.post("/api/v1/integrations/idp-logs/:provider/test", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { provider } = providerParam.parse(req.params);
    const conn = await find(req.principal.organizationId, provider);
    if (!conn) return reply.code(404).send({ error: "not_connected" });
    try {
      const result = await testIdp(provider, conn.settings as unknown as OktaSettings | EntraSettings, decrypt(conn.secretEncrypted, config.ENCRYPTION_KEY));
      return result;
    } catch (err) {
      if (err instanceof IdpError) return reply.code(422).send({ ok: false, error: err.code, detail: err.message });
      throw err;
    }
  });

  app.post("/api/v1/integrations/idp-logs/:provider/pull", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { provider } = providerParam.parse(req.params);
    const conn = await find(req.principal.organizationId, provider);
    if (!conn) return reply.code(404).send({ error: "not_connected" });
    if (!conn.enabled) return reply.code(409).send({ error: "disabled" });
    if (conn.lastPullAt && Date.now() - conn.lastPullAt.getTime() < MANUAL_PULL_INTERVAL_MS) return reply.code(429).send({ error: "too_soon", retryAfterSeconds: 60 });
    const summary = await pullConnection(conn.id, config.ENCRYPTION_KEY);
    await recordAudit({ organizationId: conn.organizationId, actorType: "user", actorId: req.principal.userId, action: "integration.idp_logs_pulled", resourceType: "idp_log_connection", resourceId: conn.id, metadata: { provider, status: summary.status, stored: summary.stored } });
    return summary;
  });

  app.patch("/api/v1/integrations/idp-logs/:provider", { preHandler: [app.authenticate, app.requireRole(...MANAGE)] }, async (req, reply) => {
    const { provider } = providerParam.parse(req.params);
    const { enabled } = toggleSchema.parse(req.body);
    const conn = await find(req.principal.organizationId, provider);
    if (!conn) return reply.code(404).send({ error: "not_connected" });
    const row = await prisma.idpLogConnection.update({ where: { id: conn.id }, data: { enabled } });
    await recordAudit({ organizationId: conn.organizationId, actorType: "user", actorId: req.principal.userId, action: enabled ? "integration.idp_logs_enabled" : "integration.idp_logs_paused", resourceType: "idp_log_connection", resourceId: conn.id, metadata: { provider } });
    return view(row);
  });

  app.delete("/api/v1/integrations/idp-logs/:provider", { preHandler: [app.authenticate, app.requireRole("owner", "admin")] }, async (req) => {
    const { provider } = providerParam.parse(req.params);
    const conn = await find(req.principal.organizationId, provider);
    if (conn) {
      await prisma.idpLogConnection.delete({ where: { id: conn.id } });
      await recordAudit({ organizationId: conn.organizationId, actorType: "user", actorId: req.principal.userId, action: "integration.idp_logs_disconnected", resourceType: "idp_log_connection", resourceId: conn.id, metadata: { provider } });
    }
    // Events already pulled stay: they belong to incidents and expire with retention.
    return { connected: false };
  });
}
