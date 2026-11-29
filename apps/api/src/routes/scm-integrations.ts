import type { FastifyInstance } from "fastify";
import { createHash, randomBytes } from "node:crypto";
import { prisma, type Prisma } from "@codegate/db";
import { connectAzureDevopsSchema, connectBitbucketSchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { encrypt, decrypt } from "../lib/crypto.js";
import { recordAudit } from "../lib/audit.js";
import { bitbucketApi, parseBitbucketCredentials, type BitbucketCredentials } from "../lib/bitbucket.js";
import { azureApi, azureOrganizationUrl, parseAzureCredentials, type AzureCredentials } from "../lib/azure-devops.js";
import { syncAzureRepositories, syncBitbucketRepositories } from "../lib/scm-repos.js";

const MANAGE = ["owner", "admin", "security_manager"] as const;

/**
 * Bitbucket Cloud and Azure DevOps connections (extension plateforme, Phase
 * D). Credentials are encrypted at rest and never returned; webhook secrets
 * are shown once, at creation or rotation.
 */
export async function scmIntegrationRoutes(app: FastifyInstance, config: AppConfig) {
  const audit = (organizationId: string, userId: string, action: string, metadata?: Prisma.InputJsonObject) =>
    recordAudit({
      organizationId,
      actorType: "user",
      actorId: userId,
      action,
      resourceType: "organization",
      resourceId: organizationId,
      ...(metadata ? { metadata } : {}),
    });

  const countRepos = (organizationId: string, provider: "bitbucket" | "azure_devops") =>
    prisma.repository.count({ where: { organizationId, provider } });

  // ─── Bitbucket Cloud ──────────────────────────────────

  const bitbucketWebhookUrl = (orgId: string) => `${config.PUBLIC_API_URL}/webhooks/bitbucket/${orgId}`;

  app.get("/api/v1/integrations/bitbucket", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    const conn = await prisma.bitbucketConnection.findUnique({
      where: { organizationId: orgId },
      select: { workspace: true, authType: true, createdAt: true },
    });
    return {
      connected: conn !== null,
      workspace: conn?.workspace ?? null,
      authType: conn?.authType ?? null,
      webhookUrl: bitbucketWebhookUrl(orgId),
      repositories: conn ? await countRepos(orgId, "bitbucket") : 0,
    };
  });

  app.post(
    "/api/v1/integrations/bitbucket",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const body = connectBitbucketSchema.parse(req.body);
      const creds: BitbucketCredentials =
        body.authType === "access_token"
          ? { authType: "access_token", accessToken: body.accessToken }
          : { authType: "oauth_consumer", consumerKey: body.consumerKey, consumerSecret: body.consumerSecret };
      const api = bitbucketApi(creds);
      try {
        // Proves the credentials and that they reach this workspace.
        await api.request(`/repositories/${encodeURIComponent(body.workspace)}?pagelen=1`);
      } catch {
        return reply.code(422).send({ error: "bitbucket_credentials_invalid" });
      }
      const webhookSecret = randomBytes(32).toString("hex");
      const data = {
        workspace: body.workspace,
        authType: body.authType,
        credentialsEncrypted: encrypt(JSON.stringify(creds), config.ENCRYPTION_KEY),
        webhookSecretEncrypted: encrypt(webhookSecret, config.ENCRYPTION_KEY),
      };
      await prisma.bitbucketConnection.upsert({
        where: { organizationId: orgId },
        create: { organizationId: orgId, ...data },
        update: data,
      });
      await audit(orgId, req.principal.userId, "integration.bitbucket_connected", {
        workspace: body.workspace,
        authType: body.authType,
      });
      let sync = { imported: 0, skipped: 0 };
      try {
        sync = await syncBitbucketRepositories(orgId, api, body.workspace);
      } catch (err) {
        req.log.warn({ err: err instanceof Error ? err.message : "unknown" }, "bitbucket repository import failed");
      }
      return reply.code(201).send({
        connected: true,
        workspace: body.workspace,
        webhookUrl: bitbucketWebhookUrl(orgId),
        // Goes in the Bitbucket webhook's "Secret" field; shown this once.
        webhookSecret,
        ...sync,
      });
    },
  );

  app.post(
    "/api/v1/integrations/bitbucket/webhook-secret",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const conn = await prisma.bitbucketConnection.findUnique({ where: { organizationId: orgId }, select: { id: true } });
      if (!conn) return reply.code(409).send({ error: "bitbucket_not_connected" });
      const webhookSecret = randomBytes(32).toString("hex");
      await prisma.bitbucketConnection.update({
        where: { id: conn.id },
        data: { webhookSecretEncrypted: encrypt(webhookSecret, config.ENCRYPTION_KEY) },
      });
      await audit(orgId, req.principal.userId, "integration.bitbucket_webhook_rotated");
      return { webhookUrl: bitbucketWebhookUrl(orgId), webhookSecret };
    },
  );

  app.post(
    "/api/v1/integrations/bitbucket/sync",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const conn = await prisma.bitbucketConnection.findUnique({ where: { organizationId: orgId } });
      if (!conn) return reply.code(409).send({ error: "bitbucket_not_connected" });
      try {
        const api = bitbucketApi(parseBitbucketCredentials(decrypt(conn.credentialsEncrypted, config.ENCRYPTION_KEY)));
        return await syncBitbucketRepositories(orgId, api, conn.workspace);
      } catch {
        return reply.code(502).send({ error: "provider_unreachable" });
      }
    },
  );

  app.delete(
    "/api/v1/integrations/bitbucket",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin")] },
    async (req) => {
      const orgId = req.principal.organizationId;
      await prisma.bitbucketConnection.deleteMany({ where: { organizationId: orgId } });
      await audit(orgId, req.principal.userId, "integration.bitbucket_disconnected");
      return { connected: false };
    },
  );

  // ─── Azure DevOps ─────────────────────────────────────

  const azureWebhookUrl = (orgId: string) => `${config.PUBLIC_API_URL}/webhooks/azure-devops/${orgId}`;
  const newPassword = () => randomBytes(24).toString("base64url");
  const sha256 = (v: string) => createHash("sha256").update(v).digest("hex");

  app.get("/api/v1/integrations/azure-devops", { preHandler: [app.authenticate] }, async (req) => {
    const orgId = req.principal.organizationId;
    const conn = await prisma.azureDevopsConnection.findUnique({
      where: { organizationId: orgId },
      select: { organizationUrl: true, authType: true, webhookUsername: true },
    });
    return {
      connected: conn !== null,
      organizationUrl: conn?.organizationUrl ?? null,
      authType: conn?.authType ?? null,
      webhookUrl: azureWebhookUrl(orgId),
      webhookUsername: conn?.webhookUsername ?? null,
      repositories: conn ? await countRepos(orgId, "azure_devops") : 0,
    };
  });

  app.post(
    "/api/v1/integrations/azure-devops",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const body = connectAzureDevopsSchema.parse(req.body);
      const organizationUrl = azureOrganizationUrl(body.organization);
      const creds: AzureCredentials =
        body.authType === "pat"
          ? { authType: "pat", pat: body.pat }
          : {
              authType: "service_principal",
              tenantId: body.tenantId,
              clientId: body.clientId,
              clientSecret: body.clientSecret,
            };
      const api = azureApi(organizationUrl, creds);
      try {
        await api.request(`/_apis/projects?$top=1`);
      } catch {
        return reply.code(422).send({ error: "azure_credentials_invalid" });
      }
      const webhookUsername = "codegate";
      const webhookPassword = newPassword();
      const data = {
        organizationUrl,
        authType: body.authType,
        credentialsEncrypted: encrypt(JSON.stringify(creds), config.ENCRYPTION_KEY),
        webhookUsername,
        webhookPasswordHash: sha256(webhookPassword),
      };
      await prisma.azureDevopsConnection.upsert({
        where: { organizationId: orgId },
        create: { organizationId: orgId, ...data },
        update: data,
      });
      await audit(orgId, req.principal.userId, "integration.azure_devops_connected", {
        organizationUrl,
        authType: body.authType,
      });
      let sync = { imported: 0, skipped: 0 };
      try {
        sync = await syncAzureRepositories(orgId, api);
      } catch (err) {
        req.log.warn({ err: err instanceof Error ? err.message : "unknown" }, "azure devops repository import failed");
      }
      return reply.code(201).send({
        connected: true,
        organizationUrl,
        webhookUrl: azureWebhookUrl(orgId),
        // Basic-auth credentials of the service hook; the password is shown once.
        webhookUsername,
        webhookPassword,
        ...sync,
      });
    },
  );

  app.post(
    "/api/v1/integrations/azure-devops/webhook-secret",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const conn = await prisma.azureDevopsConnection.findUnique({
        where: { organizationId: orgId },
        select: { id: true, webhookUsername: true },
      });
      if (!conn) return reply.code(409).send({ error: "azure_devops_not_connected" });
      const webhookPassword = newPassword();
      await prisma.azureDevopsConnection.update({
        where: { id: conn.id },
        data: { webhookPasswordHash: sha256(webhookPassword) },
      });
      await audit(orgId, req.principal.userId, "integration.azure_devops_webhook_rotated");
      return { webhookUrl: azureWebhookUrl(orgId), webhookUsername: conn.webhookUsername, webhookPassword };
    },
  );

  app.post(
    "/api/v1/integrations/azure-devops/sync",
    { preHandler: [app.authenticate, app.requireRole(...MANAGE)] },
    async (req, reply) => {
      const orgId = req.principal.organizationId;
      const conn = await prisma.azureDevopsConnection.findUnique({ where: { organizationId: orgId } });
      if (!conn) return reply.code(409).send({ error: "azure_devops_not_connected" });
      try {
        const api = azureApi(
          conn.organizationUrl,
          parseAzureCredentials(decrypt(conn.credentialsEncrypted, config.ENCRYPTION_KEY)),
        );
        return await syncAzureRepositories(orgId, api);
      } catch {
        return reply.code(502).send({ error: "provider_unreachable" });
      }
    },
  );

  app.delete(
    "/api/v1/integrations/azure-devops",
    { preHandler: [app.authenticate, app.requireRole("owner", "admin")] },
    async (req) => {
      const orgId = req.principal.organizationId;
      await prisma.azureDevopsConnection.deleteMany({ where: { organizationId: orgId } });
      await audit(orgId, req.principal.userId, "integration.azure_devops_disconnected");
      return { connected: false };
    },
  );
}
