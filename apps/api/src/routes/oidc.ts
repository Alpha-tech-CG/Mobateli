import type { FastifyInstance } from "fastify";
import { randomBytes } from "node:crypto";
import { prisma } from "@codegate/db";
import { oidcConnectionSchema } from "@codegate/shared";
import type { AppConfig } from "../config.js";
import { openSecret, sealSecret } from "../lib/crypto.js";
import { hashPassword } from "../lib/password.js";
import { recordAudit } from "../lib/audit.js";
import {
  allowedEmail,
  authorizeUrl,
  discover,
  exchangeCode,
  fetchJwks,
  newLogin,
  OIDC_COOKIE,
  OidcError,
  openState,
  verifyIdToken,
} from "../lib/oidc.js";

/**
 * OpenID Connect SSO (extension plateforme §8.2): configuration (owner/admin)
 * and the public, per-organization login flow.
 *   GET /oidc/:orgId/login     — redirect to the IdP (code + PKCE)
 *   GET /oidc/:orgId/callback  — verify, then hand the session to the web app
 * The session token is passed in the URL fragment, which browsers never send
 * to a server or put in a Referer.
 */

const ADMIN = ["owner", "admin"] as const;

function cookieValue(header: string | undefined, name: string): string | undefined {
  for (const part of (header ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return undefined;
}

export async function oidcRoutes(app: FastifyInstance, config: AppConfig) {
  const redirectUri = (orgId: string) => `${config.PUBLIC_API_URL.replace(/\/+$/, "")}/oidc/${orgId}/callback`;
  const secureCookie = config.PUBLIC_API_URL.startsWith("https://");
  const webLogin = (fragment: string) => `${config.WEB_ORIGIN.replace(/\/+$/, "")}/login#${fragment}`;

  // ── Configuration ──
  app.get("/api/v1/integrations/oidc", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req) => {
    const conn = await prisma.oidcConnection.findUnique({ where: { organizationId: req.principal.organizationId } });
    return {
      connected: !!conn,
      redirectUri: redirectUri(req.principal.organizationId),
      loginUrl: `${config.PUBLIC_API_URL.replace(/\/+$/, "")}/oidc/${req.principal.organizationId}/login`,
      ...(conn ? { issuer: conn.issuer, clientId: conn.clientId, allowedDomains: conn.allowedDomains, jitProvisioning: conn.jitProvisioning } : {}),
    };
  });

  app.put("/api/v1/integrations/oidc", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req, reply) => {
    const orgId = req.principal.organizationId;
    const body = oidcConnectionSchema.parse(req.body);
    try {
      await discover(body.issuer);
    } catch (err) {
      return reply.code(422).send({ error: err instanceof OidcError ? err.message : "discovery_failed" });
    }
    const data = {
      issuer: body.issuer,
      clientId: body.clientId,
      clientSecretEncrypted: await sealSecret(body.clientSecret, config.ENCRYPTION_KEY),
      allowedDomains: body.allowedDomains,
      jitProvisioning: body.jitProvisioning,
    };
    await prisma.oidcConnection.upsert({ where: { organizationId: orgId }, create: { organizationId: orgId, ...data }, update: data });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "integration.oidc_connected",
      resourceType: "organization",
      resourceId: orgId,
      metadata: { issuer: body.issuer, allowedDomains: body.allowedDomains, jitProvisioning: body.jitProvisioning },
    });
    return { connected: true, redirectUri: redirectUri(orgId) };
  });

  app.delete("/api/v1/integrations/oidc", { preHandler: [app.authenticate, app.requireRole(...ADMIN)] }, async (req) => {
    const orgId = req.principal.organizationId;
    await prisma.oidcConnection.deleteMany({ where: { organizationId: orgId } });
    await recordAudit({
      organizationId: orgId,
      actorType: "user",
      actorId: req.principal.userId,
      action: "integration.oidc_disconnected",
      resourceType: "organization",
      resourceId: orgId,
    });
    return { connected: false };
  });

  // ── Login flow (public) ──
  app.get("/oidc/:orgId/login", async (req, reply) => {
    const { orgId } = req.params as { orgId: string };
    const conn = await prisma.oidcConnection.findUnique({ where: { organizationId: orgId } }).catch(() => null);
    if (!conn) return reply.code(404).send({ error: "oidc_not_configured" });
    try {
      const d = await discover(conn.issuer);
      const login = newLogin(orgId, config.ENCRYPTION_KEY);
      reply.header(
        "set-cookie",
        `${OIDC_COOKIE}=${login.browserSecret}; Path=/oidc/${orgId}; HttpOnly; SameSite=Lax; Max-Age=600${secureCookie ? "; Secure" : ""}`,
      );
      return reply.redirect(
        authorizeUrl(d, { clientId: conn.clientId, redirectUri: redirectUri(orgId), state: login.sealed, nonce: login.state.nonce, challenge: login.challenge }),
      );
    } catch (err) {
      req.log.warn({ err: err instanceof Error ? err.message : String(err) }, "OIDC login start failed");
      return reply.redirect(webLogin("sso_error=idp_unreachable"));
    }
  });

  app.get("/oidc/:orgId/callback", async (req, reply) => {
    const { orgId } = req.params as { orgId: string };
    const q = req.query as { code?: string; state?: string; error?: string };
    // The browser cookie is single use.
    reply.header("set-cookie", `${OIDC_COOKIE}=; Path=/oidc/${orgId}; HttpOnly; SameSite=Lax; Max-Age=0${secureCookie ? "; Secure" : ""}`);
    if (q.error) return reply.redirect(webLogin("sso_error=idp_refused"));
    if (!q.code || !q.state) return reply.redirect(webLogin("sso_error=invalid_callback"));
    const conn = await prisma.oidcConnection.findUnique({ where: { organizationId: orgId } }).catch(() => null);
    if (!conn) return reply.redirect(webLogin("sso_error=oidc_not_configured"));

    try {
      const state = openState(q.state, cookieValue(req.headers.cookie, OIDC_COOKIE), orgId, config.ENCRYPTION_KEY);
      const d = await discover(conn.issuer);
      const idToken = await exchangeCode(d, {
        clientId: conn.clientId,
        clientSecret: await openSecret(conn.clientSecretEncrypted, config.ENCRYPTION_KEY),
        code: q.code,
        redirectUri: redirectUri(orgId),
        verifier: state.verifier,
      });
      const claims = verifyIdToken(idToken, await fetchJwks(d), { issuer: conn.issuer, clientId: conn.clientId, nonce: state.nonce });
      const email = allowedEmail(claims, conn.allowedDomains);

      let user = await prisma.user.findUnique({ where: { email } });
      if (!user) {
        if (!conn.jitProvisioning) throw new OidcError("user_not_provisioned");
        // JIT provisioning takes a seat like an invitation does.
        if (!(await app.billing.check(orgId, "members")).allowed) throw new OidcError("plan_limit_reached");
        user = await prisma.user.create({
          data: {
            organizationId: orgId,
            email,
            name: claims.name?.slice(0, 120) || email.split("@")[0]!,
            passwordHash: await hashPassword(randomBytes(24).toString("base64url")),
            role: "developer",
          },
        });
      }
      if (user.organizationId !== orgId) throw new OidcError("user_in_other_org");
      if (!user.active) throw new OidcError("account_disabled");

      await recordAudit({
        organizationId: orgId,
        actorType: "user",
        actorId: user.id,
        action: "auth.oidc_login",
        resourceType: "user",
        resourceId: user.id,
        metadata: { issuer: conn.issuer },
      });
      const token = app.jwt.sign({
        userId: user.id,
        organizationId: user.organizationId,
        role: user.role,
        // Strong authentication is delegated to the IdP, as with SAML.
        mfa: true,
      });
      return reply.redirect(webLogin(`sso_token=${encodeURIComponent(token)}`));
    } catch (err) {
      const code = err instanceof OidcError ? err.message : "sso_failed";
      req.log.warn({ code }, "OIDC callback refused");
      await recordAudit({
        organizationId: orgId,
        actorType: "system",
        action: "auth.oidc_refused",
        resourceType: "organization",
        resourceId: orgId,
        metadata: { reason: code },
      }).catch(() => undefined);
      return reply.redirect(webLogin(`sso_error=${encodeURIComponent(code)}`));
    }
  });
}
