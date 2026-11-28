import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import fastifyJwt from "@fastify/jwt";
import fp from "fastify-plugin";
import { createHash } from "node:crypto";
import { prisma } from "@codegate/db";
import type { Role } from "@codegate/shared";

/** JWT payload carried in the bearer token. */
export interface AuthPrincipal {
  userId: string;
  organizationId: string;
  role: Role;
  /** True when this session passed a second factor (TOTP or the SSO IdP). */
  mfa?: boolean;
  /** Set when the request is authenticated by an organization API key. */
  apiKeyId?: string;
  /** Issued-at (seconds), set by @fastify/jwt. */
  iat?: number;
}

/** Organization API keys (extension plateforme §8.2): `cgk_` + 32 random bytes. */
export const API_KEY_PREFIX = "cgk_";
const API_KEY_ROLE: Record<string, Role> = { read: "viewer", write: "security_manager" };
const LAST_USED_RESOLUTION_MS = 5 * 60_000;

export function hashApiKey(key: string): string {
  return createHash("sha256").update(key).digest("hex");
}

async function principalFromApiKey(key: string): Promise<AuthPrincipal | null> {
  const row = await prisma.apiKey.findUnique({ where: { keyHash: hashApiKey(key) } });
  if (!row || row.revokedAt || (row.expiresAt && row.expiresAt <= new Date())) return null;
  const role = API_KEY_ROLE[row.scope];
  if (!role) return null;
  // A key dies with the access of the person who created it.
  if (row.createdById) {
    const creator = await prisma.user.findUnique({ where: { id: row.createdById }, select: { active: true, organizationId: true } });
    if (!creator?.active || creator.organizationId !== row.organizationId) return null;
  }
  if (!row.lastUsedAt || Date.now() - row.lastUsedAt.getTime() > LAST_USED_RESOLUTION_MS) {
    await prisma.apiKey.update({ where: { id: row.id }, data: { lastUsedAt: new Date() } });
  }
  // A key acts for its organization, with the fixed role of its scope; it is
  // never an owner/admin, so it cannot manage members, keys or connectors.
  return { userId: row.createdById ?? row.id, organizationId: row.organizationId, role, mfa: true, apiKeyId: row.id };
}

/** Roles that must use MFA before any administrative action (cahier §10.2). */
const MFA_ROLES: ReadonlySet<Role> = new Set(["owner", "admin"]);
/** Sessions expire (cahier §10.2). */
export const SESSION_TTL = "12h";

declare module "fastify" {
  interface FastifyInstance {
    /** Pre-handler: rejects unauthenticated requests (cahier §13.4). */
    authenticate: (req: FastifyRequest, reply: FastifyReply) => Promise<void>;
    /** Pre-handler factory: requires one of the given roles. */
    requireRole: (
      ...roles: Role[]
    ) => (req: FastifyRequest, reply: FastifyReply) => Promise<void>;
  }
  interface FastifyRequest {
    principal: AuthPrincipal;
  }
}

declare module "@fastify/jwt" {
  interface FastifyJWT {
    payload: AuthPrincipal;
    user: AuthPrincipal;
  }
}

/** The account behind a session, as stored now (not as the token says). */
export interface SessionAccount {
  active: boolean;
  role: Role;
  organizationId: string;
  /** Sessions issued before this instant are void (password reset). */
  sessionsRevokedAt?: Date | null;
}

const loadAccountFromDb = (p: AuthPrincipal): Promise<SessionAccount | null> =>
  prisma.user.findUnique({
    where: { id: p.userId },
    select: { active: true, role: true, organizationId: true, sessionsRevokedAt: true },
  });

async function authPlugin(
  app: FastifyInstance,
  opts: {
    jwtSecret: string;
    mfaRequiredForAdmins: boolean;
    /** Account lookup (database by default; injectable for unit tests). */
    loadAccount?: (principal: AuthPrincipal) => Promise<SessionAccount | null>;
  },
) {
  // Pin the algorithm on both sides: tokens are only ever HS256-signed by
  // this API, so nothing else (`none`, RS*/ES* key confusion) is accepted.
  await app.register(fastifyJwt, {
    secret: opts.jwtSecret,
    sign: { algorithm: "HS256", expiresIn: SESSION_TTL },
    verify: { algorithms: ["HS256"] },
  });
  const loadAccount = opts.loadAccount ?? loadAccountFromDb;

  app.decorate("authenticate", async (req: FastifyRequest, reply: FastifyReply) => {
    const header = req.headers.authorization ?? "";
    if (header.startsWith(`Bearer ${API_KEY_PREFIX}`)) {
      const principal = await principalFromApiKey(header.slice(7).trim()).catch(() => null);
      if (!principal) {
        await reply.code(401).send({ error: "invalid_api_key" });
        return;
      }
      req.principal = principal;
      return;
    }
    try {
      await req.jwtVerify();
    } catch {
      await reply.code(401).send({ error: "unauthorized" });
      return;
    }
    // Re-check the account on every request: a deprovisioned (SCIM) or
    // deactivated user is locked out immediately, and a role change takes
    // effect without waiting for the token to expire.
    const user = await loadAccount(req.user);
    if (!user || !user.active || user.organizationId !== req.user.organizationId) {
      await reply.code(401).send({ error: "unauthorized" });
      return;
    }
    if (user.sessionsRevokedAt && (req.user.iat ?? 0) * 1000 < user.sessionsRevokedAt.getTime()) {
      await reply.code(401).send({ error: "unauthorized" });
      return;
    }
    req.principal = { ...req.user, role: user.role };
  });

  app.decorate("requireRole", (...roles: Role[]) => {
    return async (req: FastifyRequest, reply: FastifyReply) => {
      if (!req.principal) {
        await reply.code(401).send({ error: "unauthorized" });
        return;
      }
      if (!roles.includes(req.principal.role)) {
        await reply.code(403).send({ error: "forbidden" });
        return;
      }
      if (opts.mfaRequiredForAdmins && MFA_ROLES.has(req.principal.role) && !req.principal.mfa) {
        await reply.code(403).send({ error: "mfa_enrollment_required" });
      }
    };
  });
}

export default fp(authPlugin, { name: "auth" });
