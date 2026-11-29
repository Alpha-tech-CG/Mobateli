import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

/**
 * BruteForce Shield sandbox (US04, §4.3): login, OTP, password reset and an
 * API endpoint, once with every weakness the shield checks, once hardened as
 * §4.4–4.5 recommend. Tests only — 127.0.0.1, random port.
 *
 * - /login: the vulnerable one counts failures per client (X-Forwarded-For,
 *   trusted as if behind a proxy, + User-Agent), so rotating identities never
 *   locks the account; the hardened one counts per account.
 * - /api/items: the vulnerable one has no limit; the hardened one allows
 *   API_LIMIT requests per key and answers 429 + Retry-After.
 * - /otp: the vulnerable code never expires; the hardened one after 5 min
 *   (the clock is injectable, so the expiry test does not wait).
 */

export const VALID_OTP = "246810";
export const USED_TOKEN = "used-token-0123456789abcdef0123456789abcdef";
export const TEST_ACCOUNT = "qa@sandbox.test";
export const API_LIMIT = 20;
export const OTP_VALIDITY_MS = 300_000;

async function json(req: IncomingMessage): Promise<Record<string, string>> {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  try {
    return JSON.parse(raw) as Record<string, string>;
  } catch {
    return {};
  }
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

export async function startAuthSandbox(kind: "vulnerable" | "hardened", opts: { now?: () => number } = {}) {
  const now = opts.now ?? Date.now;
  const otpIssuedAt = now();
  const loginFailures = new Map<string, number>();
  const apiCalls = new Map<string, number>();
  let otpFailures = 0;
  let otpUsed = false;
  let resetRequests = 0;

  const server = createServer(async (req, res) => {
    const body = await json(req);
    if (req.url === "/otp" && req.method === "POST") {
      if (kind === "hardened" && otpFailures >= 3) {
        return send(res, 429, { error: "otp_invalidated", message: "Trop de tentatives. Un nouveau code a été envoyé.", retry_after: 300 }, { "retry-after": "300" });
      }
      const expired = kind === "hardened" && now() - otpIssuedAt >= OTP_VALIDITY_MS;
      if (body.code === VALID_OTP && body.challenge === "ch-1" && !expired && (kind === "vulnerable" || !otpUsed)) {
        otpUsed = true;
        return send(res, 200, { ok: true });
      }
      otpFailures++;
      return send(res, 401, { error: "invalid_code" });
    }
    if (req.url === "/login" && req.method === "POST") {
      const client = `${req.headers["x-forwarded-for"] ?? req.socket.remoteAddress}|${req.headers["user-agent"]}`;
      const key = kind === "vulnerable" ? client : `acct:${body.email}`;
      const n = loginFailures.get(key) ?? 0;
      if (n >= 5) return send(res, 429, { error: "too_many_attempts", retry_after: 300 }, { "retry-after": "300" });
      loginFailures.set(key, n + 1);
      return send(res, 401, { error: "invalid_credentials", message: "Email ou mot de passe incorrect." });
    }
    if (req.url === "/api/items" && req.method === "GET") {
      if (kind === "vulnerable") return send(res, 200, { items: [] });
      const key = String(req.headers["x-api-key"] ?? "anonymous");
      const n = (apiCalls.get(key) ?? 0) + 1;
      apiCalls.set(key, n);
      if (n > API_LIMIT) return send(res, 429, { error: "rate_limited" }, { "retry-after": "60" });
      return send(res, 200, { items: [] });
    }
    if (req.url === "/forgot" && req.method === "POST") {
      const known = body.email === TEST_ACCOUNT;
      if (kind === "vulnerable") {
        // No limit, and the answer tells whether the account exists.
        return known ? send(res, 200, { message: "Email envoyé" }) : send(res, 404, { error: "unknown_account" });
      }
      if (known) resetRequests++;
      if (resetRequests > 3) return send(res, 429, { error: "too_many_attempts" }, { "retry-after": "900" });
      return send(res, 200, { message: "Si un compte existe, un email a été envoyé." });
    }
    if (req.url === "/reset" && req.method === "POST") {
      if (body.token === USED_TOKEN && kind === "vulnerable") return send(res, 200, { ok: true });
      return send(res, 400, { error: "invalid_or_expired_token" });
    }
    send(res, 404, { error: "not_found" });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
