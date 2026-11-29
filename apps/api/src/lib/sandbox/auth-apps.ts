import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

/**
 * BruteForce Shield sandbox (US04, §4.3): OTP and password reset endpoints,
 * once with every weakness the shield checks, once hardened as §4.4–4.5
 * recommend. Tests only — 127.0.0.1, random port.
 */

export const VALID_OTP = "246810";
export const USED_TOKEN = "used-token-0123456789abcdef0123456789abcdef";
export const TEST_ACCOUNT = "qa@sandbox.test";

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

export async function startAuthSandbox(kind: "vulnerable" | "hardened") {
  let otpFailures = 0;
  let otpUsed = false;
  let resetRequests = 0;

  const server = createServer(async (req, res) => {
    const body = await json(req);
    if (req.url === "/otp" && req.method === "POST") {
      if (kind === "hardened" && otpFailures >= 3) {
        return send(res, 429, { error: "otp_invalidated", message: "Trop de tentatives. Un nouveau code a été envoyé.", retry_after: 300 }, { "retry-after": "300" });
      }
      if (body.code === VALID_OTP && body.challenge === "ch-1" && (kind === "vulnerable" || !otpUsed)) {
        otpUsed = true;
        return send(res, 200, { ok: true });
      }
      otpFailures++;
      return send(res, 401, { error: "invalid_code" });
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
