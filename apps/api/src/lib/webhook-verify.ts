import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/**
 * Verify a Vercel webhook signature (x-vercel-signature) — HMAC-SHA1 of the
 * raw body with the integration secret. cahier §13.4.
 */
export function verifyVercelSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!signatureHeader) return false;
  const expected = createHmac("sha1", secret).update(rawBody).digest("hex");
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Verify a GitHub webhook signature (X-Hub-Signature-256) against the raw
 * request body using the shared secret. Constant-time comparison.
 * cahier §13.4 — "validation stricte des webhooks par signature".
 */
export function verifyGithubSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!signatureHeader || !signatureHeader.startsWith("sha256=")) return false;

  const expected = "sha256=" + createHmac("sha256", secret).update(rawBody).digest("hex");

  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  // Lengths must match for timingSafeEqual; different length ⇒ not a match.
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Linear signs the raw body with HMAC-SHA256 (hex) in `linear-signature`. */
export function verifyLinearSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!signatureHeader) return false;
  const expected = createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Bitbucket Cloud webhooks with a secret carry `X-Hub-Signature:
 * sha256=<hex>` — HMAC-SHA256 of the raw body, the same format as GitHub.
 */
export function verifyBitbucketSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  return verifyGithubSignature(rawBody, signatureHeader, secret);
}

/**
 * Azure DevOps service hooks authenticate with HTTP basic auth. CodeGate only
 * stores the SHA-256 of the password it generated; both the username and the
 * password hash are compared in constant time.
 */
export function verifyBasicAuth(
  authorizationHeader: string | undefined,
  expectedUsername: string,
  expectedPasswordSha256: string,
): boolean {
  if (!authorizationHeader || !/^basic /i.test(authorizationHeader)) return false;
  let decoded: string;
  try {
    decoded = Buffer.from(authorizationHeader.slice(6).trim(), "base64").toString("utf8");
  } catch {
    return false;
  }
  const sep = decoded.indexOf(":");
  if (sep < 0) return false;
  const user = createHash("sha256").update(decoded.slice(0, sep)).digest();
  const pass = createHash("sha256").update(decoded.slice(sep + 1)).digest();
  const userOk = timingSafeEqual(user, createHash("sha256").update(expectedUsername).digest());
  const passOk = timingSafeEqual(pass, Buffer.from(expectedPasswordSha256, "hex"));
  return userOk && passOk;
}

/**
 * Replay window for providers whose deliveries carry no signed timestamp: the
 * event's own date (inside the verified body) must be recent. Deliveries are
 * also claimed by body digest for the whole idempotence TTL (7 days), so a
 * captured request cannot be played again under a new delivery id.
 */
export const SCM_REPLAY_WINDOW_MS = 24 * 3600 * 1000;

export function isStaleEvent(isoDate: unknown, now = Date.now()): boolean {
  if (typeof isoDate !== "string") return false;
  const t = Date.parse(isoDate);
  if (Number.isNaN(t)) return false;
  return now - t > SCM_REPLAY_WINDOW_MS || t - now > 5 * 60_000;
}
