import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature, type JsonWebKey } from "node:crypto";
import { decrypt, encrypt } from "./crypto.js";

/**
 * OpenID Connect relying party (extension plateforme §8.2), without a third-
 * party library: discovery, authorization code flow with PKCE (S256), and a
 * strict ID token check — signature against the issuer's JWKS (RS256/PS256/
 * ES256 only, never `none` or HMAC), issuer, audience, expiry, nonce, verified
 * e-mail. The login state travels encrypted (AES-256-GCM) and is bound to the
 * browser by a cookie, so a callback cannot be replayed in another browser.
 */

const TIMEOUT_MS = 8_000;
const STATE_TTL_MS = 10 * 60_000;
const CLOCK_SKEW_S = 120;
export const OIDC_COOKIE = "cg_oidc";

export class OidcError extends Error {}

export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

const b64url = (buf: Buffer) => buf.toString("base64url");
const sha256 = (s: string) => createHash("sha256").update(s).digest();

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: "application/json", ...(init?.headers ?? {}) } });
  } catch {
    throw new OidcError("idp_unreachable");
  }
  if (!res.ok) throw new OidcError(`idp_http_${res.status}`);
  return (await res.json()) as T;
}

const discoveryCache = new Map<string, { at: number; doc: Discovery }>();

export async function discover(issuer: string): Promise<Discovery> {
  const cached = discoveryCache.get(issuer);
  if (cached && Date.now() - cached.at < 3_600_000) return cached.doc;
  const doc = await getJson<Discovery>(`${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`);
  // The document must describe this very issuer, over HTTPS.
  if (doc.issuer?.replace(/\/+$/, "") !== issuer.replace(/\/+$/, "")) throw new OidcError("issuer_mismatch");
  for (const u of [doc.authorization_endpoint, doc.token_endpoint, doc.jwks_uri]) {
    if (typeof u !== "string" || !u.startsWith("https://")) throw new OidcError("insecure_endpoint");
  }
  discoveryCache.set(issuer, { at: Date.now(), doc });
  return doc;
}

// ─── Login state ──────────────────────────────────────────────────────────

export interface LoginState {
  orgId: string;
  nonce: string;
  verifier: string;
  /** sha256 of the browser cookie value. */
  browser: string;
  exp: number;
}

export function newLogin(orgId: string, encryptionKey: string) {
  const browserSecret = b64url(randomBytes(24));
  const state: LoginState = {
    orgId,
    nonce: b64url(randomBytes(18)),
    verifier: b64url(randomBytes(32)),
    browser: b64url(sha256(browserSecret)),
    exp: Date.now() + STATE_TTL_MS,
  };
  return {
    state,
    sealed: b64url(Buffer.from(encrypt(JSON.stringify(state), encryptionKey), "base64")),
    challenge: b64url(sha256(state.verifier)),
    browserSecret,
  };
}

export function openState(sealed: string, browserSecret: string | undefined, orgId: string, encryptionKey: string): LoginState {
  let state: LoginState;
  try {
    state = JSON.parse(decrypt(Buffer.from(sealed, "base64url").toString("base64"), encryptionKey)) as LoginState;
  } catch {
    throw new OidcError("invalid_state");
  }
  if (state.orgId !== orgId) throw new OidcError("invalid_state");
  if (Date.now() > state.exp) throw new OidcError("state_expired");
  const expected = Buffer.from(state.browser);
  const actual = Buffer.from(b64url(sha256(browserSecret ?? "")));
  if (!browserSecret || expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new OidcError("browser_mismatch");
  }
  return state;
}

export function authorizeUrl(d: Discovery, p: { clientId: string; redirectUri: string; state: string; nonce: string; challenge: string }): string {
  const u = new URL(d.authorization_endpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", p.clientId);
  u.searchParams.set("redirect_uri", p.redirectUri);
  u.searchParams.set("scope", "openid email profile");
  u.searchParams.set("state", p.state);
  u.searchParams.set("nonce", p.nonce);
  u.searchParams.set("code_challenge", p.challenge);
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

// ─── Token exchange and ID token verification ─────────────────────────────

export async function exchangeCode(
  d: Discovery,
  p: { clientId: string; clientSecret: string; code: string; redirectUri: string; verifier: string },
): Promise<string> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: p.code,
    redirect_uri: p.redirectUri,
    code_verifier: p.verifier,
  });
  const basic = Buffer.from(`${encodeURIComponent(p.clientId)}:${encodeURIComponent(p.clientSecret)}`).toString("base64");
  const tokens = await getJson<{ id_token?: string }>(d.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", authorization: `Basic ${basic}` },
    body,
  });
  if (!tokens.id_token) throw new OidcError("no_id_token");
  return tokens.id_token;
}

export interface IdClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat?: number;
  nonce?: string;
  azp?: string;
  email?: string;
  email_verified?: boolean | string;
  name?: string;
}

const ALGS: Record<string, { hash: string; pss?: boolean; ec?: boolean }> = {
  RS256: { hash: "sha256" },
  RS384: { hash: "sha384" },
  RS512: { hash: "sha512" },
  PS256: { hash: "sha256", pss: true },
  ES256: { hash: "sha256", ec: true },
  ES384: { hash: "sha384", ec: true },
};

/** Verify an ID token against keys and expected values. Pure (keys passed in). */
export function verifyIdToken(
  token: string,
  keys: (JsonWebKey & { kid?: string; use?: string })[],
  expected: { issuer: string; clientId: string; nonce: string; now?: number },
): IdClaims {
  const parts = token.split(".");
  if (parts.length !== 3) throw new OidcError("malformed_id_token");
  const [h, p, s] = parts as [string, string, string];
  let header: { alg?: string; kid?: string };
  let claims: IdClaims;
  try {
    header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  } catch {
    throw new OidcError("malformed_id_token");
  }
  const alg = header.alg ? ALGS[header.alg] : undefined;
  if (!alg) throw new OidcError("unsupported_alg");
  const candidates = keys.filter((k) => (!header.kid || k.kid === header.kid) && (!k.use || k.use === "sig"));
  if (!candidates.length) throw new OidcError("unknown_key");
  const data = Buffer.from(`${h}.${p}`);
  const signature = Buffer.from(s, "base64url");
  const ok = candidates.some((jwk) => {
    try {
      const key = createPublicKey({ key: jwk, format: "jwk" });
      return verifySignature(alg.hash, data, alg.ec ? { key, dsaEncoding: "ieee-p1363" } : alg.pss ? { key, padding: 6, saltLength: 32 } : key, signature);
    } catch {
      return false;
    }
  });
  if (!ok) throw new OidcError("bad_signature");

  const now = Math.floor((expected.now ?? Date.now()) / 1000);
  if (claims.iss?.replace(/\/+$/, "") !== expected.issuer.replace(/\/+$/, "")) throw new OidcError("wrong_issuer");
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(expected.clientId)) throw new OidcError("wrong_audience");
  if (aud.length > 1 && claims.azp !== expected.clientId) throw new OidcError("wrong_audience");
  if (typeof claims.exp !== "number" || claims.exp + CLOCK_SKEW_S < now) throw new OidcError("id_token_expired");
  if (typeof claims.iat === "number" && claims.iat - CLOCK_SKEW_S > now) throw new OidcError("id_token_from_future");
  if (claims.nonce !== expected.nonce) throw new OidcError("wrong_nonce");
  return claims;
}

export async function fetchJwks(d: Discovery): Promise<(JsonWebKey & { kid?: string; use?: string })[]> {
  const jwks = await getJson<{ keys?: (JsonWebKey & { kid?: string; use?: string })[] }>(d.jwks_uri);
  return jwks.keys ?? [];
}

/** E-mail allowed to sign in: verified, and in an allowed domain when the list is set. */
export function allowedEmail(claims: IdClaims, allowedDomains: string[]): string {
  const email = claims.email?.trim().toLowerCase();
  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new OidcError("no_email");
  if (claims.email_verified === false || claims.email_verified === "false") throw new OidcError("email_not_verified");
  const domain = email.split("@")[1]!;
  if (allowedDomains.length && !allowedDomains.includes(domain)) throw new OidcError("domain_not_allowed");
  return email;
}
