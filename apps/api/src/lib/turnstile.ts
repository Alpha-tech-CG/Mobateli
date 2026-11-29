/**
 * Cloudflare Turnstile server-side check for CodeGate's own login
 * (BruteForce Shield §4.4). The widget token is single-use and short-lived;
 * only Cloudflare can tell whether it is genuine, so the API asks it.
 * https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
 */

export const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

/** Cloudflare's documented test keys (never real secrets). */
export const TURNSTILE_TEST_KEYS = {
  siteAlwaysPasses: "1x00000000000000000000AA",
  secretAlwaysPasses: "1x0000000000000000000000000000000AA",
  secretAlwaysFails: "2x0000000000000000000000000000000AA",
  /** With the test secrets, this is the token the widget hands out. */
  dummyToken: "XXXX.DUMMY.TOKEN.XXXX",
} as const;

export interface TurnstileResult {
  success: boolean;
  /** Cloudflare's error codes, or "unreachable" when it did not answer. */
  errors: string[];
}

export async function verifyTurnstile(
  secret: string,
  token: string,
  remoteIp: string | null,
  fetchImpl: typeof fetch = fetch,
): Promise<TurnstileResult> {
  // Tokens are at most 2048 characters; anything else is not worth a call.
  if (!token || token.length > 2048) return { success: false, errors: ["invalid-input-response"] };
  const form = new URLSearchParams({ secret, response: token });
  if (remoteIp) form.set("remoteip", remoteIp);
  try {
    const res = await fetchImpl(SITEVERIFY_URL, {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(5_000),
    });
    const data = (await res.json()) as { success?: boolean; "error-codes"?: string[] };
    return { success: data.success === true, errors: data["error-codes"] ?? [] };
  } catch {
    // Fail closed: a CAPTCHA that can be skipped by blocking Cloudflare is no
    // CAPTCHA. Only accounts already over the threshold are affected.
    return { success: false, errors: ["unreachable"] };
  }
}
