"use client";

/**
 * Thin API client. Carries the JWT (stored in localStorage after login) as a
 * bearer token. All calls are client-side — the dashboard is a SPA shell over
 * the CodeGate API.
 */

export const API_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:4000";

const TOKEN_KEY = "codegate_token";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  try {
    window.localStorage.setItem(TOKEN_KEY, token);
  } catch {
    /* storage unavailable — stay signed out */
  }
}

export function clearToken(): void {
  try {
    window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    /** Human-readable French explanation sent by the API, when it has one. */
    public detail?: string,
    /** The JSON error body, for callers that need more than the code (CAPTCHA site key…). */
    public body: Record<string, unknown> | null = null,
  ) {
    super(code);
  }
}

/**
 * The API's French message when a plan limit is hit (402 plan_limit_reached),
 * else null — pages fall back to their own error text.
 */
export function planLimitText(err: unknown): string | null {
  return err instanceof ApiError && err.code === "plan_limit_reached"
    ? (err.detail ?? "Limite de votre plan atteinte : passez à un plan supérieur depuis Paramètres → Facturation.")
    : null;
}

/** Downloads the response as a file (POST with a body, or GET when body is null). */
export async function apiDownload(
  path: string,
  body: unknown,
  filename: string,
): Promise<void> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    method: body === null ? "GET" : "POST",
    headers: {
      ...(body === null ? {} : { "content-type": "application/json" }),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    ...(body === null ? {} : { body: JSON.stringify(body) }),
  });
  if (!res.ok) throw new ApiError(res.status, `http_${res.status}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      // Only declare JSON when there is a body: an empty JSON body is a 400.
      ...(init?.body !== undefined ? { "content-type": "application/json" } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    let code = `http_${res.status}`;
    let detail: string | undefined;
    let errorBody: Record<string, unknown> | null = null;
    try {
      const body = (await res.json()) as { error?: string; message?: string };
      errorBody = body as Record<string, unknown>;
      if (body.error) code = body.error;
      if (typeof body.message === "string") detail = body.message;
    } catch {
      /* non-JSON error */
    }
    // The session itself was refused (token expired, account deactivated):
    // drop it and go back to the login page instead of leaving every page
    // stuck on a load error. Other 401s (a wrong current password…) are
    // ordinary errors for the caller to show.
    if (res.status === 401 && code === "unauthorized" && token && typeof window !== "undefined") {
      clearToken();
      window.location.assign("/login");
    }
    throw new ApiError(res.status, code, detail, errorBody);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** Claims of the current session (read-only, for UI hints — the API enforces). */
export function getSession(): { role?: string; mfa?: boolean; exp?: number } | null {
  const token = getToken();
  if (!token) return null;
  try {
    const payload = token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload)) as { role?: string; mfa?: boolean; exp?: number };
  } catch {
    return null;
  }
}
