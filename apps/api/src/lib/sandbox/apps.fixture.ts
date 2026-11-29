import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

/**
 * Scanner sandbox (checklist: test every scanner on deliberately vulnerable
 * apps before turning it on). Two small local web apps:
 *
 *  - `vulnerable`: every flaw the Web Shield claims to detect, once;
 *  - `hardened`: the same pages fixed, plus the traps that make naive
 *    scanners raise false positives (a SPA answering 200 on every path, a
 *    documentation page that always shows an SQL error, a redirect parameter
 *    that only accepts relative paths, a search page that escapes output).
 *
 * Only for tests: the servers listen on 127.0.0.1, on a random port, and the
 * collectors reach them through a guard that accepts nothing else.
 */

export type SandboxApp = "vulnerable" | "hardened";

/** OpenAPI document both apps serve, so the active scan knows its injection points. */
export const SANDBOX_OPENAPI = JSON.stringify({
  openapi: "3.0.0",
  info: { title: "sandbox", version: "1" },
  paths: {
    "/search": { get: { parameters: [{ name: "q", in: "query", schema: { type: "string" } }] } },
    "/item": { get: { parameters: [{ name: "id", in: "query", schema: { type: "string" } }] } },
    "/docs": { get: { parameters: [{ name: "id", in: "query", schema: { type: "string" } }] } },
    "/go": { get: { parameters: [{ name: "next", in: "query", schema: { type: "string" } }] } },
  },
});

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const MYSQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";

function send(res: ServerResponse, status: number, body: string, headers: Record<string, string | string[]> = {}) {
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...headers });
  res.end(body);
}

function vulnerable(req: IncomingMessage, res: ServerResponse) {
  const url = new URL(req.url ?? "/", "http://sandbox");
  const base = {
    server: "Apache/2.4.41 (Ubuntu)",
    "x-powered-by": "PHP/7.4.3",
    // CORS: the received origin, with credentials.
    ...(req.headers.origin ? { "access-control-allow-origin": req.headers.origin, "access-control-allow-credentials": "true" } : {}),
  };
  switch (url.pathname) {
    case "/":
      return send(res, 200, "<!doctype html><html><body>Accueil</body></html>", { ...base, "set-cookie": ["sessionid=abc123; Path=/"] });
    case "/openapi.json":
      return send(res, 200, SANDBOX_OPENAPI, { ...base, "content-type": "application/json" });
    case "/.env":
      return send(res, 200, "DB_PASSWORD=hunter2\nAPI_KEY=abc\n", { ...base, "content-type": "text/plain" });
    case "/.git/HEAD":
      return send(res, 200, "ref: refs/heads/main\n", { ...base, "content-type": "text/plain" });
    case "/search":
      // Reflected without escaping.
      return send(res, 200, `<html><body>Résultats pour ${url.searchParams.get("q") ?? ""}</body></html>`, base);
    case "/item": {
      const id = url.searchParams.get("id") ?? "";
      // The quote breaks the concatenated query.
      return send(res, id.includes("'") ? 500 : 200, id.includes("'") ? MYSQL_ERROR : "<html><body>Article</body></html>", base);
    }
    case "/docs":
      return send(res, 200, "<html><body>Documentation</body></html>", base);
    case "/go":
      // Open redirect: any absolute URL.
      return send(res, 302, "", { ...base, location: url.searchParams.get("next") ?? "/" });
    default:
      return send(res, 404, "Not found", base);
  }
}

const HARDENED_HEADERS = {
  server: "nginx",
  "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

/** A single-page app: every unknown path answers 200 with the same HTML shell. */
const SPA_SHELL =
  "<!doctype html><html><head><script>\nAPI_URL='/api';\nDB_HOST='redacted';\n</script></head><body><div id=app></div></body></html>";

function hardened(req: IncomingMessage, res: ServerResponse) {
  const url = new URL(req.url ?? "/", "http://sandbox");
  const h = HARDENED_HEADERS;
  switch (url.pathname) {
    case "/":
      return send(res, 200, "<!doctype html><html><body>Accueil</body></html>", {
        ...h,
        "set-cookie": ["sessionid=abc123; Path=/; HttpOnly; SameSite=Lax", "theme=dark; Path=/"],
      });
    case "/openapi.json":
      return send(res, 200, SANDBOX_OPENAPI, { ...h, "content-type": "application/json" });
    case "/search":
      return send(res, 200, `<html><body>Résultats pour ${escapeHtml(url.searchParams.get("q") ?? "")}</body></html>`, h);
    case "/item":
      // Parameterised query: a quote is just a character.
      return send(res, 200, "<html><body>Article introuvable</body></html>", h);
    case "/docs":
      // A page ABOUT SQL errors: the text is there whatever the parameter.
      return send(res, 200, `<html><body><h1>Erreurs fréquentes</h1><pre>${MYSQL_ERROR}</pre></body></html>`, h);
    case "/go": {
      const next = url.searchParams.get("next") ?? "/";
      // Relative paths only.
      return send(res, 302, "", { ...h, location: next.startsWith("/") && !next.startsWith("//") ? next : "/" });
    }
    case "/server-status":
      return send(res, 403, "Forbidden", h);
    default:
      return send(res, 200, SPA_SHELL, h);
  }
}

export interface RunningSandbox {
  origin: string;
  close(): Promise<void>;
}

export async function startSandbox(app: SandboxApp): Promise<RunningSandbox> {
  const server: Server = createServer(app === "vulnerable" ? vulnerable : hardened);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** Origin guard of the sandbox: the local apps only. */
export async function sandboxGuard(origin: string): Promise<URL> {
  const url = new URL(origin);
  if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") throw new Error("sandbox_only");
  return url;
}
