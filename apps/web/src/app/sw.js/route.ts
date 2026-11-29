/**
 * The service worker, served from /sw.js with a version fixed at build time:
 * every deploy changes the file, so browsers see a new worker and the update
 * prompt appears.
 *
 * What it does — and deliberately does not do, for a security product:
 *  - caches only the build's immutable assets (/_next/static, hashed names)
 *    and the offline page with its icons;
 *  - never caches API answers or pages: findings, reports and tokens are
 *    never kept on the device by the worker, and nothing stale is ever shown
 *    as current;
 *  - without network, a navigation shows the offline page instead of the
 *    browser's error;
 *  - a new version waits until the user accepts it (SKIP_WAITING), so an
 *    open form is never reloaded under their feet.
 */

export const dynamic = "force-static";

const VERSION = (process.env.VERCEL_GIT_COMMIT_SHA ?? process.env.BUILD_ID ?? String(Date.now())).slice(0, 12);

const source = `
const VERSION = ${JSON.stringify(VERSION)};
const STATIC_CACHE = "codegate-static-" + VERSION;
const SHELL_CACHE = "codegate-shell-" + VERSION;
const OFFLINE_URL = "/offline";
const SHELL = [OFFLINE_URL, "/logo.webp", "/icons/icon-192.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const shell = await caches.open(SHELL_CACHE);
      await shell.addAll(SHELL);
      // The offline page must also work without network: keep the build
      // assets it references (scripts, styles), or it cannot hydrate.
      const html = await (await shell.match(OFFLINE_URL)).text();
      const assets = [...html.matchAll(/(?:src|href)="(\\/_next\\/static\\/[^"]+)"/g)].map((m) => m[1]);
      await (await caches.open(STATIC_CACHE)).addAll([...new Set(assets)]);
    })(),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keep = new Set([STATIC_CACHE, SHELL_CACHE]);
      for (const key of await caches.keys()) {
        if (key.startsWith("codegate-") && !keep.has(key)) await caches.delete(key);
      }
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("message", (event) => {
  if (event.data === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  // Other origins (the API, fonts): untouched.
  if (url.origin !== self.location.origin) return;

  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req).catch(async () => (await caches.match(OFFLINE_URL, { cacheName: SHELL_CACHE })) ?? Response.error()),
    );
    return;
  }

  if (url.pathname.startsWith("/_next/static/")) {
    event.respondWith(
      (async () => {
        const cache = await caches.open(STATIC_CACHE);
        const hit = await cache.match(req);
        if (hit) return hit;
        const res = await fetch(req);
        if (res.ok) cache.put(req, res.clone());
        return res;
      })(),
    );
    return;
  }

  if (SHELL.includes(url.pathname)) {
    event.respondWith(caches.match(req, { cacheName: SHELL_CACHE }).then((hit) => hit ?? fetch(req)));
  }
});
`;

export function GET() {
  return new Response(source, {
    headers: {
      "content-type": "application/javascript; charset=utf-8",
      // The browser must always check for a new worker.
      "cache-control": "no-cache, no-store, must-revalidate",
      "service-worker-allowed": "/",
    },
  });
}
