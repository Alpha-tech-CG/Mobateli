import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { evaluateWeb, type WebFinding } from "../../analysis/web.js";
import { collectDast } from "../dast-scan.js";
import { collectWeb, localBudget } from "../web-scan.js";
import { SANDBOX_OPENAPI, sandboxGuard, startSandbox, type RunningSandbox } from "./apps.fixture.js";

/**
 * Scanner sandbox: the real Web Shield collectors (passive and active) against
 * a deliberately vulnerable app and its hardened twin. Every expected flaw
 * must be found on the first (no miss), and nothing on the second (no false
 * positive). A new check, or a change to one, must keep both true before it
 * reaches a customer's site.
 *
 * Plain HTTP on 127.0.0.1: the HTTPS-only checks (HSTS, Secure cookies, TLS)
 * are covered by the evaluation tests on recorded observations.
 */

let vulnerable: RunningSandbox;
let hardened: RunningSandbox;
before(async () => {
  [vulnerable, hardened] = await Promise.all([startSandbox("vulnerable"), startSandbox("hardened")]);
});
after(async () => {
  await Promise.all([vulnerable?.close(), hardened?.close()]);
});

const keys = (findings: WebFinding[]) => findings.map((f) => `${f.checkId} ${f.subject ?? ""}`.trim()).sort();

async function scan(origin: string) {
  const opts = { guard: sandboxGuard };
  const { obs } = await collectWeb(origin, localBudget(60, 0), opts);
  const passive = evaluateWeb(obs).findings;
  const active = (await collectDast(origin, SANDBOX_OPENAPI, localBudget(80, 0), opts)).findings;
  return [...passive, ...active];
}

test("sandbox: the vulnerable app — every flaw found, nothing else", async () => {
  const found = keys(await scan(vulnerable.origin));
  assert.deepEqual(found, [
    "DAST_OPEN_REDIRECT /go?next=",
    "DAST_REFLECTED_XSS /search?q=",
    "DAST_SQL_ERROR /item?id=",
    "web.clickjacking x-frame-options",
    "web.cookie_no_samesite sessionid",
    "web.cookie_not_httponly sessionid",
    "web.cors_credentials_any_origin access-control-allow-origin",
    "web.csp_missing content-security-policy",
    "web.nosniff_missing x-content-type-options",
    "web.referrer_policy_missing referrer-policy",
    "web.sensitive_file /.env",
    "web.sensitive_file /.git/HEAD",
    "web.version_disclosure server",
    "web.version_disclosure x-powered-by",
  ]);
});

test("sandbox: the hardened twin — no false positive, traps included", async () => {
  // SPA answering 200 everywhere (with KEY= lines in its HTML), a page that
  // always shows an SQL error, relative-only redirects, escaped search.
  assert.deepEqual(keys(await scan(hardened.origin)), []);
});

test("sandbox: the guard admits the local apps only", async () => {
  await assert.rejects(sandboxGuard("https://example.com"), /sandbox_only/);
  await assert.rejects(collectWeb("http://127.0.0.1:1", localBudget(5, 0)), /https_required/);
});

test("sandbox: the traps are real (the hardened result is not an empty fixture)", async () => {
  const env = await fetch(`${hardened.origin}/.env`);
  assert.equal(env.status, 200, "the SPA answers 200 on /.env");
  assert.match(await env.text(), /^API_URL=/m, "with a KEY= line a naive signature would match");
  const docs = await (await fetch(`${hardened.origin}/docs?id=1`)).text();
  assert.match(docs, /error in your SQL syntax/, "the docs page shows an SQL error whatever the input");
  const go = await fetch(`${hardened.origin}/go?next=/account`, { redirect: "manual" });
  assert.equal(go.headers.get("location"), "/account", "relative redirects still work");
});
