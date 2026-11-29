import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { FILTERED, scrubEvent, scrubString } from "./scrub.js";

/**
 * §10.3: no secret in logs, traces or error messages. Each case is a shape
 * that really reaches an error report: request metadata, exception messages,
 * breadcrumbs, extra context.
 */

test("drops the request body, cookies and every non-whitelisted header", () => {
  const event = {
    request: {
      method: "POST",
      url: "https://api.codegate.test/v1/auth/login",
      data: '{"email":"a@b.c","password":"hunter2"}',
      cookies: { session: "abc" },
      headers: {
        Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX3Zh",
        Cookie: "cg_session=abc",
        "X-Hub-Signature-256": "sha256=deadbeef",
        "X-Gitlab-Token": "gitlab-webhook-token",
        "x-api-key": "cgk_abcdefghijklmnopqrstuvwxyz",
        "user-agent": "GitHub-Hookshot/abc",
        "content-type": "application/json",
      },
    },
  };
  const out = scrubEvent(event);
  assert.equal(out.request.data, undefined);
  assert.equal(out.request.cookies, undefined);
  assert.deepEqual(out.request.headers, { "user-agent": "GitHub-Hookshot/abc", "content-type": "application/json" });
  assert.equal(out.request.method, "POST");
  // Input untouched: the scrubber returns a copy.
  assert.ok(event.request.data.includes("hunter2"));
});

test("replaces values under secret-named keys, at any depth", () => {
  const out = scrubEvent({
    extra: {
      password: "hunter2",
      nested: { apiKey: "k", api_key: "k", githubToken: "t", clientSecret: "s", privateKey: "p", webhookSecret: "w" },
      list: [{ accessToken: "t" }],
      rule: "sql-injection",
    },
  });
  assert.equal(out.extra.password, FILTERED);
  for (const v of Object.values(out.extra.nested)) assert.equal(v, FILTERED);
  assert.equal(out.extra.list[0]?.accessToken, FILTERED);
  assert.equal(out.extra.rule, "sql-injection");
});

test("masks secret shapes inside exception messages", () => {
  const cases: [string, string][] = [
    ["GitHub said 401 for token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"],
    ["fine-grained github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "github_pat_"],
    ["gitlab glpat-abcdefghijklmnopqrstu rejected", "glpat-"],
    ["AWS key AKIAIOSFODNN7EXAMPLE leaked", "AKIA"],
    ["slack xoxb-1234567890-abcdefghij", "xoxb-"],
    ["stripe sk_test_abcdefghijklmnop", "sk_test_"],
    ["google AIzaSyA-abcdefghijklmnopqrstuvwxyz012345", "AIza"],
    ["jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX3Zh", "eyJ"],
    ["header Authorization: Bearer abcdef0123456789", "abcdef0123456789"],
    ["Can't reach postgres://codegate:s3cr3t@db.internal:5432/codegate", "s3cr3t"],
    ["GET https://x.test/cb?code=oauthcode123&state=xyz&page=2", "oauthcode123"],
    ["key cgk_abcdefghijklmnopqrstuvwxyz0123 is revoked", "cgk_"],
  ];
  for (const [message, secret] of cases) {
    const out = scrubEvent({ exception: { values: [{ type: "Error", value: message }] } });
    const value = out.exception.values[0]?.value ?? "";
    assert.ok(!value.includes(secret), `${secret} leaked: ${value}`);
    assert.ok(value.includes(FILTERED), value);
  }
});

test("keeps what is useful to debug: scheme, host, harmless query params", () => {
  assert.equal(
    scrubString("Can't reach postgres://u:p@db.internal:5432/x"),
    `Can't reach postgres://${FILTERED}@db.internal:5432/x`,
  );
  assert.equal(scrubString("https://x.test/a?page=2&token=abc"), `https://x.test/a?page=2&token=${FILTERED}`);
  assert.equal(scrubString("Unique constraint failed on the fields: (`email`)"), "Unique constraint failed on the fields: (`email`)");
});

test("masks a PEM private key, even truncated", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
  assert.equal(scrubString(`bad key ${pem} here`), `bad key ${FILTERED} here`);
  assert.equal(scrubString("-----BEGIN PRIVATE KEY-----\nMIIEow"), FILTERED);
});

test("keeps only the user id; drops stack-frame local variables", () => {
  const out = scrubEvent({
    user: { id: "u-1", email: "dev@example.com", ip_address: "203.0.113.4" },
    exception: { values: [{ stacktrace: { frames: [{ function: "login", vars: { password: "hunter2" } }] } }] },
  });
  assert.deepEqual(out.user, { id: "u-1" });
  const frame = out.exception.values[0]?.stacktrace.frames[0];
  assert.equal(frame?.function, "login");
  assert.equal((frame as { vars?: unknown } | undefined)?.vars, undefined);
});

test("scrubs breadcrumbs (URLs, console messages) and survives cycles", () => {
  const crumb: Record<string, unknown> = {
    category: "console",
    message: "retrying with Bearer abcdefghijklmnop",
  };
  crumb.self = crumb;
  const out = scrubEvent(crumb) as Record<string, unknown>;
  assert.equal(out.message, `retrying with Bearer ${FILTERED}`);
  assert.equal(out.self, FILTERED);
});

test("the web app's copy of the scrubber is identical (it deploys outside the workspace)", () => {
  const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  assert.equal(read("../../../../web/src/lib/sentry-scrub.ts"), read("./scrub.ts"));
});
