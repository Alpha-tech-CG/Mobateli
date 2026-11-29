import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, verify } from "node:crypto";
import { normalizeEvents } from "../analysis/events.js";
import { BUILTIN_RULES, evaluateRule, type DetectionEvent } from "../analysis/detection.js";
import { IdpError, nextLink, oktaClientAssertion, pullEntra, pullOkta, quotaLow, safeOktaNext, testIdp, waitMs, type Fetch, type PullLimits } from "./idp-client.js";

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`../analysis/fixtures/idp/${name}`, import.meta.url), "utf8")) as unknown;
const NOW = new Date("2026-11-28T12:00:00Z");
const LIMITS: PullLimits = { maxPages: 20, maxEvents: 10_000, maxWaitMs: 10_000, reserve: 5 };

// ─── Mappers on documented sample payloads ────────────────────────────────

test("okta: System Log events map to the normalized shape the rules use", () => {
  const { events, rejected } = normalizeEvents("okta", fixture("okta-system-log.json"), NOW);
  assert.equal(rejected.length, 0);
  const [ok, failed, sso, grant, group, stream, token] = events;
  assert.equal(ok!.eventType, "authentication_success");
  assert.equal(ok!.source, "okta");
  assert.equal(ok!.userRef, "john.doe@example.com", "accounts are lower-cased");
  assert.equal(ok!.sourceIp, "203.0.113.10");
  assert.equal(ok!.externalId, "dc9fd3c0-598c-11ef-8478-2b7584bf8d5a");
  assert.match(ok!.message!, /New York, United States/);
  assert.equal(failed!.eventType, "authentication_failed");
  assert.equal(failed!.outcome, "failure");
  assert.equal(failed!.severity, "medium", "WARN");
  assert.match(failed!.message!, /INVALID_CREDENTIALS/);
  assert.equal(sso!.eventType, "authentication_success");
  assert.equal(sso!.hostRef, "Salesforce.com", "the app is the host: BEHAV-002 sees a new app");
  assert.equal(grant!.eventType, "role_granted_admin");
  assert.equal(grant!.userRef, "admin@example.com", "the actor, like CloudTrail");
  assert.match(grant!.message!, /cible : john.doe@example.com/);
  assert.equal(group!.eventType, "user_added_to_admin_group");
  assert.equal(stream!.eventType, "audit_log_disabled");
  assert.equal(stream!.severity, "high");
  assert.equal(token!.eventType, "access_key_created");
  // Credential-looking keys never reach storage.
  assert.equal(JSON.stringify(token!.raw).includes("00abcSECRET"), false);
});

test("entra: sign-ins — success, wrong password, MFA interrupt, smart lockout", () => {
  const { events, rejected } = normalizeEvents("entra_signin", fixture("entra-signins.json"), NOW);
  assert.equal(rejected.length, 0);
  const [ok, bad, mfa, locked] = events;
  assert.equal(ok!.eventType, "authentication_success");
  assert.equal(ok!.userRef, "testcontoso@contoso.com");
  assert.equal(ok!.hostRef, "Graph explorer");
  assert.equal(ok!.externalId, "66ea54eb-6301-4ee5-be62-ff5a759b8100");
  assert.match(ok!.message!, /Redmond, US/);
  assert.equal(bad!.eventType, "authentication_failed");
  assert.equal(bad!.severity, "medium", "risk level during sign-in");
  assert.match(bad!.message!, /code 50126/);
  // An MFA prompt is part of a good login: it must not feed brute-force rules.
  assert.equal(mfa!.eventType, "authentication_interrupted");
  assert.equal(locked!.eventType, "account_locked");
});

test("entra: directory audits — admin role, app secret, CA policy deletion, admin group", () => {
  const { events, rejected } = normalizeEvents("entra_audit", fixture("entra-directory-audits.json"), NOW);
  assert.equal(rejected.length, 0);
  const [role, secret, policy, group] = events;
  assert.equal(role!.eventType, "role_granted_admin");
  assert.equal(role!.userRef, "admin@contoso.com");
  assert.equal(role!.sourceIp, "203.0.113.5");
  assert.match(role!.message!, /Global Administrator/);
  assert.equal(secret!.eventType, "access_key_created");
  assert.equal(secret!.userRef, "automation sp", "an app as initiator");
  assert.equal(policy!.eventType, "security_policy_changed");
  assert.equal(policy!.severity, "medium");
  assert.equal(group!.eventType, "user_added_to_admin_group");
});

test("idp mappers: malformed or stale events are rejected by index, not fatal", () => {
  const okta = normalizeEvents("okta", [{ published: NOW.toISOString() }, { eventType: "user.session.start", published: "2020-01-01T00:00:00Z", uuid: "x" }], NOW);
  assert.deepEqual(okta.rejected.map((r) => r.error), ["eventType_required", "timestamp_out_of_range"]);
  const entra = normalizeEvents("entra_signin", { value: [{ createdDateTime: NOW.toISOString() }] }, NOW);
  assert.deepEqual(entra.rejected.map((r) => r.error), ["status_errorCode_required"]);
});

test("idp events trigger the built-in rules: brute force then success (AUTH-001), admin grant (PRIV-001), log stream off (CLOUD-001)", () => {
  const t0 = new Date("2026-11-28T11:30:00Z").getTime();
  const raw = [
    ...Array.from({ length: 10 }, (_, i) => ({ id: `f${i}`, createdDateTime: new Date(t0 + i * 20_000).toISOString(), userPrincipalName: "Ana@contoso.com", ipAddress: "198.51.100.9", appDisplayName: "Portal", status: { errorCode: 50126 } })),
    { id: "s1", createdDateTime: new Date(t0 + 300_000).toISOString(), userPrincipalName: "ana@contoso.com", ipAddress: "198.51.100.9", appDisplayName: "Portal", status: { errorCode: 0 } },
  ];
  const toDetection = (list: ReturnType<typeof normalizeEvents>["events"]): DetectionEvent[] => list.map((e, i) => ({ ...e, id: e.externalId ?? String(i) }));
  const signIns = toDetection(normalizeEvents("entra_signin", raw, NOW).events);
  const rule = (code: string) => BUILTIN_RULES.find((r) => r.code === code)!;
  const brute = evaluateRule(rule("AUTH-001"), signIns);
  assert.equal(brute.length, 1);
  assert.equal(brute[0]!.groupKey, "sourceIp=198.51.100.9|userRef=ana@contoso.com");
  assert.deepEqual(rule("AUTH-001").mitre, ["T1110"]);

  const okta = toDetection(normalizeEvents("okta", fixture("okta-system-log.json"), NOW).events);
  assert.equal(evaluateRule(rule("PRIV-001"), okta).length, 1, "grant + admin group, same actor");
  assert.equal(evaluateRule(rule("CLOUD-001"), okta).length, 1);
  assert.equal(evaluateRule(rule("CLOUD-002"), okta).length, 1);
});

// ─── HTTP client with a mocked fetch ──────────────────────────────────────

interface Call {
  url: string;
  init: RequestInit | undefined;
}
function mockFetch(handler: (url: string, init: RequestInit | undefined, n: number) => Response): { fetch: Fetch; calls: Call[] } {
  const calls: Call[] = [];
  return {
    calls,
    fetch: async (url, init) => {
      calls.push({ url, init });
      return handler(url, init, calls.length);
    },
  };
}
const jsonRes = (body: unknown, headers: Record<string, string> = {}, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
const header = (init: RequestInit | undefined, name: string) => (init?.headers as Record<string, string> | undefined)?.[name];
const noSleep = async () => undefined;
const okta = { domain: "acme.okta.com", authMode: "api_token" as const };
const oktaEvent = (i: number) => ({ uuid: `u${i}`, eventType: "user.session.start", published: new Date(NOW.getTime() - 3_600_000 + i * 1000).toISOString(), outcome: { result: "SUCCESS" }, actor: { alternateId: "a@b.c" } });

test("okta: since + ASCENDING, follows the next link, keeps the polling link as cursor", async () => {
  const m = mockFetch((url) => {
    const u = new URL(url);
    if (!u.searchParams.has("after"))
      return jsonRes([oktaEvent(1), oktaEvent(2)], { link: `<https://acme.okta.com/api/v1/logs?limit=2>; rel="self", <https://acme.okta.com/api/v1/logs?limit=2&after=c2>; rel="next"`, "x-rate-limit-remaining": "100" });
    // Short page: caught up; Okta still returns a next link for polling.
    return jsonRes([oktaEvent(3)], { link: `<https://acme.okta.com/api/v1/logs?limit=2&after=c3>; rel="next"`, "x-rate-limit-remaining": "99" });
  });
  const r = await pullOkta(okta, "00token-secret-value-xyz", { since: "2026-11-28T10:00:00.000Z" }, { fetch: m.fetch, now: NOW, sleep: noSleep }, { ...LIMITS, pageSize: 2 });
  assert.equal(r.status, "ok");
  assert.equal(r.pages, 2);
  assert.equal(r.batches[0]!.items.length, 3);
  const first = new URL(m.calls[0]!.url);
  assert.equal(first.searchParams.get("since"), "2026-11-28T10:00:00.000Z");
  assert.equal(first.searchParams.get("sortOrder"), "ASCENDING");
  assert.equal(header(m.calls[0]!.init, "authorization"), "SSWS 00token-secret-value-xyz");
  assert.equal(m.calls[0]!.init?.method, "GET");
  assert.equal(r.cursor.next, "https://acme.okta.com/api/v1/logs?limit=2&after=c3");
  assert.equal(r.cursor.since, (oktaEvent(3) as { published: string }).published);

  // Next run resumes from the stored link, not from `since`.
  const m2 = mockFetch(() => jsonRes([], { link: `<https://acme.okta.com/api/v1/logs?limit=2&after=c3>; rel="next"` }));
  const r2 = await pullOkta(okta, "00token-secret-value-xyz", r.cursor, { fetch: m2.fetch, now: NOW }, LIMITS);
  assert.equal(m2.calls[0]!.url, "https://acme.okta.com/api/v1/logs?limit=2&after=c3");
  assert.equal(r2.batches[0]!.items.length, 0);
  assert.deepEqual(r2.cursor, r.cursor, "nothing new: the cursor does not move");
});

test("okta: a next link to another host is ignored (no SSRF through pagination)", async () => {
  const m = mockFetch(() => jsonRes([oktaEvent(1)], { link: `<https://evil.example/api/v1/logs?after=x>; rel="next"` }));
  const r = await pullOkta(okta, "00token-secret-value-xyz", null, { fetch: m.fetch, now: NOW }, { ...LIMITS, pageSize: 1 });
  assert.equal(m.calls.length, 1);
  assert.equal(r.cursor.next, null);
  assert.equal(safeOktaNext("https://acme.okta.com/api/v1/users?after=1", "acme.okta.com"), null);
  assert.equal(safeOktaNext("http://acme.okta.com/api/v1/logs?after=1", "acme.okta.com"), null);
  await assert.rejects(pullOkta({ domain: "169.254.169.254", authMode: "api_token" }, "x".repeat(30), null, { fetch: m.fetch }), (e: unknown) => e instanceof IdpError && e.code === "invalid_domain");
});

test("okta: caps — stops after maxPages and resumes from the link it stopped at", async () => {
  let n = 0;
  const m = mockFetch(() => {
    n++;
    return jsonRes([oktaEvent(2 * n), oktaEvent(2 * n + 1)], { link: `<https://acme.okta.com/api/v1/logs?limit=2&after=p${n}>; rel="next"`, "x-rate-limit-remaining": "500" });
  });
  const r = await pullOkta(okta, "00token-secret-value-xyz", null, { fetch: m.fetch, now: NOW }, { ...LIMITS, maxPages: 3, pageSize: 2 });
  assert.equal(r.status, "partial");
  assert.equal(m.calls.length, 3);
  assert.equal(r.cursor.next, "https://acme.okta.com/api/v1/logs?limit=2&after=p3");
  const first = new URL(m.calls[0]!.url);
  assert.equal(first.searchParams.get("since"), new Date(NOW.getTime() - 7 * 86_400_000).toISOString(), "first pull: 7 days back");
});

test("okta: stops when the shared quota runs low, waits once on a short 429, gives up on a long one", async () => {
  // Low remaining quota.
  const low = mockFetch(() => jsonRes([oktaEvent(1), oktaEvent(2)], { link: `<https://acme.okta.com/api/v1/logs?limit=2&after=q1>; rel="next"`, "x-rate-limit-remaining": "3" }));
  const r1 = await pullOkta(okta, "00token-secret-value-xyz", null, { fetch: low.fetch, now: NOW }, { ...LIMITS, pageSize: 2 });
  assert.equal(r1.status, "rate_limited");
  assert.equal(low.calls.length, 1);
  assert.equal(r1.cursor.next, "https://acme.okta.com/api/v1/logs?limit=2&after=q1", "what was read is kept");

  // 429 with a reset 2 s away: one wait, then success.
  const waits: number[] = [];
  const reset = String(Math.floor(NOW.getTime() / 1000) + 2);
  const short = mockFetch((_u, _i, call) => (call === 1 ? jsonRes({ errorCode: "E0000047" }, { "x-rate-limit-reset": reset }, 429) : jsonRes([oktaEvent(1)])));
  const r2 = await pullOkta(okta, "00token-secret-value-xyz", null, { fetch: short.fetch, now: NOW, sleep: async (ms) => void waits.push(ms) }, LIMITS);
  assert.deepEqual(waits, [2000]);
  assert.equal(r2.status, "ok");
  assert.equal(r2.batches[0]!.items.length, 1);

  // 429 with a 60 s wait: stop now, the cursor stays where it was.
  const long = mockFetch(() => jsonRes({}, { "retry-after": "60" }, 429));
  const before = { since: "2026-11-28T09:00:00.000Z", next: "https://acme.okta.com/api/v1/logs?after=keep" };
  const r3 = await pullOkta(okta, "00token-secret-value-xyz", before, { fetch: long.fetch, now: NOW, sleep: noSleep }, LIMITS);
  assert.equal(r3.status, "rate_limited");
  assert.deepEqual(r3.cursor, before);
  assert.equal(long.calls.length, 1);
});

test("okta: bad token is an auth error with Okta's code, never the token", async () => {
  const m = mockFetch(() => jsonRes({ errorCode: "E0000011", errorSummary: "Invalid token provided" }, {}, 401));
  await assert.rejects(pullOkta(okta, "00token-secret-value-xyz", null, { fetch: m.fetch, now: NOW }), (e: unknown) => {
    assert.ok(e instanceof IdpError);
    assert.equal(e.code, "auth_failed");
    assert.match(e.message, /E0000011/);
    assert.equal(e.message.includes("00token"), false);
    return true;
  });
});

test("okta oauth: private_key_jwt assertion, only okta.logs.read requested, broader token refused", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const jwt = oktaClientAssertion("0oaclient123", "https://acme.okta.com/oauth2/v1/token", pem, "kid1", NOW);
  const [h, p, s] = jwt.split(".");
  assert.ok(verify("RSA-SHA256", Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s!, "base64url")));
  const claims = JSON.parse(Buffer.from(p!, "base64url").toString());
  assert.equal(claims.iss, "0oaclient123");
  assert.equal(claims.aud, "https://acme.okta.com/oauth2/v1/token");
  assert.equal(JSON.parse(Buffer.from(h!, "base64url").toString()).kid, "kid1");

  const settings = { domain: "acme.okta.com", authMode: "oauth" as const, clientId: "0oaclient123" };
  let tokenBody = "";
  const m = mockFetch((url, init) => {
    if (url.endsWith("/oauth2/v1/token")) {
      tokenBody = String(init?.body);
      return jsonRes({ access_token: "at-1", token_type: "Bearer", scope: "okta.logs.read" });
    }
    return jsonRes([]);
  });
  await pullOkta(settings, pem, null, { fetch: m.fetch, now: NOW }, LIMITS);
  const params = new URLSearchParams(tokenBody);
  assert.equal(params.get("scope"), "okta.logs.read");
  assert.equal(params.get("grant_type"), "client_credentials");
  assert.equal(header(m.calls[1]!.init, "authorization"), "Bearer at-1");

  const broad = mockFetch(() => jsonRes({ access_token: "at-2", scope: "okta.logs.read okta.users.manage" }));
  await assert.rejects(pullOkta(settings, pem, null, { fetch: broad.fetch, now: NOW }), (e: unknown) => e instanceof IdpError && e.code === "excessive_permissions");
});

// Graph tokens: claims only, the signature is irrelevant to the client.
const graphToken = (roles: string[]) => `h.${Buffer.from(JSON.stringify({ roles })).toString("base64url")}.s`;
const entra = { tenantId: "11111111-2222-3333-4444-555555555555", clientId: "66666666-7777-8888-9999-000000000000" };

test("entra: client credentials, $filter ge since (with overlap), @odata.nextLink pagination for both logs", async () => {
  const m = mockFetch((url) => {
    if (url.startsWith("https://login.microsoftonline.com/")) return jsonRes({ access_token: graphToken(["AuditLog.Read.All", "Directory.Read.All"]), token_type: "Bearer" });
    if (url.includes("/signIns?$filter")) return jsonRes({ value: [{ id: "s1", createdDateTime: "2026-11-28T11:30:00Z" }], "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=abc" });
    if (url.includes("/signIns?$skiptoken")) return jsonRes({ value: [{ id: "s0", createdDateTime: "2026-11-28T11:00:00Z" }] });
    return jsonRes({ value: [{ id: "a1", activityDateTime: "2026-11-28T11:20:00Z" }] });
  });
  const cursor = { signIns: { since: "2026-11-28T10:00:00.000Z" }, audits: { since: "2026-11-28T10:00:00.000Z" } };
  const r = await pullEntra(entra, "client-secret-value", cursor, { fetch: m.fetch, now: NOW }, LIMITS);
  assert.equal(r.status, "ok");
  const token = m.calls[0]!;
  assert.equal(token.url, `https://login.microsoftonline.com/${entra.tenantId}/oauth2/v2.0/token`);
  assert.equal(new URLSearchParams(String(token.init?.body)).get("scope"), "https://graph.microsoft.com/.default");
  assert.match(decodeURIComponent(m.calls[1]!.url), /signIns\?\$filter=createdDateTime ge 2026-11-28T09:45:00.000Z&\$top=500/);
  assert.match(decodeURIComponent(m.calls[3]!.url), /directoryAudits\?\$filter=activityDateTime ge 2026-11-28T09:45:00.000Z/);
  assert.ok(m.calls.slice(1).every((c) => c.init?.method === "GET"));
  assert.deepEqual(r.cursor.signIns, { since: "2026-11-28T11:30:00Z", next: null, pendingSince: null });
  assert.equal(r.cursor.audits.since, "2026-11-28T11:20:00Z");
  assert.deepEqual(r.batches.map((b) => [b.format, b.items.length]), [["entra_signin", 2], ["entra_audit", 1]]);
});

test("entra: a capped run keeps since and resumes the pagination; done, since jumps to the newest seen", async () => {
  const pages = (url: string) => {
    if (url.startsWith("https://login")) return jsonRes({ access_token: graphToken(["AuditLog.Read.All"]) });
    if (url.includes("directoryAudits")) return jsonRes({ value: [] });
    if (url.includes("skiptoken=2")) return jsonRes({ value: [{ id: "old", createdDateTime: "2026-11-28T10:30:00Z" }] });
    return jsonRes({ value: [{ id: "new", createdDateTime: "2026-11-28T11:50:00Z" }], "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=2" });
  };
  const start = { signIns: { since: "2026-11-28T10:00:00.000Z" }, audits: { since: "2026-11-28T10:00:00.000Z" } };
  const r1 = await pullEntra(entra, "client-secret-value", start, { fetch: mockFetch(pages).fetch, now: NOW }, { ...LIMITS, maxPages: 2 });
  assert.equal(r1.status, "partial");
  assert.deepEqual(r1.cursor.signIns, { since: "2026-11-28T10:00:00.000Z", next: "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=2", pendingSince: "2026-11-28T11:50:00Z" });
  const m2 = mockFetch(pages);
  const r2 = await pullEntra(entra, "client-secret-value", r1.cursor, { fetch: m2.fetch, now: NOW }, { ...LIMITS, maxPages: 2 });
  assert.equal(m2.calls[1]!.url, "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=2");
  assert.deepEqual(r2.cursor.signIns, { since: "2026-11-28T11:50:00Z", next: null, pendingSince: null });
});

test("entra: 429 Retry-After — sign-ins stop, audits wait for the next run; nextLink off Graph refused", async () => {
  const m = mockFetch((url) => (url.startsWith("https://login") ? jsonRes({ access_token: graphToken(["AuditLog.Read.All"]) }) : jsonRes({ error: { code: "TooManyRequests" } }, { "retry-after": "120" }, 429)));
  const start = { signIns: { since: "2026-11-28T10:00:00.000Z" }, audits: { since: "2026-11-28T10:00:00.000Z" } };
  const r = await pullEntra(entra, "client-secret-value", start, { fetch: m.fetch, now: NOW, sleep: noSleep }, LIMITS);
  assert.equal(r.status, "rate_limited");
  assert.equal(m.calls.length, 2, "token + one throttled call, no audit call");
  assert.equal(r.cursor.signIns.since, start.signIns.since);
  assert.deepEqual(r.cursor.audits, start.audits);

  const evil = mockFetch((url) =>
    url.startsWith("https://login") ? jsonRes({ access_token: graphToken(["AuditLog.Read.All"]) }) : jsonRes({ value: [], "@odata.nextLink": "https://evil.example/v1.0/auditLogs/signIns?$skiptoken=1" }),
  );
  await pullEntra(entra, "client-secret-value", start, { fetch: evil.fetch, now: NOW }, LIMITS);
  assert.equal(evil.calls.some((c) => c.url.includes("evil.example")), false);
});

test("entra: an app with write permissions is refused before any log is read", async () => {
  const m = mockFetch(() => jsonRes({ access_token: graphToken(["AuditLog.Read.All", "User.ReadWrite.All"]) }));
  await assert.rejects(pullEntra(entra, "client-secret-value", null, { fetch: m.fetch, now: NOW }), (e: unknown) => e instanceof IdpError && e.code === "excessive_permissions" && /User.ReadWrite.All/.test(e.message));
  assert.equal(m.calls.length, 1);
  const bad = mockFetch(() => jsonRes({ error: "invalid_client" }, {}, 401));
  await assert.rejects(pullEntra(entra, "wrong", null, { fetch: bad.fetch, now: NOW }), (e: unknown) => e instanceof IdpError && e.code === "auth_failed");
});

test("connection test reads one event per log and reports the granted roles", async () => {
  const m = mockFetch((url) => (url.startsWith("https://login") ? jsonRes({ access_token: graphToken(["AuditLog.Read.All"]) }) : jsonRes({ value: [{ id: "x" }] })));
  const r = await testIdp("entra", entra, "client-secret-value", { fetch: m.fetch, now: NOW });
  assert.deepEqual(r.streams, [{ name: "Connexions", sample: 1 }, { name: "Audit de l'annuaire", sample: 1 }]);
  assert.deepEqual(r.roles, ["AuditLog.Read.All"]);
  assert.ok(m.calls.slice(1).every((c) => c.url.includes("$top=1")));
  const o = mockFetch(() => jsonRes([oktaEvent(1)]));
  const ro = await testIdp("okta", okta, "00token-secret-value-xyz", { fetch: o.fetch, now: NOW });
  assert.deepEqual(ro.streams, [{ name: "System Log", sample: 1 }]);
  assert.match(o.calls[0]!.url, /limit=1/);
});

test("rate-limit helpers", () => {
  assert.equal(waitMs(new Headers({ "retry-after": "3" }), NOW), 3000);
  assert.equal(waitMs(new Headers({ "x-rate-limit-reset": String(NOW.getTime() / 1000 + 5) }), NOW), 5000);
  assert.equal(waitMs(new Headers(), NOW), 60_000);
  assert.equal(quotaLow(new Headers({ "x-rate-limit-remaining": "5" }), 5), true);
  assert.equal(quotaLow(new Headers({ "x-rate-limit-remaining": "6" }), 5), false);
  assert.equal(quotaLow(new Headers(), 5), false);
  assert.equal(nextLink(`<https://a/x?after=1>; rel="self", <https://a/x?after=2>; rel="next"`), "https://a/x?after=2");
  assert.equal(nextLink(null), null);
});
