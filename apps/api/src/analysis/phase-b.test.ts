import { test } from "node:test";
import assert from "node:assert/strict";
import { createSign, generateKeyPairSync, sign as signRaw } from "node:crypto";
import { evaluateWeb, type WebObservations } from "./web.js";
import { analyzeOpenApi, OpenApiError, parseOpenApi } from "./openapi.js";
import { analyzeIac } from "./iac.js";
import type { AddedLine } from "./diff.js";
import { subdomainsFromCt } from "../lib/ct-discovery.js";
import { allowedEmail, newLogin, OidcError, openState, verifyIdToken } from "../lib/oidc.js";
import { inWindow } from "../lib/web-scan.js";

// ─── Web Shield ───────────────────────────────────────────────────────────

const hardened: WebObservations = {
  origin: "https://app.example.com",
  main: {
    status: 200,
    finalUrl: "https://app.example.com/",
    headers: {
      "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
      "strict-transport-security": "max-age=63072000; includeSubDomains",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      server: "nginx",
    },
    setCookies: ["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
  },
  plainHttp: { reachable: true, redirectsToHttps: true, status: 301 },
  cors: { probeOrigin: "https://cors-probe.codegate.invalid", allowOrigin: null, allowCredentials: false },
  tls: { protocol: "TLSv1.3", legacyAccepted: { tls10: false, tls11: false }, authorized: true, authorizationError: null, certDaysLeft: 80, selfSigned: false, issuer: "Let's Encrypt" },
  paths: [{ path: "/.env", status: 404, matched: false, signature: null }],
};

test("web: a hardened site has no finding and scores 100", () => {
  const r = evaluateWeb(hardened);
  assert.deepEqual(r.findings, []);
  assert.equal(r.score, 100);
});

test("web: missing headers, weak cookies, CORS, HTTP and TLS problems are all reported", () => {
  const r = evaluateWeb({
    ...hardened,
    main: {
      ...hardened.main!,
      headers: { server: "Apache/2.4.41 (Ubuntu)", "x-powered-by": "Express" },
      setCookies: ["connect.sid=s%3A; Path=/", "theme=dark; Path=/; Secure"],
    },
    plainHttp: { reachable: true, redirectsToHttps: false, status: 200 },
    cors: { probeOrigin: "https://cors-probe.codegate.invalid", allowOrigin: "https://cors-probe.codegate.invalid", allowCredentials: true },
    tls: { ...hardened.tls!, legacyAccepted: { tls10: true, tls11: true }, certDaysLeft: 9 },
    paths: [
      { path: "/.env", status: 200, matched: true, signature: "contenu caractéristique reconnu" },
      { path: "/.git/HEAD", status: 200, matched: false, signature: null },
    ],
  });
  const ids = r.findings.map((f) => f.checkId);
  for (const id of [
    "web.csp_missing",
    "web.hsts_missing",
    "web.nosniff_missing",
    "web.clickjacking",
    "web.referrer_policy_missing",
    "web.version_disclosure",
    "web.cookie_not_secure",
    "web.cookie_not_httponly",
    "web.cookie_no_samesite",
    "web.cors_credentials_any_origin",
    "web.http_no_redirect",
    "tls.cert_expiring",
    "tls.legacy_protocol",
    "web.sensitive_file",
  ]) {
    assert.ok(ids.includes(id), `${id} expected`);
  }
  assert.equal(r.findings.filter((f) => f.checkId === "web.version_disclosure").length, 1, "Express without a version is not a disclosure");
  assert.equal(r.findings.filter((f) => f.checkId === "web.sensitive_file").length, 1, "an unmatched 200 (soft 404) is not exposure");
  assert.equal(r.findings.find((f) => f.checkId === "web.sensitive_file")!.severity, "critical");
  assert.equal(r.findings.filter((f) => f.subject === "theme").length, 0, "a non-session cookie with Secure is fine");
  assert.ok(r.score < 30);
});

test("web: CSP with unsafe-inline and no nonce, short HSTS, expired and mismatched certificates", () => {
  const r = evaluateWeb({
    ...hardened,
    main: {
      ...hardened.main!,
      headers: {
        ...hardened.main!.headers,
        "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=600",
      },
    },
    tls: { ...hardened.tls!, authorized: false, authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID", certDaysLeft: 40 },
  });
  assert.deepEqual(r.findings.map((f) => f.checkId).sort(), ["tls.hostname_mismatch", "web.csp_unsafe_inline", "web.hsts_short"]);
  // With verification on, an expired certificate is known by its error code only.
  const expired = evaluateWeb({ ...hardened, tls: { ...hardened.tls!, certDaysLeft: null, authorized: false, authorizationError: "CERT_HAS_EXPIRED" } });
  assert.deepEqual(expired.findings.map((f) => [f.checkId, f.severity, f.evidence]), [["tls.cert_expired", "critical", "CERT_HAS_EXPIRED"]]);
  const selfSigned = evaluateWeb({ ...hardened, tls: { ...hardened.tls!, certDaysLeft: null, authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT", selfSigned: true } });
  assert.deepEqual(selfSigned.findings.map((f) => [f.checkId, f.title]), [["tls.untrusted", "Certificat TLS auto-signé"]]);
});

test("web: a wildcard CORS without credentials is low, not high", () => {
  const r = evaluateWeb({ ...hardened, cors: { probeOrigin: "https://cors-probe.codegate.invalid", allowOrigin: "*", allowCredentials: false } });
  assert.deepEqual(r.findings.map((f) => [f.checkId, f.severity]), [["web.cors_permissive", "low"]]);
});

test("scan window: inclusive start, exclusive end, wraps midnight", () => {
  const at = (h: number) => new Date(Date.UTC(2026, 10, 28, h, 30));
  assert.equal(inWindow(null, null, at(3)), true);
  assert.equal(inWindow(1, 5, at(1)), true);
  assert.equal(inWindow(1, 5, at(5)), false);
  assert.equal(inWindow(22, 4, at(23)), true);
  assert.equal(inWindow(22, 4, at(2)), true);
  assert.equal(inWindow(22, 4, at(12)), false);
});

// ─── OpenAPI ──────────────────────────────────────────────────────────────

test("openapi: unauthenticated writes, admin routes, plain HTTP, key in query, unbounded strings", () => {
  const doc = parseOpenApi(
    JSON.stringify({
      openapi: "3.0.3",
      servers: [{ url: "http://api.example.com" }, { url: "http://localhost:3000" }],
      components: {
        securitySchemes: { key: { type: "apiKey", in: "query", name: "api_key" } },
        schemas: { Comment: { type: "object", properties: { text: { type: "string" }, id: { type: "string", format: "uuid" } } } },
      },
      paths: {
        "/comments": {
          get: { responses: {} },
          post: { requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/Comment" } } } }, responses: {} },
        },
        "/admin/users": { get: { responses: {} } },
        "/me": { get: { security: [{ key: [] }], responses: {} } },
      },
    }),
  );
  const r = analyzeOpenApi(doc);
  assert.equal(r.operations, 4);
  assert.equal(r.anonymous, 3);
  const ids = r.findings.map((f) => f.checkId);
  assert.deepEqual(ids.sort(), ["api.key_in_query", "api.plain_http_server", "api.unauthenticated_sensitive", "api.unauthenticated_write", "api.unbounded_input"].sort());
  assert.match(r.findings.find((f) => f.checkId === "api.plain_http_server")!.evidence!, /api\.example\.com/);
  assert.doesNotMatch(r.findings.find((f) => f.checkId === "api.plain_http_server")!.evidence!, /localhost/);
});

test("openapi: global security covers operations; no scheme at all is high", () => {
  const secured = analyzeOpenApi(
    parseOpenApi(
      JSON.stringify({
        openapi: "3.1.0",
        security: [{ bearer: [] }],
        components: { securitySchemes: { bearer: { type: "http", scheme: "bearer" } } },
        paths: { "/items": { post: { responses: {} } }, "/health": { get: { security: [], responses: {} } } },
      }),
    ),
  );
  assert.equal(secured.anonymous, 1, "an explicit empty security list opts out");
  assert.deepEqual(secured.findings, []);
  const none = analyzeOpenApi(parseOpenApi(JSON.stringify({ swagger: "2.0", paths: { "/x": { get: {} } } })));
  assert.deepEqual(none.findings.map((f) => f.checkId), ["api.no_security_scheme"]);
});

test("openapi: non-OpenAPI and malformed documents are refused with a clear code", () => {
  assert.throws(() => parseOpenApi('{"hello": 1}'), (e: unknown) => e instanceof OpenApiError && e.message === "not_openapi");
  assert.throws(() => parseOpenApi('{"openapi": '), (e: unknown) => e instanceof OpenApiError && e.message === "invalid_json");
  assert.throws(() => parseOpenApi("openapi: 3.0.0\npaths: [unclosed"), (e: unknown) => e instanceof OpenApiError && e.message === "invalid_yaml");
  assert.throws(() => parseOpenApi("hello: world\n"), (e: unknown) => e instanceof OpenApiError && e.message === "not_openapi");
});

const YAML_SPEC = [
  "openapi: 3.0.3",
  "info: { title: shop, version: '1' }",
  "servers:",
  "  - url: http://api.shop.example",
  "paths:",
  "  /orders:",
  "    post:",
  "      responses: { '200': { description: ok } }",
  "  /admin/users:",
  "    get:",
  "      responses: { '200': { description: ok } }",
  "",
].join("\n");

test("openapi: a YAML document gives the same findings as its JSON twin", () => {
  const json = JSON.stringify({
    openapi: "3.0.3",
    info: { title: "shop", version: "1" },
    servers: [{ url: "http://api.shop.example" }],
    paths: { "/orders": { post: { responses: { "200": { description: "ok" } } } }, "/admin/users": { get: { responses: { "200": { description: "ok" } } } } },
  });
  const fromYaml = analyzeOpenApi(parseOpenApi(YAML_SPEC));
  const fromJson = analyzeOpenApi(parseOpenApi(json));
  assert.deepEqual(fromYaml.findings.map((f) => f.checkId).sort(), fromJson.findings.map((f) => f.checkId).sort());
  assert.ok(fromYaml.findings.some((f) => f.checkId === "api.plain_http_server"));
  // Swagger 2 in YAML, with leading comments and a document marker.
  const swagger = parseOpenApi("# exported by the gateway\n---\nswagger: '2.0'\npaths:\n  /x:\n    get: {}\n");
  assert.equal(swagger.swagger, "2.0");
});

test("openapi YAML: data only — alias bombs, custom tags and duplicate keys are refused", () => {
  // "Billion laughs": each level multiplies the previous one by ten.
  const bomb = ["openapi: 3.0.0", "a: &a [x, x, x, x, x, x, x, x, x, x]"];
  for (let i = 1; i <= 9; i++) bomb.push(`l${i}: &l${i} [${Array(10).fill(i === 1 ? "*a" : `*l${i - 1}`).join(", ")}]`);
  bomb.push("paths: {}");
  assert.throws(() => parseOpenApi(bomb.join("\n")), (e: unknown) => e instanceof OpenApiError && e.message === "invalid_yaml");
  // Language-specific tags are never constructed: the value stays a plain string.
  const tagged = parseOpenApi("openapi: 3.0.0\nx: !!js/function 'function(){}'\npaths: {}\n");
  assert.equal(typeof tagged.x, "string");
  // Two values for one key: ambiguous, refused.
  assert.throws(() => parseOpenApi("openapi: 3.0.0\npaths: {}\npaths: {}\n"), (e: unknown) => e instanceof OpenApiError && e.message === "invalid_yaml");
  // Dates and other YAML 1.1 types stay plain strings (core schema).
  const doc = parseOpenApi("openapi: 3.0.0\ninfo: { version: 2024-01-01 }\npaths: {}\n");
  assert.equal((doc.info as { version: unknown }).version, "2024-01-01");
});

// ─── IaC ──────────────────────────────────────────────────────────────────

const file = (path: string, text: string): AddedLine[] => text.split("\n").map((content, i) => ({ file: path, line: i + 1, content }));
const ids = (lines: AddedLine[]) => analyzeIac(lines).map((f) => f.ruleId);

test("terraform: open admin port is critical; HTTPS to the world is not reported", () => {
  const tf = `resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`;
  const found = analyzeIac(file("infra/main.tf", tf));
  assert.deepEqual(found.map((f) => [f.ruleId, f.line, f.severity]), [["IAC_OPEN_ADMIN_PORT", 6, "critical"]]);
  assert.match(found[0]!.title, /SSH \(22\)/);
});

test("terraform: public bucket, disabled access block, unencrypted and public DB, IAM wildcards, secrets, IMDSv1", () => {
  const tf = `resource "aws_s3_bucket_acl" "a" { acl = "public-read" }
resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls = false
}
resource "aws_db_instance" "db" {
  storage_encrypted   = false
  publicly_accessible = true
  password            = "Sup3rS3cret!"
}
data "aws_iam_policy_document" "p" {
  statement {
    actions = ["*"]
    principals {
      identifiers = ["*"]
    }
  }
}
resource "aws_instance" "i" {
  metadata_options { http_tokens = "optional" }
}
variable "db_password" { default = "" }
resource "aws_db_instance" "ok" { password = var.db_password }`;
  assert.deepEqual(ids(file("main.tf", tf)), [
    "IAC_PUBLIC_BUCKET",
    "IAC_PUBLIC_ACCESS_BLOCK_DISABLED",
    "IAC_UNENCRYPTED_STORAGE",
    "IAC_PUBLIC_DATABASE",
    "IAC_HARDCODED_SECRET",
    "IAC_IAM_WILDCARD_ACTION",
    "IAC_PUBLIC_PRINCIPAL",
    "IAC_IMDSV1_ALLOWED",
  ]);
});

test("kubernetes: privileged, escalation, host namespaces, hostPath, root, caps, image, env secret, cluster-admin", () => {
  const deploy = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: ghcr.io/acme/api:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities:
              add: ["NET_BIND_SERVICE", "SYS_ADMIN"]
          env:
            - name: DB_PASSWORD
              value: "hunter2-prod"
            - name: LOG_LEVEL
              value: "debug"
      volumes:
        - name: sock
          hostPath:
            path: /var/run/docker.sock`;
  const found = analyzeIac(file("k8s/api.yaml", deploy));
  assert.deepEqual(found.map((f) => f.ruleId), [
    "K8S_HOST_NAMESPACE",
    "K8S_UNPINNED_IMAGE",
    "K8S_PRIVILEGED_CONTAINER",
    "K8S_ALLOW_PRIVILEGE_ESCALATION",
    "K8S_RUN_AS_ROOT",
    "K8S_DANGEROUS_CAPABILITY",
    "K8S_SECRET_IN_ENV_VALUE",
    "K8S_HOSTPATH_MOUNT",
  ]);
  assert.equal(found.find((f) => f.ruleId === "K8S_HOSTPATH_MOUNT")!.severity, "high", "docker.sock is a sensitive host path");
  assert.match(found.find((f) => f.ruleId === "K8S_DANGEROUS_CAPABILITY")!.title, /SYS_ADMIN/);
  assert.doesNotMatch(found.find((f) => f.ruleId === "K8S_DANGEROUS_CAPABILITY")!.title, /NET_BIND/);

  const binding = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
roleRef:
  kind: ClusterRole
  name: cluster-admin`;
  assert.deepEqual(ids(file("rbac.yaml", binding)), ["K8S_CLUSTER_ADMIN_BINDING"]);
});

test("kubernetes: a hardened pod and non-Kubernetes YAML produce nothing", () => {
  const pod = `apiVersion: v1
kind: Pod
spec:
  containers:
    - name: web
      image: nginx@sha256:${"a".repeat(64)}
      securityContext:
        runAsNonRoot: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      env:
        - name: API_TOKEN
          valueFrom:
            secretKeyRef: { name: api, key: token }`;
  assert.deepEqual(ids(file("deploy/pod.yaml", pod)), []);
  assert.deepEqual(ids(file(".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: npm\n    privileged: true")), []);
});

test("cloudformation: public bucket and open SSH", () => {
  const cfn = `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0`;
  assert.deepEqual(ids(file("stack.yaml", cfn)), ["IAC_PUBLIC_BUCKET", "IAC_OPEN_ADMIN_PORT"]);
});

// ─── Certificate Transparency ─────────────────────────────────────────────

test("CT: only names under the verified host, wildcards folded, junk dropped", () => {
  const names = subdomainsFromCt("app.example.com", [
    { name_value: "app.example.com\n*.app.example.com" },
    { name_value: "api.app.example.com\nstaging.api.app.example.com" },
    { name_value: "example.com\nother.example.com\nevil-app.example.com" },
    { name_value: "bad_name.app.example.com" },
  ]);
  assert.deepEqual(names, ["api.app.example.com", "staging.api.app.example.com"]);
});

// ─── OIDC ─────────────────────────────────────────────────────────────────

const KEY = Buffer.alloc(32, 7).toString("base64");
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig" };

function idToken(claims: Record<string, unknown>, header: Record<string, unknown> = { alg: "RS256", kid: "k1" }): string {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const s = createSign("sha256").update(`${h}.${p}`).sign(privateKey).toString("base64url");
  return `${h}.${p}.${s}`;
}

const now = Date.UTC(2026, 10, 28, 12, 0);
const good = { iss: "https://idp.example.com", aud: "client-1", sub: "u1", nonce: "n1", exp: now / 1000 + 300, iat: now / 1000, email: "Ana@Acme.io", email_verified: true };
const expected = { issuer: "https://idp.example.com", clientId: "client-1", nonce: "n1", now };

test("oidc: a valid ID token is accepted; e-mail is normalised and domain-checked", () => {
  const claims = verifyIdToken(idToken(good), [jwk], expected);
  assert.equal(allowedEmail(claims, ["acme.io"]), "ana@acme.io");
  assert.throws(() => allowedEmail(claims, ["other.io"]), (e: unknown) => e instanceof OidcError && e.message === "domain_not_allowed");
  assert.throws(() => allowedEmail({ ...claims, email_verified: false }, []), (e: unknown) => e instanceof OidcError && e.message === "email_not_verified");
});

test("oidc: wrong issuer, audience, nonce, expiry, signature and algorithm are refused", () => {
  const reject = (token: string, code: string) =>
    assert.throws(() => verifyIdToken(token, [jwk], expected), (e: unknown) => e instanceof OidcError && e.message === code, code);
  reject(idToken({ ...good, iss: "https://evil.example.com" }), "wrong_issuer");
  reject(idToken({ ...good, aud: "other" }), "wrong_audience");
  reject(idToken({ ...good, nonce: "replayed" }), "wrong_nonce");
  reject(idToken({ ...good, exp: now / 1000 - 600 }), "id_token_expired");
  const forged = idToken(good).split(".");
  forged[1] = Buffer.from(JSON.stringify({ ...good, email: "admin@acme.io" })).toString("base64url");
  reject(forged.join("."), "bad_signature");
  // `alg: none` and HMAC are never accepted, whatever the key set.
  const none = `${Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url")}.${Buffer.from(JSON.stringify(good)).toString("base64url")}.`;
  reject(none, "unsupported_alg");
  const hs = idToken(good, { alg: "HS256", kid: "k1" });
  reject(hs, "unsupported_alg");
  void signRaw;
});

test("oidc: login state is sealed, bound to the browser and expires", () => {
  const login = newLogin("org-1", KEY);
  assert.equal(openState(login.sealed, login.browserSecret, "org-1", KEY).nonce, login.state.nonce);
  assert.doesNotMatch(login.sealed, new RegExp(login.state.verifier), "the PKCE verifier never travels in clear");
  const code = (fn: () => unknown) => {
    try {
      fn();
      return "accepted";
    } catch (e) {
      return e instanceof OidcError ? e.message : "other";
    }
  };
  assert.equal(code(() => openState(login.sealed, "another-browser", "org-1", KEY)), "browser_mismatch");
  assert.equal(code(() => openState(login.sealed, undefined, "org-1", KEY)), "browser_mismatch");
  assert.equal(code(() => openState(login.sealed, login.browserSecret, "org-2", KEY)), "invalid_state");
  const mid = Math.floor(login.sealed.length / 2);
  const tampered = login.sealed.slice(0, mid) + (login.sealed[mid] === "A" ? "B" : "A") + login.sealed.slice(mid + 1);
  assert.equal(code(() => openState(tampered, login.browserSecret, "org-1", KEY)), "invalid_state");
});
