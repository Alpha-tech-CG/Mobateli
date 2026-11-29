import { test } from "node:test";
import assert from "node:assert/strict";
import { checkovSpec, kicsSpec, prowlerSpec, zapSpec } from "./commands.js";
import { imageRef, SCANNER_IMAGES } from "./images.js";
import { dockerCliEnv, dockerReady, dockerRunArgs, runContainer, workerCapability, type Exec, type RunResult } from "./sandbox.js";

/** Value following a flag (first occurrence). */
const after = (args: string[], flag: string) => args[args.indexOf(flag) + 1];
const all = (args: string[], flag: string) => args.flatMap((a, i) => (a === flag ? [args[i + 1]!] : []));

const ISOLATION = ["--rm", "--read-only"];

for (const [name, spec] of [
  ["checkov", checkovSpec({ runId: "r1", srcDir: "/tmp/src" })],
  ["kics", kicsSpec({ runId: "r1", srcDir: "/tmp/src", outDir: "/tmp/out" })],
  ["zap", zapSpec({ runId: "r1", origin: "https://app.example.com", address: "203.0.113.7", mode: "baseline", outDir: "/tmp/out" })],
  ["prowler", prowlerSpec({ runId: "r1", provider: "aws", credentials: { AWS_ACCESS_KEY_ID: "AKIAFAKE", AWS_SECRET_ACCESS_KEY: "fake" }, outDir: "/tmp/out" })],
] as const) {
  test(`sandbox ${name}: throwaway, unprivileged, read-only, with quotas, pinned image`, () => {
    const args = dockerRunArgs(spec);
    assert.equal(args[0], "run");
    for (const f of ISOLATION) assert.ok(args.includes(f), f);
    assert.equal(after(args, "--cap-drop"), "ALL");
    assert.equal(after(args, "--security-opt"), "no-new-privileges");
    assert.notEqual(after(args, "--user"), "root");
    assert.notEqual(after(args, "--user"), "0");
    assert.match(after(args, "--memory")!, /^\d+m$/);
    assert.equal(after(args, "--memory-swap"), after(args, "--memory"), "no swap beyond the memory quota");
    assert.ok(Number(after(args, "--cpus")) > 0);
    assert.ok(Number(after(args, "--pids-limit")) > 0);
    assert.equal(after(args, "--pull"), "never", "never fetch an image at scan time");
    assert.ok(!args.includes("--privileged"));
    assert.ok(!args.some((a) => a.includes("docker.sock")), "no access to the Docker daemon");
    assert.ok(all(args, "--tmpfs").every((t) => t.includes("noexec")));
    // The image is the pinned digest, right before the tool's own command.
    const image = imageRef(spec.tool);
    assert.ok(image.endsWith(`@${SCANNER_IMAGES[spec.tool].digest}`));
    assert.equal(args[args.indexOf(image) + 1], spec.command[0]);
    assert.ok(spec.timeoutMs > 0);
  });
}

test("sandbox: IaC tools have no network and a read-only source", () => {
  for (const spec of [checkovSpec({ runId: "r", srcDir: "/s" }), kicsSpec({ runId: "r", srcDir: "/s", outDir: "/o" })]) {
    const args = dockerRunArgs(spec);
    assert.equal(after(args, "--network"), "none");
    const mounts = all(args, "--mount");
    assert.ok(mounts.includes("type=bind,source=/s,target=/src,readonly"));
    assert.ok(mounts.every((m) => m.includes("target=/src,readonly") || m.includes("target=/out")), "only /out is writable");
  }
  assert.ok(checkovSpec({ runId: "r", srcDir: "/s" }).command.includes("--skip-download"));
  assert.ok(kicsSpec({ runId: "r", srcDir: "/s", outDir: "/o" }).command.includes("--disable-full-descriptions"));
});

test("sandbox: ZAP resolves the verified target only, baseline unless active is asked", () => {
  const base = zapSpec({ runId: "r", origin: "https://app.example.com:8443", address: "203.0.113.7", mode: "baseline", outDir: "/o" });
  const args = dockerRunArgs(base);
  assert.equal(after(args, "--dns"), "127.0.0.1", "no resolver: other names do not resolve");
  assert.deepEqual(all(args, "--add-host"), ["app.example.com:203.0.113.7"]);
  assert.equal(base.command[0], "zap-baseline.py");
  assert.equal(base.command[base.command.indexOf("-t") + 1], "https://app.example.com:8443");
  assert.equal(zapSpec({ runId: "r", origin: "https://app.example.com", address: "203.0.113.7", mode: "active", outDir: "/o" }).command[0], "zap-full-scan.py");
  const filtered = dockerRunArgs(zapSpec({ runId: "r", origin: "https://a.example.com", address: "203.0.113.7", mode: "baseline", outDir: "/o", network: "scan-egress" }));
  assert.equal(after(filtered, "--network"), "scan-egress");
});

test("sandbox: credentials travel by name only, and the worker's own secrets never reach the container", () => {
  const spec = prowlerSpec({ runId: "r", provider: "aws", credentials: { AWS_ACCESS_KEY_ID: "AKIAFAKEFAKEFAKE", AWS_SECRET_ACCESS_KEY: "s3cr3t-value" }, outDir: "/o" });
  const args = dockerRunArgs(spec);
  assert.ok(!args.join(" ").includes("s3cr3t-value"), "no secret value in the process arguments");
  assert.ok(!args.join(" ").includes("AKIAFAKEFAKEFAKE"));
  assert.deepEqual(all(args, "--env").sort(), ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "HOME"]);
  const env = dockerCliEnv(spec, { PATH: "/usr/bin", DATABASE_URL: "postgres://x", ENCRYPTION_KEY: "k", JWT_SECRET: "j", GITHUB_APP_PRIVATE_KEY: "p", DOCKER_HOST: "unix:///run/docker.sock" });
  assert.equal(env.AWS_SECRET_ACCESS_KEY, "s3cr3t-value");
  assert.equal(env.PATH, "/usr/bin");
  assert.equal(env.DOCKER_HOST, "unix:///run/docker.sock");
  for (const k of ["DATABASE_URL", "ENCRYPTION_KEY", "JWT_SECRET", "GITHUB_APP_PRIVATE_KEY"]) assert.equal(env[k], undefined, k);
  assert.deepEqual(prowlerSpec({ runId: "r", provider: "azure", credentials: {}, outDir: "/o" }).command.slice(0, 2), ["azure", "--sp-env-auth"]);
});

test("sandbox: malformed names are refused before anything runs", () => {
  const spec = checkovSpec({ runId: "r", srcDir: "/s" });
  assert.throws(() => dockerRunArgs({ ...spec, name: "--privileged" }), /invalid_container_name/);
  assert.throws(() => dockerRunArgs({ ...spec, env: { "A=B --privileged": "x" } }), /invalid_env_name/);
});

test("sandbox: a run over its time limit is killed by container name", async () => {
  const calls: string[][] = [];
  const fake: Exec = async (_cmd, args) => {
    calls.push(args);
    return { exitCode: null, stdout: "", stderr: "", timedOut: args[0] === "run", durationMs: 1 } satisfies RunResult;
  };
  const spec = checkovSpec({ runId: "abc-123", srcDir: "/s" });
  const res = await runContainer(spec, fake);
  assert.equal(res.timedOut, true);
  assert.deepEqual(calls[1], ["kill", "codegate-checkov-abc123"]);
});

test("sandbox: Docker missing or image not pulled is a reason, not a crash", async () => {
  const answers = (version: number, image: number): Exec => async (_c, args) => ({ exitCode: args[0] === "version" ? version : image, stdout: "", stderr: "", timedOut: false, durationMs: 1 });
  assert.equal(await dockerReady("checkov", answers(1, 0)), "docker_unavailable");
  assert.equal(await dockerReady("checkov", answers(0, 1)), "image_missing");
  assert.equal(await dockerReady("checkov", answers(0, 0)), "ok");
});

test("sandbox: no Docker worker on serverless, nor when disabled", () => {
  const on = { SCANNER_WORKER: "docker", ANALYSIS_MODE: "queue" } as const;
  assert.deepEqual(workerCapability(on, {}), { ok: true });
  assert.deepEqual(workerCapability(on, { VERCEL: "1" }), { ok: false, reason: "no_docker_worker" });
  assert.deepEqual(workerCapability({ ...on, ANALYSIS_MODE: "inline" }, {}), { ok: false, reason: "no_docker_worker" });
  assert.deepEqual(workerCapability({ ...on, SCANNER_WORKER: "none" }, {}), { ok: false, reason: "no_docker_worker" });
});
