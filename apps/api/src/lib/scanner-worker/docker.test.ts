import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseCheckov, parseKics } from "../../analysis/iac-tools.js";
import { checkovSpec, kicsSpec } from "./commands.js";
import { dockerReady, runContainer } from "./sandbox.js";

/**
 * The real tools, in the real sandbox, on the fixture Terraform and
 * Kubernetes files. Skipped where Docker or the pinned image is missing
 * (CI without Docker): pull with `docker pull <imageRef>` to run it.
 * KICS loads 1 200 queries on one CPU (about 4 minutes): opt in with
 * CODEGATE_DOCKER_KICS=1.
 */
const src = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "analysis", "fixtures", "iac-tools", "src");

const checkovReady = await dockerReady("checkov");
test("docker: Checkov in the sandbox (no network, read-only) finds the open SSH port", { skip: checkovReady !== "ok" ? `checkov: ${checkovReady}` : false, timeout: 10 * 60_000 }, async () => {
  const res = await runContainer(checkovSpec({ runId: `test${Date.now()}`, srcDir: src }));
  assert.equal(res.timedOut, false);
  assert.equal(res.exitCode, 0, res.stderr);
  const found = parseCheckov(res.stdout);
  assert.ok(found.some((f) => f.toolCheckId === "CKV_AWS_24" && f.filePath === "main.tf"));
  assert.ok(found.some((f) => f.toolCheckId === "CKV_K8S_16" && f.filePath === "deploy.yaml"));
});

const kicsReady = process.env.CODEGATE_DOCKER_KICS === "1" ? await dockerReady("kics") : "opt-in (CODEGATE_DOCKER_KICS=1)";
test("docker: KICS in the sandbox finds the public database", { skip: kicsReady !== "ok" ? `kics: ${kicsReady}` : false, timeout: 15 * 60_000 }, async () => {
  const out = await mkdtemp(join(tmpdir(), "codegate-kics-test-"));
  await chmod(out, 0o777);
  try {
    const res = await runContainer(kicsSpec({ runId: `test${Date.now()}`, srcDir: src, outDir: out }));
    assert.equal(res.exitCode, 0, res.stderr);
    const found = parseKics(await readFile(join(out, "results.json"), "utf8"));
    assert.ok(found.some((f) => f.sameAs === "IAC_PUBLIC_DATABASE" && f.filePath === "main.tf"));
  } finally {
    await rm(out, { recursive: true, force: true });
  }
});
