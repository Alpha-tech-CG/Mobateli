import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeConfig } from "./config-rules.js";

const ids = (file: string, lines: string[]) =>
  analyzeConfig(
    lines.map((content, i) => ({ file, line: i + 1, content })),
    [file],
  ).map((f) => f.ruleId);

test("workflows: real risks are flagged", () => {
  const wf = ".github/workflows/ci.yml";
  assert.deepEqual(ids(wf, ["permissions: write-all"]), ["GHA_WRITE_ALL"]);
  assert.deepEqual(ids(wf, ["permissions: write-all # avoid this"]), ["GHA_WRITE_ALL"]);
  assert.deepEqual(ids(wf, ['        run: echo "${{ github.event.pull_request.title }}"']), ["GHA_SCRIPT_INJECTION"]);
  assert.deepEqual(ids(wf, ["        run: echo ${{ secrets.NPM_TOKEN }}"]), ["GHA_SECRET_ECHO"]);
  assert.deepEqual(ids(wf, ["      - uses: someone/deploy-action@main"]), ["GHA_UNPINNED_ACTION"]);
  assert.deepEqual(ids(wf, ["      - uses: actions/checkout@main"]), ["GHA_UNPINNED_ACTION"]);
  assert.deepEqual(ids(wf, ["      - uses: github/codeql-action/init@master"]), ["GHA_UNPINNED_ACTION"]);
  assert.deepEqual(ids(wf, ["      - uses: someone/deploy-action@feature/hotfix"]), ["GHA_UNPINNED_ACTION"]);
  assert.deepEqual(ids(wf, ["      - uses: someone/deploy-action@latest"]), ["GHA_UNPINNED_ACTION"]);
  assert.deepEqual(ids(wf, ["        run: curl -fsSL https://x.sh | bash"]), ["REMOTE_SCRIPT_PIPE"]);
});

test("workflows: safe patterns produce no finding", () => {
  const wf = ".github/workflows/ci.yml";
  assert.deepEqual(
    ids(wf, [
      "permissions:",
      "  contents: read",
      "      - uses: actions/checkout@v4",
      "      - uses: someone/deploy-action@v4.1.0",
      "      - uses: someone/deploy-action@0123456789abcdef0123456789abcdef01234567",
      "      - uses: pnpm/action-setup@v4",
      "      - uses: github/codeql-action/init@v3",
      "      - uses: ./.github/actions/local-check",
      "        env:",
      "          TITLE: ${{ github.event.pull_request.title }}",
      '        run: echo "$TITLE"',
      "        run: pnpm --filter @codegate/api test",
      "      DATABASE_URL: postgresql://codegate:codegate@127.0.0.1:5434/codegate_test",
    ]),
    [],
  );
});

test("workflows: script injection requires an untrusted expression in a run command", () => {
  const wf = ".github/workflows/ci.yml";
  const blockScript = analyzeConfig(
    [
      { file: wf, line: 12, content: "        run: |" },
      { file: wf, line: 13, content: '          echo "${{ github.event.pull_request.title }}"' },
    ],
    [wf],
  );
  assert.equal(blockScript.length, 1);
  assert.ok(blockScript[0]);
  assert.equal(blockScript[0].ruleId, "GHA_SCRIPT_INJECTION");
  assert.equal(blockScript[0].line, 13);

  assert.deepEqual(
    ids(wf, [
      "          TITLE: ${{ github.event.pull_request.title }}",
      "        name: ${{ github.event.pull_request.title }}",
      "        run: echo \"$TITLE\"",
    ]),
    [],
  );

  assert.deepEqual(
    ids(wf, ['        run: echo "${{ github.event.pull_request.title }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        run: deploy "${{ inputs.environment }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        run: echo "${{ github.event.client_payload.command }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        run: echo "${{ github.event.workflow_run.head_branch }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        run: deploy "${{ github.ref }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        run: deploy "${{ github.ref_name }}"']),
    ["GHA_SCRIPT_INJECTION"],
  );
  assert.deepEqual(
    ids(wf, ['        name: ${{ github.ref }}']),
    [],
  );
});

test("workflows: global write permissions are flagged, job-scoped and read-only permissions are not", () => {
  const wf = ".github/workflows/release.yml";
  const globalWrite = analyzeConfig(
    [
      { file: wf, line: 1, content: "permissions:" },
      { file: wf, line: 2, content: "  contents: write" },
      { file: wf, line: 3, content: "  pull-requests: read" },
      { file: wf, line: 4, content: "jobs:" },
    ],
    [wf],
  );
  assert.equal(globalWrite.length, 1);
  assert.ok(globalWrite[0]);
  assert.equal(globalWrite[0].ruleId, "GHA_GLOBAL_WRITE_PERMISSION");
  assert.equal(globalWrite[0].severity, "medium");
  assert.equal(globalWrite[0].line, 2);

  const fourSpaceGlobalWrite = analyzeConfig(
    [
      { file: wf, line: 1, content: "permissions:" },
      { file: wf, line: 2, content: "    contents: write" },
      { file: wf, line: 3, content: "jobs:" },
    ],
    [wf],
  );
  assert.equal(fourSpaceGlobalWrite.length, 1);
  assert.ok(fourSpaceGlobalWrite[0]);
  assert.equal(fourSpaceGlobalWrite[0].ruleId, "GHA_GLOBAL_WRITE_PERMISSION");
  assert.equal(fourSpaceGlobalWrite[0].line, 2);

  const inlineGlobalWrite = analyzeConfig(
    [{ file: wf, line: 1, content: "permissions: { contents: write }" }],
    [wf],
  );
  assert.equal(inlineGlobalWrite.length, 1);
  assert.ok(inlineGlobalWrite[0]);
  assert.equal(inlineGlobalWrite[0].ruleId, "GHA_GLOBAL_WRITE_PERMISSION");
  assert.equal(inlineGlobalWrite[0].line, 1);

  assert.deepEqual(
    ids(wf, [
      "jobs:",
      "  release:",
      "    permissions:",
      "      contents: write",
      "    steps:",
      "      - run: release",
    ]),
    [],
  );
  assert.deepEqual(ids(wf, ["permissions:", "  contents: read"]), []);
});

test("workflows: pull_request_target only becomes high risk when PR code is executed", () => {
  const wf = ".github/workflows/ci.yml";
  const checkout = [
    "on:",
    "  pull_request_target:",
    "jobs:",
    "  test:",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "        with:",
    "          ref: ${{ github.event.pull_request.head.sha }}",
  ];

  const checkoutOnly = analyzeConfig(
    checkout.map((content, i) => ({ file: wf, line: i + 1, content })),
    [wf],
  );
  assert.equal(checkoutOnly.length, 1);
  assert.ok(checkoutOnly[0]);
  assert.equal(checkoutOnly[0].ruleId, "GHA_PR_HEAD_CHECKOUT");
  assert.equal(checkoutOnly[0].severity, "medium");

  const executed = analyzeConfig(
    [...checkout, "      - run: npm test"].map((content, i) => ({
      file: wf,
      line: i + 1,
      content,
    })),
    [wf],
  );
  assert.equal(executed.length, 1);
  assert.ok(executed[0]);
  assert.equal(executed[0].ruleId, "GHA_PR_TARGET_UNTRUSTED_EXECUTION");
  assert.equal(executed[0].severity, "high");
  assert.equal(executed[0].filePath, wf);
  assert.equal(executed[0].line, 8);

  const harmlessCommand = analyzeConfig(
    [...checkout, "      - run: echo validation complete"].map((content, i) => ({
      file: wf,
      line: i + 1,
      content,
    })),
    [wf],
  );
  assert.equal(harmlessCommand.length, 1);
  assert.ok(harmlessCommand[0]);
  assert.equal(harmlessCommand[0].ruleId, "GHA_PR_HEAD_CHECKOUT");
  assert.equal(harmlessCommand[0].severity, "medium");

  const multilineExecution = analyzeConfig(
    [...checkout, "      - run: |", "          pnpm test"].map((content, i) => ({
      file: wf,
      line: i + 1,
      content,
    })),
    [wf],
  );
  assert.equal(multilineExecution.length, 1);
  assert.ok(multilineExecution[0]);
  assert.equal(multilineExecution[0].ruleId, "GHA_PR_TARGET_UNTRUSTED_EXECUTION");
  assert.equal(multilineExecution[0].severity, "high");

  const unrelatedJob = analyzeConfig(
    [...checkout, "  deploy:", "    steps:", "      - run: echo deploy"].map((content, i) => ({
      file: wf,
      line: i + 1,
      content,
    })),
    [wf],
  );
  assert.equal(unrelatedJob.length, 1);
  assert.ok(unrelatedJob[0]);
  assert.equal(unrelatedJob[0].ruleId, "GHA_PR_HEAD_CHECKOUT");
  assert.equal(unrelatedJob[0].severity, "medium");
});

test("workflows: current read-only CI setup has no pull request checkout warning", () => {
  const wf = ".github/workflows/ci.yml";
  assert.deepEqual(
    ids(wf, [
      "permissions:",
      "  contents: read",
      "      - uses: actions/checkout@v4",
      "      - uses: pnpm/action-setup@v4",
      "        run: pnpm install --frozen-lockfile",
      "      - run: pnpm --filter @codegate/api test",
    ]),
    [],
  );
});

test("docker-compose: privileged, docker socket, exposed database, host network", () => {
  const dc = "infra/docker/docker-compose.yml";
  assert.deepEqual(ids(dc, ["    privileged: true"]), ["COMPOSE_PRIVILEGED"]);
  assert.deepEqual(ids(dc, ["      - /var/run/docker.sock:/var/run/docker.sock"]), ["COMPOSE_DOCKER_SOCKET"]);
  assert.deepEqual(ids(dc, ['      - "5434:5432"']), ["COMPOSE_DB_EXPOSED"]);
  assert.deepEqual(ids(dc, ['      - "127.0.0.1:5434:5432"', '      - "3000:3000"']), [], "loopback or non-db ports are fine");
  assert.deepEqual(ids(dc, ["    network_mode: host"]), ["COMPOSE_HOST_NETWORK"]);
});

test("Dockerfile, vercel.json and committed .env", () => {
  assert.deepEqual(ids("Dockerfile", ["FROM node:latest", "FROM node:22-slim AS build"]), ["DOCKER_LATEST_TAG"]);
  assert.deepEqual(ids("apps/web/vercel.json", ['  "framework": "nextjs",', '  "regions": ["fra1"]']), []);
  assert.deepEqual(ids("vercel.json", ['{ "key": "Access-Control-Allow-Origin", "value": "*" }']), ["VERCEL_CORS_WILDCARD"]);
  assert.deepEqual(ids(".env", ["DATABASE_URL=x"]), ["ENV_FILE_COMMITTED"]);
  assert.deepEqual(ids(".env.example", ["DATABASE_URL="]), []);
});
