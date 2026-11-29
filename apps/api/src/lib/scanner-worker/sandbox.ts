import { spawn } from "node:child_process";
import { imageRef, type ScannerTool } from "./images.js";

/**
 * Throwaway container for one third-party scanner run (extension plateforme
 * §7: "worker isolé, sans secret de la plateforme"). Every run gets a fresh
 * container removed at exit, with:
 * - no Linux capability, no privilege escalation, a non-root user;
 * - a read-only root filesystem (scratch space on tmpfs only);
 * - CPU, memory, process and wall-clock quotas;
 * - the network the scan needs and nothing more (`none` for IaC);
 * - inputs mounted read-only, one writable output directory;
 * - an environment built from scratch: only the variables named here, so
 *   the worker's own secrets (DATABASE_URL, ENCRYPTION_KEY…) never reach it.
 * Building the arguments is pure, so the isolation flags are unit-tested.
 */

export interface Mount {
  source: string;
  target: string;
  readOnly: boolean;
}

/** Where the container may connect. */
export type NetworkPolicy =
  | { kind: "none" }
  /**
   * One origin only: no DNS server, and the target's name pinned to the
   * address CodeGate verified as public. Anything else the scanner tries to
   * reach by name fails to resolve. `network` may name an operator-provided
   * Docker network with egress filtering for defence in depth.
   */
  | { kind: "pinned"; host: string; address: string; network?: string }
  /** Cloud provider APIs (Prowler): outbound HTTPS, no inbound, no host access. */
  | { kind: "egress"; network?: string };

export interface ContainerSpec {
  tool: ScannerTool;
  /** Unique, so a run that overstays its time can be killed by name. */
  name: string;
  command: string[];
  mounts: Mount[];
  network: NetworkPolicy;
  /** Names of variables passed through; values only travel in the child env. */
  env: Record<string, string>;
  user: string;
  memoryMb: number;
  cpus: number;
  pids: number;
  timeoutMs: number;
  /** Paths on tmpfs (the root filesystem is read-only). */
  tmpfs: string[];
  workdir?: string;
  entrypoint?: string;
}

const NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;
const ENV_NAME = /^[A-Z_][A-Z0-9_]*$/;

/** `docker run` arguments for a spec. Pure. */
export function dockerRunArgs(spec: ContainerSpec): string[] {
  if (!NAME.test(spec.name)) throw new Error("invalid_container_name");
  const args = [
    "run",
    "--rm",
    "--name", spec.name,
    "--label", "codegate.scanner=1",
    "--label", `codegate.tool=${spec.tool}`,
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--user", spec.user,
    "--memory", `${spec.memoryMb}m`,
    // Same value: no swap on top of the memory quota.
    "--memory-swap", `${spec.memoryMb}m`,
    "--cpus", String(spec.cpus),
    "--pids-limit", String(spec.pids),
    "--ulimit", "nofile=4096:4096",
    "--pull", "never",
  ];
  for (const path of spec.tmpfs) args.push("--tmpfs", `${path}:rw,noexec,nosuid,size=512m`);
  for (const m of spec.mounts) {
    // --mount rejects a missing source instead of silently creating it.
    args.push("--mount", `type=bind,source=${m.source},target=${m.target}${m.readOnly ? ",readonly" : ""}`);
  }
  switch (spec.network.kind) {
    case "none":
      args.push("--network", "none");
      break;
    case "pinned":
      args.push("--network", spec.network.network ?? "bridge");
      // No resolver: only the pinned name resolves (also defeats DNS rebinding).
      args.push("--dns", "127.0.0.1", "--add-host", `${spec.network.host}:${spec.network.address}`);
      break;
    case "egress":
      args.push("--network", spec.network.network ?? "bridge");
      break;
  }
  for (const name of Object.keys(spec.env).sort()) {
    if (!ENV_NAME.test(name)) throw new Error("invalid_env_name");
    // Name only: Docker reads the value from its own environment, so a
    // credential never appears in the process list or in a log of the args.
    args.push("--env", name);
  }
  if (spec.workdir) args.push("--workdir", spec.workdir);
  if (spec.entrypoint) args.push("--entrypoint", spec.entrypoint);
  args.push(imageRef(spec.tool), ...spec.command);
  return args;
}

/**
 * Environment of the docker CLI process: what it needs to reach the daemon,
 * plus the spec's own variables — nothing inherited from the worker.
 */
export function dockerCliEnv(spec: Pick<ContainerSpec, "env">, parent: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const keep = ["PATH", "Path", "SYSTEMROOT", "SystemRoot", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"];
  const env: NodeJS.ProcessEnv = {};
  for (const k of keep) if (parent[k] !== undefined) env[k] = parent[k];
  return { ...env, ...spec.env };
}

export interface RunResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

/** Runs a command; injectable so the runner is tested without Docker. */
export type Exec = (cmd: string, args: string[], opts: { env: NodeJS.ProcessEnv; timeoutMs: number; maxOutput: number }) => Promise<RunResult>;

export const exec: Exec = (cmd, args, opts) =>
  new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(cmd, args, { env: opts.env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.on("data", (d: Buffer) => {
      if (stdout.length < opts.maxOutput) stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      // Diagnostics only: keep the tail short.
      stderr = (stderr + d.toString("utf8")).slice(-8_000);
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, opts.timeoutMs);
    const done = (exitCode: number | null) => {
      clearTimeout(timer);
      resolve({ exitCode, stdout: stdout.slice(0, opts.maxOutput), stderr, timedOut, durationMs: Date.now() - started });
    };
    child.on("error", () => done(null));
    child.on("close", (code) => done(code));
  });

const MAX_OUTPUT = 25_000_000;

/** Run a spec to completion; on timeout the container itself is killed. */
export async function runContainer(spec: ContainerSpec, run: Exec = exec): Promise<RunResult> {
  const args = dockerRunArgs(spec);
  const result = await run("docker", args, { env: dockerCliEnv(spec), timeoutMs: spec.timeoutMs, maxOutput: MAX_OUTPUT });
  if (result.timedOut) {
    // Killing the CLI does not stop the container: kill it by name.
    await run("docker", ["kill", spec.name], { env: dockerCliEnv({ env: {} }), timeoutMs: 15_000, maxOutput: 10_000 });
  }
  return result;
}

/** True when a Docker daemon answers and the pinned image is present. */
export async function dockerReady(tool: ScannerTool, run: Exec = exec): Promise<"ok" | "docker_unavailable" | "image_missing"> {
  const env = dockerCliEnv({ env: {} });
  const info = await run("docker", ["version", "--format", "{{.Server.Version}}"], { env, timeoutMs: 10_000, maxOutput: 1_000 });
  if (info.exitCode !== 0) return "docker_unavailable";
  // Images are pulled by the operator (or at deploy), never at scan time:
  // `--pull never` keeps a run from fetching an unreviewed image.
  const image = await run("docker", ["image", "inspect", "--format", "{{.Id}}", imageRef(tool)], { env, timeoutMs: 10_000, maxOutput: 1_000 });
  return image.exitCode === 0 ? "ok" : "image_missing";
}

/**
 * Whether this process can run scanners at all. Serverless functions have
 * no Docker daemon and no long-running process: runs are recorded as
 * skipped instead of failing later.
 */
export function workerCapability(cfg: { SCANNER_WORKER: "none" | "docker"; ANALYSIS_MODE: "queue" | "inline" }, env: NodeJS.ProcessEnv = process.env): { ok: true } | { ok: false; reason: "no_docker_worker" } {
  if (env.VERCEL || env.AWS_LAMBDA_FUNCTION_NAME) return { ok: false, reason: "no_docker_worker" };
  if (cfg.SCANNER_WORKER !== "docker" || cfg.ANALYSIS_MODE !== "queue") return { ok: false, reason: "no_docker_worker" };
  return { ok: true };
}
