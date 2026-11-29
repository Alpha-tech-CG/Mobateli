import type { ContainerSpec } from "./sandbox.js";

/**
 * One container spec per tool. Quotas are sized for one repository or one
 * site; the time limits are hard limits (the container is killed), the
 * tool's own limits are set a little lower so it can still write its report.
 */

const NOBODY = "65534:65534";

export function containerName(tool: string, runId: string): string {
  return `codegate-${tool}-${runId.replace(/[^a-zA-Z0-9]/g, "").slice(0, 32)}`;
}

/** Checkov on a directory of IaC files. No network at all. */
export function checkovSpec(p: { runId: string; srcDir: string }): ContainerSpec {
  return {
    tool: "checkov",
    name: containerName("checkov", p.runId),
    command: [
      "-d", "/src",
      "--framework", "terraform", "kubernetes", "cloudformation", "helm",
      "-o", "json",
      "--quiet", "--compact",
      // Never fetch external modules nor guideline links: no network anyway.
      "--skip-download", "--no-guide",
      // Exit code 0 with findings: the report is the result, not the code.
      "--soft-fail",
    ],
    mounts: [{ source: p.srcDir, target: "/src", readOnly: true }],
    network: { kind: "none" },
    env: { HOME: "/tmp", BC_SKIP_MAPPING: "TRUE", CHECKOV_RUN_SCA_PACKAGE_SCAN_V2: "false", LOG_LEVEL: "ERROR" },
    user: NOBODY,
    memoryMb: 1536,
    cpus: 1,
    pids: 256,
    timeoutMs: 8 * 60_000,
    tmpfs: ["/tmp"],
    workdir: "/tmp",
  };
}

/** KICS on a directory of IaC files. No network; report written to /out. */
export function kicsSpec(p: { runId: string; srcDir: string; outDir: string }): ContainerSpec {
  return {
    tool: "kics",
    name: containerName("kics", p.runId),
    command: [
      "scan",
      "-p", "/src",
      "-o", "/out",
      "--report-formats", "json",
      "--output-name", "results",
      "--type", "Terraform,Kubernetes,CloudFormation",
      "--no-progress",
      // Full descriptions are downloaded from Checkmarx: not from a sandbox.
      "--disable-full-descriptions",
      "--ignore-on-exit", "results",
      "--ci",
    ],
    mounts: [
      { source: p.srcDir, target: "/src", readOnly: true },
      { source: p.outDir, target: "/out", readOnly: false },
    ],
    network: { kind: "none" },
    env: { HOME: "/tmp", DISABLE_CRASH_REPORT: "1" },
    user: NOBODY,
    memoryMb: 1536,
    cpus: 1,
    pids: 256,
    timeoutMs: 8 * 60_000,
    tmpfs: ["/tmp"],
    workdir: "/tmp",
  };
}

export type ZapMode = "baseline" | "active";

/**
 * ZAP against one verified origin. Baseline = spider + passive rules only;
 * active = full scan (attack payloads), allowed by the caller only under the
 * in-house DAST rules (staging / development, or an approval).
 */
export function zapSpec(p: { runId: string; origin: string; address: string; mode: ZapMode; outDir: string; network?: string }): ContainerSpec {
  const url = new URL(p.origin);
  const minutes = p.mode === "active" ? 20 : 5;
  return {
    tool: "zap",
    name: containerName("zap", p.runId),
    command: [
      p.mode === "active" ? "zap-full-scan.py" : "zap-baseline.py",
      "-t", url.origin,
      "-J", "report.json",
      // Spider for at most 2 minutes, whole scan bounded below the hard limit.
      "-m", "2",
      "-T", String(minutes),
      // Warnings are results, not a failure of the run.
      "-I",
      "-z", "-config api.disablekey=true -config connection.dnsTtlSuccessfulQueries=-1",
    ],
    mounts: [{ source: p.outDir, target: "/zap/wrk", readOnly: false }],
    network: { kind: "pinned", host: url.hostname, address: p.address, ...(p.network ? { network: p.network } : {}) },
    env: { HOME: "/home/zap" },
    // The image's own unprivileged user.
    user: "zap",
    memoryMb: 2048,
    cpus: 1.5,
    pids: 512,
    timeoutMs: (minutes + 5) * 60_000,
    tmpfs: ["/tmp", "/home/zap"],
    workdir: "/zap",
  };
}

export type CloudProvider = "aws" | "azure" | "gcp";

/**
 * Prowler against one cloud account with read-only credentials. The
 * credential variables come from the cloud connector, never from the
 * worker's own environment (see dockerCliEnv).
 */
export function prowlerSpec(p: { runId: string; provider: CloudProvider; credentials: Record<string, string>; outDir: string; extraMounts?: ContainerSpec["mounts"]; network?: string }): ContainerSpec {
  const auth = p.provider === "azure" ? ["--sp-env-auth"] : [];
  return {
    tool: "prowler",
    name: containerName("prowler", p.runId),
    command: [p.provider, ...auth, "--output-formats", "json-ocsf", "--output-directory", "/out", "--output-filename", "report", "--no-banner", "--ignore-exit-code-3"],
    mounts: [{ source: p.outDir, target: "/out", readOnly: false }, ...(p.extraMounts ?? [])],
    network: { kind: "egress", ...(p.network ? { network: p.network } : {}) },
    env: { HOME: "/tmp", ...p.credentials },
    user: NOBODY,
    memoryMb: 2048,
    cpus: 1,
    pids: 512,
    timeoutMs: 45 * 60_000,
    tmpfs: ["/tmp"],
    workdir: "/tmp",
  };
}
