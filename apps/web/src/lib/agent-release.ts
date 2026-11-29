/**
 * Pinned agent releases served from /agent/ (P2-5). The installer verifies
 * the SHA-256 before running anything; a test in apps/api fails when a file
 * changes without its checksum being updated here.
 */
export const AGENT_RELEASE = {
  version: "2.1.0",
  file: "codegate-agent.py",
  sha256: "dcb54c8a7d9c05bbaf11c9cdace4f5ba19627f8a51f3654a9c210f6f32c92876",
} as const;

export const BACKUP_RELEASE = {
  version: "1.1.0",
  file: "codegate-backup.py",
  sha256: "eba5e800dd269d12a93ba623ef1e7a8d8e811d47669e7c60bf8b70c4bdf22332",
} as const;
