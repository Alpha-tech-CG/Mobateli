/**
 * Pinned agent releases served from /agent/ (P2-5). The installer verifies
 * the SHA-256 before running anything; a test in apps/api fails when a file
 * changes without its checksum being updated here.
 */
export const AGENT_RELEASE = {
  version: "2.0.1",
  file: "codegate-agent.py",
  sha256: "fbf5f1a754fdb6b8957d5a83ebb4352972e4fd8cb882e3baa81aae706b000bb9",
} as const;

export const BACKUP_RELEASE = {
  version: "1.2.0",
  file: "codegate-backup.py",
  sha256: "459df37923440b452749e22c536d86c15af2aa5e4feb026cccaa95163a4cd2da",
} as const;
