/**
 * Third-party scanner images, pinned by digest (extension plateforme §7:
 * "versions épinglées et scannées"). A tag can be moved by its publisher; a
 * digest cannot, so the bytes that run in the worker are the bytes reviewed.
 * Bumping a version = changing both the tag (for humans) and the digest.
 */

export type ScannerTool = "zap" | "prowler" | "checkov" | "kics";

export interface PinnedImage {
  repository: string;
  tag: string;
  digest: `sha256:${string}`;
}

export const SCANNER_IMAGES: Record<ScannerTool, PinnedImage> = {
  zap: { repository: "zaproxy/zap-stable", tag: "2.16.1", digest: "sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab" },
  prowler: { repository: "prowlercloud/prowler", tag: "5.13.1", digest: "sha256:a3d24476b77f425cea58d5f9d01141c56fa5327e67c6afd700ab1dcf3aafc4bb" },
  checkov: { repository: "bridgecrew/checkov", tag: "3.2.470", digest: "sha256:0ce54615cec60d70d1eb2add7962f16b129681630299189ff2c87f9f9b034e1f" },
  kics: { repository: "checkmarx/kics", tag: "v2.1.13", digest: "sha256:d1b59b515cd6b057002d671c53f87ba6898556a06765a03b3974f4ec467f6a7e" },
};

/** `repo:tag@sha256:…` — Docker resolves by digest and ignores the tag. */
export function imageRef(tool: ScannerTool): string {
  const i = SCANNER_IMAGES[tool];
  return `${i.repository}:${i.tag}@${i.digest}`;
}
