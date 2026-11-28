import type { AssetType, VulnSource, VulnStatus } from "./types";

export const ASSET_TYPE_LABEL: Record<AssetType, string> = {
  repository: "Dépôt",
  server: "Serveur",
  container: "Conteneur",
  service: "Service réseau",
  domain: "Domaine",
  url: "Application web",
  api: "API",
  cloud_resource: "Ressource cloud",
  database: "Base de données",
  backup: "Sauvegarde",
};

export const VULN_STATUS_LABEL: Record<VulnStatus, string> = {
  open: "Ouvert",
  in_progress: "En cours",
  fixed: "Corrigé",
  accepted: "Risque accepté",
  false_positive: "Faux positif",
};

export const VULN_SOURCE_LABEL: Record<VulnSource, string> = {
  pr: "Pull request",
  repo_scan: "Analyse de dépôt",
  infra: "Serveur",
  backup: "Sauvegarde",
  web: "Application web",
  cloud: "Cloud",
};

export const CRITICALITY_LABEL: Record<number, string> = {
  1: "1 · critique",
  2: "2 · importante",
  3: "3 · standard",
  4: "4 · secondaire",
  5: "5 · faible",
};

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString("fr-FR", { day: "2-digit", month: "short", year: "numeric" });
}

export function isOverdue(dueAt: string | null, status: VulnStatus): boolean {
  return !!dueAt && (status === "open" || status === "in_progress") && new Date(dueAt).getTime() < Date.now();
}
