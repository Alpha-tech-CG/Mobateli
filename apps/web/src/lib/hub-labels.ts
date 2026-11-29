import type { AssetType, ConfidenceFactor, VulnAssurance, VulnSource, VulnStatus } from "./types";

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
  mitigated: "Atténué",
};

export const ENVIRONMENT_LABEL: Record<"production" | "staging" | "development", string> = {
  production: "Production",
  staging: "Préproduction",
  development: "Développement",
};

/** Validation status shown for a proof level. */
export const ASSURANCE_LABEL: Record<VulnAssurance, string> = {
  verified: "Confirmée",
  likely: "Probable",
  uncertain: "À vérifier",
  information: "Information",
};

export const ASSURANCE_HINT: Record<VulnAssurance, string> = {
  verified: "Observée directement, reproduite ou validée par une personne.",
  likely: "Forte probabilité, une vérification manuelle reste conseillée.",
  uncertain: "Un indice sans preuve suffisante : à vérifier avant d'agir.",
  information: "Bonne pratique, sans risque direct.",
};

export const CONFIDENCE_FACTOR_LABEL: Record<ConfidenceFactor["factor"], string> = {
  base: "Niveau de preuve du module",
  evidence: "Constat conservé",
  no_evidence: "Aucun constat conservé",
  location: "Emplacement précis",
  reproducible: "Vérifiable par une commande ou une requête",
  corroborated: "Confirmée par un second moteur",
  version_only: "Repose seulement sur une version annoncée",
  human: "Validée par une personne",
  replayed: "Rejouée : toujours présente",
  replay_failed: "Rejouée : n'apparaît plus",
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
