import type { Severity } from "@codegate/shared";

/**
 * Compliance Center (extension plateforme §4.8). A versioned catalogue of
 * controls per framework, each measured from what CodeGate already sees:
 *  - `rules`: open Vulnerability Hub entries whose rule / check id matches a
 *    pattern (`prefix*` or exact) or whose category is listed → the control
 *    has a gap;
 *  - `signals`: facts about the organization (MFA coverage, logs received,
 *    a recent scan…);
 *  - `manual`: organisational controls the organization attests, with
 *    evidence and a review date.
 * A control is only "compliant" when its data source exists: no server
 * connected means the server controls are "not assessed", never green.
 * Pure — lib/compliance-facts.ts gathers the facts.
 */

export type Module = "code" | "infra" | "web" | "backup" | "cloud";
export type Signal = "mfa_coverage" | "logs_received" | "recent_scan" | "detection_active" | "asset_owners";

export interface Control {
  code: string;
  title: string;
  /** Hub rule/check id patterns ("tls.*", "SQL_STRING_CONCAT") or categories ("category:sast"). */
  rules?: string[];
  /** Modules whose data assesses `rules`. */
  modules?: Module[];
  signals?: Signal[];
  manual?: boolean;
  /** What to do when the control has a gap. */
  guidance: string;
}

export interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  controls: Control[];
}

const ACCESS = ["ssh.root_login*", "admin.*", "web.cors_credentials_any_origin", "api.unauthenticated_*", "api.no_security_scheme", "IAC_PUBLIC_*", "IAC_IAM_*", "K8S_CLUSTER_ADMIN_BINDING", "cloud.access.*"];
const SECRETS = ["category:secret", "SECRET_*", "secrets.*", "IAC_HARDCODED_SECRET", "K8S_SECRET_IN_ENV_VALUE", "ENV_FILE_COMMITTED", "web.sensitive_file"];
const PRIVILEGE = ["host.*", "docker.privileged", "docker.root", "docker.caps", "docker.socket*", "K8S_PRIVILEGED_CONTAINER", "K8S_RUN_AS_ROOT", "K8S_DANGEROUS_CAPABILITY", "K8S_ALLOW_PRIVILEGE_ESCALATION", "GHA_WRITE_ALL", "GHA_GLOBAL_WRITE_PERMISSION", "IAC_IAM_WILDCARD_ACTION", "cloud.iam.*"];
const AUTH = ["ssh.password_auth", "ssh.max_auth_tries", "bruteforce.*", "web.cookie_*", "JWT_WEAK_VERIFY", "api.basic_auth", "api.key_in_query", "api.oauth_implicit", "category:auth", "cloud.mfa.*"];
const VULNS = ["DEPENDENCY_*", "updates.*", "web.version_disclosure", "category:dependency"];
const CONFIG = ["category:config", "web.csp_*", "web.nosniff_missing", "web.clickjacking", "web.referrer_policy_missing", "daemon.*", "docker.limits", "http.headers", "DJANGO_DEBUG_ENABLED", "ALLOWED_HOSTS_WILDCARD", "category:cloud"];
const BACKUP = ["backup.*", "backups.*"];
const NETWORK = ["port.public", "firewall.*", "network.*", "IAC_OPEN_*", "K8S_HOST_NAMESPACE", "COMPOSE_DB_EXPOSED", "COMPOSE_HOST_NETWORK", "cloud.network.*"];
const CRYPTO = ["tls.*", "WEAK_HASH", "WEAK_RANDOM", "TLS_VERIFICATION_DISABLED", "IAC_UNENCRYPTED_STORAGE", "web.hsts_*", "web.http_no_redirect", "api.plain_http_server", "cloud.encryption.*"];
const SECURE_CODE = ["category:sast", "category:prompt_injection"];
const INJECTION = ["SQL_STRING_CONCAT", "NOSQL_WHERE_INJECTION", "XSS_INNERHTML", "ANGULAR_SANITIZER_BYPASS", "TEMPLATE_AUTOESCAPE_DISABLED", "CHILD_PROCESS_INJECTION", "PYTHON_SHELL_INJECTION", "DANGEROUS_EVAL", "SSRF_REQUEST", "XXE_EXTERNAL_ENTITIES", "INSECURE_DESERIALIZATION", "PATH_TRAVERSAL", "RUST-*"];
const SUPPLY_CHAIN = ["DEPENDENCY_*", "GHA_UNPINNED_ACTION", "REMOTE_SCRIPT_PIPE", "DOCKER_LATEST_TAG", "K8S_UNPINNED_IMAGE", "PI_*", "category:prompt_injection"];

const ALL_MODULES: Module[] = ["code", "infra", "web", "backup", "cloud"];

export const FRAMEWORKS: Framework[] = [
  {
    id: "iso27001",
    name: "ISO/IEC 27001",
    version: "2022 — Annexe A",
    description: "Mesures de sécurité de l'annexe A mesurables par CodeGate, et mesures organisationnelles attestées.",
    controls: [
      { code: "A.5.9", title: "Inventaire des informations et autres actifs associés", signals: ["asset_owners"], guidance: "Attribuez un propriétaire ou une équipe à chaque actif de l'inventaire." },
      { code: "A.5.15", title: "Contrôle d'accès", rules: ACCESS, modules: ALL_MODULES, guidance: "Fermez les accès publics et anonymes non justifiés." },
      { code: "A.5.17", title: "Informations d'authentification", rules: SECRETS, modules: ["code", "infra", "web"], guidance: "Révoquez les secrets exposés et passez par un gestionnaire de secrets." },
      { code: "A.5.24", title: "Planification et préparation de la gestion des incidents", manual: true, signals: ["detection_active"], guidance: "Documentez la procédure de réponse et activez au moins une source d'événements." },
      { code: "A.6.3", title: "Sensibilisation, enseignement et formation à la sécurité", manual: true, guidance: "Attestez le programme de sensibilisation avec ses preuves (supports, présence)." },
      { code: "A.8.2", title: "Droits d'accès privilégiés", rules: PRIVILEGE, modules: ["code", "infra", "cloud"], guidance: "Retirez root, les conteneurs privilégiés et les permissions `*`." },
      { code: "A.8.5", title: "Authentification sécurisée", rules: AUTH, modules: ["code", "infra", "web", "cloud"], signals: ["mfa_coverage"], guidance: "Clés SSH uniquement, MFA pour tous, cookies de session protégés." },
      { code: "A.8.8", title: "Gestion des vulnérabilités techniques", rules: VULNS, modules: ["code", "infra", "web"], signals: ["recent_scan"], guidance: "Appliquez les correctifs et mettez à jour les dépendances vulnérables dans les délais SLA." },
      { code: "A.8.9", title: "Gestion de la configuration", rules: CONFIG, modules: ALL_MODULES, guidance: "Corrigez les configurations faibles et versionnez la configuration de référence." },
      { code: "A.8.13", title: "Sauvegarde des informations", rules: BACKUP, modules: ["backup", "infra"], guidance: "Sauvegardes chiffrées, hors site, immuables et restauration testée." },
      { code: "A.8.15", title: "Journalisation", signals: ["logs_received"], guidance: "Envoyez à CodeGate les journaux de vos sources (IdP, WAF, cloud, applications)." },
      { code: "A.8.20", title: "Sécurité des réseaux", rules: NETWORK, modules: ["infra", "code", "cloud"], guidance: "Refus par défaut, aucun port d'administration public." },
      { code: "A.8.24", title: "Utilisation de la cryptographie", rules: CRYPTO, modules: ["code", "infra", "web", "cloud"], guidance: "TLS 1.2+ partout, HSTS, chiffrement au repos, algorithmes modernes." },
      { code: "A.8.28", title: "Codage sécurisé", rules: SECURE_CODE, modules: ["code"], guidance: "Corrigez les failles de code signalées sur les PR avant fusion." },
    ],
  },
  {
    id: "cis_v8",
    name: "CIS Controls",
    version: "v8 — sélection de mesures",
    description: "Mesures (safeguards) des CIS Controls v8 couvertes par les modules de CodeGate.",
    controls: [
      { code: "1.1", title: "Établir et maintenir un inventaire détaillé des actifs", signals: ["asset_owners"], guidance: "Complétez l'inventaire et attribuez chaque actif." },
      { code: "3.3", title: "Configurer les listes de contrôle d'accès aux données", rules: ["IAC_PUBLIC_BUCKET", "IAC_PUBLIC_ACCESS_BLOCK_DISABLED", "web.sensitive_file", "cloud.storage.*"], modules: ["code", "web", "cloud"], guidance: "Aucun stockage ni fichier sensible accessible publiquement." },
      { code: "3.11", title: "Chiffrer les données sensibles au repos", rules: ["IAC_UNENCRYPTED_STORAGE", "cloud.encryption.*", "backup.encrypted"], modules: ["code", "cloud", "backup"], guidance: "Chiffrez bases, disques et sauvegardes." },
      { code: "4.1", title: "Établir et maintenir un processus de configuration sécurisée", rules: ["category:config", "daemon.*", "docker.*", "K8S_*"], modules: ["code", "infra"], guidance: "Appliquez une configuration de référence durcie (CIS Benchmarks)." },
      { code: "4.4", title: "Mettre en œuvre un pare-feu sur les serveurs", rules: ["firewall.*", "port.public", "IAC_OPEN_*"], modules: ["infra", "code"], guidance: "Pare-feu actif, refus par défaut." },
      { code: "4.7", title: "Gérer les comptes par défaut", rules: ["ssh.root_login*", "host.uid0_accounts"], modules: ["infra"], guidance: "Désactivez la connexion root et les comptes UID 0 supplémentaires." },
      { code: "5.2", title: "Utiliser des mots de passe uniques", rules: ["ssh.password_auth", "SECRET_*", "IAC_HARDCODED_SECRET"], modules: ["infra", "code"], guidance: "Pas de mot de passe dans le code ; clés SSH ; gestionnaire de secrets." },
      { code: "5.4", title: "Restreindre les privilèges d'administration", rules: ["host.sudo_nopasswd", "docker.root", "K8S_RUN_AS_ROOT", "IAC_IAM_WILDCARD_ACTION"], modules: ["infra", "code"], guidance: "Comptes dédiés, sudo avec mot de passe, moindre privilège." },
      { code: "6.3", title: "Exiger la MFA pour les applications exposées", signals: ["mfa_coverage"], guidance: "Activez la MFA (ou le SSO) pour tous les membres." },
      { code: "7.3", title: "Gestion automatisée des correctifs du système", rules: ["updates.*"], modules: ["infra"], guidance: "Activez les mises à jour de sécurité automatiques." },
      { code: "7.4", title: "Gestion automatisée des correctifs applicatifs", rules: ["DEPENDENCY_VULNERABLE"], modules: ["code"], guidance: "Mettez à jour les dépendances vulnérables." },
      { code: "8.2", title: "Collecter les journaux d'audit", signals: ["logs_received"], guidance: "Branchez vos sources de journaux sur CodeGate." },
      { code: "11.2", title: "Réaliser des sauvegardes automatisées", rules: BACKUP, modules: ["backup", "infra"], guidance: "Planifiez des sauvegardes et surveillez leur exécution." },
      { code: "16.1", title: "Établir un processus de développement sécurisé", rules: SECURE_CODE, modules: ["code"], guidance: "Analyse de sécurité sur chaque PR, correction avant fusion." },
    ],
  },
  {
    id: "nis2",
    name: "NIS2",
    version: "Directive (UE) 2022/2555 — art. 21 §2",
    description: "Les dix mesures minimales de gestion des risques de l'article 21.",
    controls: [
      { code: "21.2.a", title: "Politiques d'analyse des risques et de sécurité des systèmes d'information", manual: true, guidance: "Attestez la politique de sécurité et son analyse de risques." },
      { code: "21.2.b", title: "Gestion des incidents", signals: ["detection_active"], manual: true, guidance: "Activez la détection et documentez la procédure de notification (24 h / 72 h)." },
      { code: "21.2.c", title: "Continuité des activités, sauvegardes et gestion de crise", rules: BACKUP, modules: ["backup", "infra"], guidance: "Sauvegardes testées et plan de continuité." },
      { code: "21.2.d", title: "Sécurité de la chaîne d'approvisionnement", rules: SUPPLY_CHAIN, modules: ["code"], guidance: "Dépendances fiables, actions et images épinglées, aucun script distant exécuté." },
      { code: "21.2.e", title: "Sécurité de l'acquisition, du développement et de la maintenance, dont la gestion des vulnérabilités", rules: [...SECURE_CODE, ...VULNS], modules: ["code", "infra", "web"], guidance: "Corrigez les failles et vulnérabilités dans les délais." },
      { code: "21.2.f", title: "Évaluation de l'efficacité des mesures", signals: ["recent_scan"], guidance: "Analyses régulières de vos actifs (au moins mensuelles)." },
      { code: "21.2.g", title: "Cyberhygiène et formation", manual: true, guidance: "Attestez les formations et règles d'hygiène." },
      { code: "21.2.h", title: "Cryptographie et chiffrement", rules: CRYPTO, modules: ["code", "infra", "web", "cloud"], guidance: "Chiffrement en transit et au repos, algorithmes à jour." },
      { code: "21.2.i", title: "Sécurité RH, contrôle d'accès et gestion des actifs", rules: [...ACCESS, ...PRIVILEGE], modules: ALL_MODULES, signals: ["asset_owners"], guidance: "Moindre privilège et inventaire attribué." },
      { code: "21.2.j", title: "Authentification multifacteur et communications sécurisées", signals: ["mfa_coverage"], rules: ["tls.*", "web.http_no_redirect"], modules: ["web", "infra"], guidance: "MFA pour tous et communications chiffrées." },
    ],
  },
  {
    id: "gdpr",
    name: "RGPD",
    version: "Règlement (UE) 2016/679 — art. 32",
    description: "Mesures techniques de sécurité du traitement.",
    controls: [
      { code: "32.1.a", title: "Pseudonymisation et chiffrement des données à caractère personnel", rules: CRYPTO, modules: ["code", "infra", "web", "cloud"], guidance: "Chiffrez les données personnelles en transit et au repos." },
      { code: "32.1.b", title: "Confidentialité, intégrité, disponibilité et résilience des systèmes", rules: [...ACCESS, ...SECRETS, ...NETWORK], modules: ALL_MODULES, guidance: "Fermez les accès non nécessaires et protégez les secrets." },
      { code: "32.1.c", title: "Rétablir la disponibilité et l'accès aux données en cas d'incident", rules: BACKUP, modules: ["backup", "infra"], guidance: "Sauvegardes restaurables, testées." },
      { code: "32.1.d", title: "Tester, analyser et évaluer régulièrement l'efficacité des mesures", signals: ["recent_scan"], guidance: "Analyses régulières et suivi des corrections." },
    ],
  },
  {
    id: "pci_dss",
    name: "PCI DSS",
    version: "v4.0 — exigences techniques",
    description: "Exigences techniques mesurables ; le périmètre des données de cartes reste à définir par l'organisation.",
    controls: [
      { code: "1.3", title: "Restreindre l'accès réseau vers et depuis l'environnement des données de cartes", rules: NETWORK, modules: ["infra", "code", "cloud"], guidance: "Segmentez et fermez les ports non nécessaires." },
      { code: "2.2", title: "Configurer et gérer les composants système de façon sécurisée", rules: CONFIG, modules: ALL_MODULES, guidance: "Configuration durcie de chaque composant." },
      { code: "3.5", title: "Protéger le PAN partout où il est stocké", rules: ["IAC_UNENCRYPTED_STORAGE", "cloud.encryption.*"], modules: ["code", "cloud"], manual: true, guidance: "Chiffrement fort des données de cartes stockées." },
      { code: "4.2", title: "Protéger le PAN par une cryptographie forte en transit", rules: ["tls.*", "web.http_no_redirect", "web.hsts_*", "api.plain_http_server"], modules: ["web", "infra"], guidance: "TLS 1.2+, HSTS, aucun échange en clair." },
      { code: "6.2", title: "Développer les logiciels spécifiques de façon sécurisée", rules: SECURE_CODE, modules: ["code"], guidance: "Revue de sécurité de chaque changement." },
      { code: "6.3.3", title: "Installer les correctifs de sécurité", rules: VULNS, modules: ["code", "infra"], guidance: "Correctifs critiques sous un mois." },
      { code: "6.4", title: "Protéger les applications web exposées", rules: ["web.*", "api.*"], modules: ["web"], guidance: "Corrigez les faiblesses des applications publiques." },
      { code: "7.2", title: "Définir et attribuer l'accès de façon appropriée", rules: [...ACCESS, ...PRIVILEGE], modules: ALL_MODULES, guidance: "Moindre privilège, accès revus." },
      { code: "8.3", title: "Authentification forte des utilisateurs et administrateurs", rules: AUTH, modules: ["infra", "web", "code"], guidance: "Mots de passe robustes ou clés, verrouillage, sessions protégées." },
      { code: "8.4", title: "MFA pour l'accès à l'environnement des données de cartes", signals: ["mfa_coverage"], guidance: "MFA pour tous les accès." },
      { code: "10.2", title: "Journaux d'audit des événements", signals: ["logs_received"], guidance: "Collectez et conservez les journaux." },
      { code: "11.3", title: "Identifier et corriger les vulnérabilités par des analyses régulières", signals: ["recent_scan"], rules: VULNS, modules: ["code", "infra", "web"], guidance: "Analyses au moins trimestrielles, et après chaque changement important." },
      { code: "12.10", title: "Réagir immédiatement aux incidents suspectés ou avérés", manual: true, signals: ["detection_active"], guidance: "Plan de réponse aux incidents testé." },
    ],
  },
  {
    id: "asvs",
    name: "OWASP ASVS",
    version: "4.0.3 — niveau 1",
    description: "Chapitres de l'Application Security Verification Standard couverts par l'analyse de code et le Web Shield.",
    controls: [
      { code: "V2", title: "Authentification", rules: ["JWT_WEAK_VERIFY", "api.basic_auth", "api.oauth_implicit", "category:auth"], modules: ["code", "web"], guidance: "Vérification robuste des identifiants et des jetons." },
      { code: "V3", title: "Gestion des sessions", rules: ["web.cookie_*"], modules: ["web"], guidance: "Cookies de session Secure, HttpOnly, SameSite." },
      { code: "V4", title: "Contrôle d'accès", rules: ["api.unauthenticated_*", "api.no_security_scheme", "web.cors_*"], modules: ["web"], guidance: "Authentification exigée, CORS restreint." },
      { code: "V5", title: "Validation, assainissement et encodage", rules: INJECTION, modules: ["code"], guidance: "Requêtes paramétrées, encodage en sortie, aucune exécution d'entrée." },
      { code: "V6", title: "Cryptographie stockée", rules: ["WEAK_HASH", "WEAK_RANDOM"], modules: ["code"], guidance: "Algorithmes modernes, générateurs aléatoires cryptographiques." },
      { code: "V8", title: "Protection des données", rules: ["web.sensitive_file", "category:secret"], modules: ["code", "web"], guidance: "Aucun secret ni fichier sensible exposé." },
      { code: "V9", title: "Communications", rules: ["tls.*", "web.hsts_*", "web.http_no_redirect", "TLS_VERIFICATION_DISABLED"], modules: ["web", "code", "infra"], guidance: "TLS partout, vérification des certificats activée." },
      { code: "V10", title: "Code malveillant", rules: ["DEPENDENCY_UNTRUSTED", "category:prompt_injection", "REMOTE_SCRIPT_PIPE"], modules: ["code"], guidance: "Dépendances vérifiées, aucune instruction cachée." },
      { code: "V12", title: "Fichiers et ressources", rules: ["PATH_TRAVERSAL", "XXE_EXTERNAL_ENTITIES"], modules: ["code"], guidance: "Chemins validés, entités externes désactivées." },
      { code: "V13", title: "API et services web", rules: ["api.*"], modules: ["web"], guidance: "Contrat d'API sécurisé (authentification, limites)." },
      { code: "V14", title: "Configuration", rules: ["web.csp_*", "web.nosniff_missing", "web.clickjacking", "web.referrer_policy_missing", "web.version_disclosure", "DJANGO_DEBUG_ENABLED"], modules: ["web", "code"], guidance: "En-têtes de sécurité et configuration de production." },
    ],
  },
];

// ─── Evaluation ───────────────────────────────────────────────────────────

export type ControlStatus = "compliant" | "partial" | "non_compliant" | "not_assessed" | "not_applicable";

export interface ComplianceFacts {
  /** Open / in-progress hub entries. */
  activeVulns: { id: string; ruleId: string; category: string; severity: Severity; title: string }[];
  /** Modules that have data for this organization. */
  modules: ReadonlySet<Module>;
  signals: Partial<Record<Signal, boolean>>;
  attestations: Map<string, { status: string; reviewBy: Date | null; note: string | null; evidenceUrl: string | null }>;
  now?: Date;
}

export interface ControlResult {
  code: string;
  title: string;
  status: ControlStatus;
  /** Why: gaps found, signal results, attestation. */
  reasons: string[];
  gaps: { id: string; title: string; severity: Severity }[];
  guidance: string;
  manual: boolean;
  attestation: { status: string; reviewBy: Date | null; note: string | null; evidenceUrl: string | null } | null;
}

export interface FrameworkResult {
  id: string;
  name: string;
  version: string;
  score: number | null;
  counts: Record<ControlStatus, number>;
  controls: ControlResult[];
}

export function matches(pattern: string, v: { ruleId: string; category: string }): boolean {
  if (pattern.startsWith("category:")) return v.category === pattern.slice(9);
  if (pattern.endsWith("*")) return v.ruleId.startsWith(pattern.slice(0, -1));
  return v.ruleId === pattern;
}

const SIGNAL_TEXT: Record<Signal, [string, string]> = {
  mfa_coverage: ["Tous les membres actifs ont la MFA ou passent par le SSO", "Des membres actifs n'ont ni MFA ni SSO"],
  logs_received: ["Des événements de sécurité ont été reçus ces 7 derniers jours", "Aucun événement de sécurité reçu ces 7 derniers jours"],
  recent_scan: ["Au moins une analyse de moins de 30 jours", "Aucune analyse depuis plus de 30 jours"],
  detection_active: ["La détection reçoit des événements et des règles sont actives", "Aucune source d'événements branchée"],
  asset_owners: ["Chaque actif principal a un propriétaire ou une équipe", "Des actifs principaux n'ont ni propriétaire ni équipe"],
};

const BLOCKING: ReadonlySet<Severity> = new Set(["critical", "high", "medium"]);

export function evaluateControl(c: Control, frameworkId: string, f: ComplianceFacts): ControlResult {
  const now = f.now ?? new Date();
  const reasons: string[] = [];
  const att = f.attestations.get(`${frameworkId}:${c.code}`) ?? null;
  const attValid = att && (!att.reviewBy || att.reviewBy > now) ? att : null;
  const base = { code: c.code, title: c.title, guidance: c.guidance, manual: !!c.manual, attestation: att };

  if (attValid?.status === "not_applicable") {
    return { ...base, status: "not_applicable", reasons: ["Déclarée non applicable par l'organisation"], gaps: [] };
  }

  const parts: ControlStatus[] = [];
  let gaps: ControlResult["gaps"] = [];

  if (c.rules?.length) {
    const assessed = (c.modules ?? []).some((m) => f.modules.has(m));
    const found = f.activeVulns.filter((v) => c.rules!.some((p) => matches(p, v)));
    gaps = found.map((v) => ({ id: v.id, title: v.title, severity: v.severity }));
    if (found.some((v) => BLOCKING.has(v.severity))) {
      parts.push("non_compliant");
      reasons.push(`${found.length} point(s) ouvert(s) dans le Vulnerability Hub`);
    } else if (found.length) {
      parts.push("partial");
      reasons.push(`${found.length} point(s) de faible gravité ouvert(s)`);
    } else if (assessed) {
      parts.push("compliant");
      reasons.push("Aucun écart détecté par les analyses");
    } else {
      reasons.push(`Pas encore de donnée : branchez ${(c.modules ?? []).map((m) => MODULE_LABEL[m]).join(", ")}`);
    }
  }

  for (const s of c.signals ?? []) {
    const value = f.signals[s];
    if (value === undefined) continue;
    parts.push(value ? "compliant" : "non_compliant");
    reasons.push(SIGNAL_TEXT[s][value ? 0 : 1]);
  }

  if (c.manual) {
    if (attValid) {
      parts.push(attValid.status === "compliant" ? "compliant" : attValid.status === "partial" ? "partial" : "non_compliant");
      reasons.push(`Attestée « ${STATUS_LABEL[attValid.status as ControlStatus] ?? attValid.status} »${attValid.evidenceUrl ? " avec preuve" : ""}`);
    } else {
      // An organisational control is never green without an attestation.
      parts.push("not_assessed");
      reasons.push(att ? "Attestation à revoir (échéance dépassée)" : "À attester par l'organisation");
    }
  }

  const status: ControlStatus = parts.includes("non_compliant")
    ? "non_compliant"
    : parts.includes("partial")
      ? "partial"
      : parts.includes("not_assessed") && parts.includes("compliant")
        ? "partial"
        : parts.includes("compliant")
          ? "compliant"
          : "not_assessed";
  return { ...base, status, reasons, gaps: gaps.slice(0, 50) };
}

export const MODULE_LABEL: Record<Module, string> = {
  code: "un dépôt",
  infra: "un serveur",
  web: "une application web",
  backup: "une sauvegarde",
  cloud: "un compte cloud",
};

export const STATUS_LABEL: Record<ControlStatus, string> = {
  compliant: "conforme",
  partial: "partiel",
  non_compliant: "non conforme",
  not_assessed: "non évalué",
  not_applicable: "non applicable",
};

export function evaluateFramework(fw: Framework, f: ComplianceFacts): FrameworkResult {
  const controls = fw.controls.map((c) => evaluateControl(c, fw.id, f));
  const counts: Record<ControlStatus, number> = { compliant: 0, partial: 0, non_compliant: 0, not_assessed: 0, not_applicable: 0 };
  for (const c of controls) counts[c.status]++;
  const assessed = counts.compliant + counts.partial + counts.non_compliant;
  return {
    id: fw.id,
    name: fw.name,
    version: fw.version,
    // Score over what could be assessed; "not assessed" is shown, not scored.
    score: assessed ? Math.round((100 * (counts.compliant + 0.5 * counts.partial)) / assessed) : null,
    counts,
    controls,
  };
}

export function frameworkById(id: string): Framework | undefined {
  return FRAMEWORKS.find((f) => f.id === id);
}
