# Référence API — CodeGate

Base : `http://localhost:4000`. Toutes les routes `/api/v1/*` privées exigent un en-tête `Authorization: Bearer <JWT>` (obtenu via signup/login). Les entrées sont validées par Zod ; une erreur renvoie `400 { error: "validation_error", issues: [...] }`. Rôles : `owner`, `admin`, `security_manager`, `developer`, `auditor`, `viewer`.

## Santé

| Méthode | Route | Description |
|---|---|---|
| GET | `/health` | Liveness |
| GET | `/ready` | Readiness (ping DB) |

## Authentification

| Méthode | Route | Auth | Description |
|---|---|---|---|
| POST | `/api/v1/auth/signup` | — | Crée l'organisation + l'utilisateur `owner`, renvoie un JWT |
| POST | `/api/v1/auth/login` | — | `{ email, password, totp? }` → JWT (TOTP requis si MFA activé) |
| POST | `/api/v1/auth/mfa/setup` | ✅ | Génère un secret TOTP, renvoie l'`otpauth://` |
| POST | `/api/v1/auth/mfa/verify` | ✅ | Confirme le premier code et active la MFA |
| POST | `/api/v1/auth/password` | ✅ | `{ currentPassword, newPassword }` — change son propre mot de passe (l'actuel est exigé) |
| GET | `/api/v1/me` | ✅ | Profil de l'utilisateur connecté (`emailVerified`, `mfaEnabled`, rôle) |
| POST | `/api/v1/auth/verify-email` | — | `{ token }` — confirme l'adresse (lien reçu à l'inscription, 48 h, usage unique) |
| POST | `/api/v1/auth/verify-email/resend` | ✅ | Renvoie le lien de vérification (3/heure) |
| POST | `/api/v1/auth/forgot-password` | — | `{ email }` → toujours `202` (pas d'énumération) ; envoie un lien valable 1 h |
| POST | `/api/v1/auth/reset-password` | — | `{ token, password }` — nouveau mot de passe, **déconnecte toutes les sessions** |
| POST | `/api/v1/auth/accept-invite` | — | `{ token, password, name? }` — active un compte invité, renvoie un JWT |

Les liens envoyés par email portent le jeton dans le fragment d'URL (`#token=…`) : jamais transmis au serveur web, ni dans les logs, ni dans l'en-tête Referer. Seul son SHA-256 est stocké (`auth_tokens`).

## Organisation & dépôts

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/organization` | tous | Organisation courante |
| GET | `/api/v1/organization/members` | tous | Membres |
| POST | `/api/v1/organization/members` | owner/admin | Invite un membre : lien d'activation par email (7 jours) si l'envoi d'emails est configuré, sinon mot de passe temporaire renvoyé une fois ; seul un owner peut créer un owner |
| POST | `/api/v1/organization/members/:id/reset-password` | owner/admin | Réinitialise le mot de passe d'un membre (temporaire renvoyé une fois ; seul un owner réinitialise un owner) |
| GET | `/api/v1/repositories` | tous | Dépôts connectés |

## Paramètres d'analyse

Voir [ARCHITECTURE-ANALYSE.md](ARCHITECTURE-ANALYSE.md). Chaque réponse contient `effective` (ce que la prochaine analyse utilisera : défauts ← organisation ← dépôt).

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/settings/analysis` | tous | Paramètres de l'organisation, effectifs, défauts et catalogue des moteurs |
| PUT | `/api/v1/settings/analysis` | owner/admin/security_manager | `{ engines?: { <id>: bool }, ignorePaths?: string[], minSeverity? }` |
| GET | `/api/v1/repositories/:id/settings` | tous | Niveau de protection + surcharges du dépôt + effectif |
| PUT | `/api/v1/repositories/:id/settings` | owner/admin/security_manager | `{ protectionLevel?: observe\|warn\|block, analysisSettings?: {…} \| null }` (`null` = revenir aux réglages de l'organisation) |

## Pull requests

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/pull-requests` | tous | Liste des PR analysées (+ compteurs) |
| GET | `/api/v1/pull-requests/:id` | tous | Détail : findings, secrets, dépendances + `lastAnalysis` (moteurs exécutés / sautés / en échec, ou PR non analysable) |
| POST | `/api/v1/pull-requests/:id/rescan` | tous | Relance l'analyse (enqueue) |

## Politiques

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/policies` | tous | Politiques de l'organisation |
| POST | `/api/v1/policies` | owner/admin/security_manager | Crée une règle `{ rule, action, severityThreshold, repositoryId? }` |

## Agent Guard (§5.4)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/repositories/:id/agent-policies` | tous | Politiques effectives (défaut + overrides) |
| PUT | `/api/v1/repositories/:id/agent-policies` | owner/admin/security_manager | Définit une règle `{ permission, decision, allowlist }` (refuse d'assouplir `modify_secrets`) |
| POST | `/api/v1/agent/guard` | tous | Enforcement : `{ repositoryId, permission, target?, agentId? }` → `{ decision, reason }` (journalisé en `ai_agent`) |

Permissions : `read_repo`, `modify_file`, `install_dependency`, `run_shell`, `network_access`, `modify_secrets`, `deploy_production`, `delete_files`. Décisions : `allow`, `deny`, `require_approval`.

## Intégrations

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET/POST/DELETE | `/api/v1/integrations/linear` | POST/DELETE : owner/admin(/security_manager) | Connexion Linear `{ apiKey, teamId }` (clé chiffrée, jamais renvoyée) |
| GET/POST/DELETE | `/api/v1/integrations/slack` | idem | Connexion Slack `{ webhookUrl }` (URL chiffrée) |
| POST | `/api/v1/integrations/slack/test` | tous | Envoie une alerte de test |
| GET/POST/DELETE | `/api/v1/integrations/gitlab` | POST/DELETE : owner/admin/security_manager | GitLab : POST (re)génère le token de webhook (renvoyé une fois) |
| GET/POST/DELETE | `/api/v1/integrations/jira` | idem | Connexion Jira `{ baseUrl, email, apiToken, projectKey }` (token chiffré) |
| GET/POST/DELETE | `/api/v1/integrations/scim` | owner/admin | SCIM : POST (re)génère le bearer token (renvoyé une fois) |
| GET/POST/DELETE | `/api/v1/integrations/saml` | owner/admin | SAML : config IdP `{ idpEntityId, idpSsoUrl, idpCert }` |

## SSO entreprise (§12.2 P3)

### SCIM 2.0 — `/scim/v2/*` (auth : bearer SCIM token)

| Méthode | Route | Description |
|---|---|---|
| POST | `/scim/v2/Users` | Provisionne un utilisateur (`userName`, `displayName`, `active`) |
| GET | `/scim/v2/Users` | Liste (filtre `userName eq "x"`) |
| GET | `/scim/v2/Users/:id` | Détail |
| PATCH | `/scim/v2/Users/:id` | Met à jour `active` (dé/réactivation) |
| DELETE | `/scim/v2/Users/:id` | Désactivation douce (204) |

Un compte désactivé ne peut plus se connecter (`login` → 403 `account_disabled`).

### SAML — `/saml/:orgId/*` (public)

| Méthode | Route | Description |
|---|---|---|
| GET | `/saml/:orgId/metadata` | Métadonnées SP (XML) à fournir à l'IdP |
| GET | `/saml/:orgId/login` | SSO SP-initié → redirection vers l'IdP |
| POST | `/saml/:orgId/acs` | Consomme l'assertion signée → provisioning JIT → JWT CodeGate |

## Audit & conformité (§5.8)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/audit-events` | tous | Journal filtrable `{ from?, to?, action?, limit? }` |
| POST | `/api/v1/audit/export` | tous | Dossier de preuves `{ format: json\|csv\|pdf, repositoryId?, from?, to?, severityThreshold? }` (fichier téléchargeable) |

## Plateforme — App GitHub en un clic

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/platform/github-app` | tous | `{ configured, source: env\|database, slug, canConfigure }` |
| POST | `/api/v1/platform/github-app/manifest` | opérateur (owner, MFA) | `{ name, githubOrganization? }` → formulaire *App manifest* à poster vers GitHub (permissions : contents/metadata lecture, pull_requests/checks écriture ; webhook `/webhooks/github`) |
| POST | `/api/v1/platform/github-app/complete` | opérateur | `{ code, state }` (retour de GitHub) → échange le code contre les identifiants de l'App, stockés chiffrés (`platform_settings`) |

L'opérateur est l'owner de `PLATFORM_ORG_ID`, ou à défaut de la première organisation créée. Les variables `GITHUB_APP_*` restent prioritaires si elles sont définies.

## Findings & GitHub (US01, US02)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/findings` | tous | `?repositoryId&status&severity&limit` — problèmes de code de l'organisation |
| PATCH | `/api/v1/findings/:id` | dev+ (faux positif : owner/admin/security_manager) | `{ status: open\|acknowledged\|resolved\|false_positive, reason? }` — un faux positif est mémorisé (règle + fichier) pour les analyses suivantes et sort du score ; la PR est re-notée |
| GET | `/api/v1/github/install-url` | gestion | Lien d'installation de la GitHub App avec un `state` signé (15 min) |
| POST | `/api/v1/github/link` | gestion | `{ installationId, state, code? }` (retour de GitHub) → lie l'installation à l'organisation et importe les dépôts choisis. Si l'App a ses identifiants OAuth, `code` est exigé et GitHub doit confirmer que **ce compte GitHub a accès à l'installation** (sinon 403 `installation_not_authorized`, journalisé) ; une installation déjà liée ailleurs est refusée (409). |
| GET | `/api/v1/github/installations` | tous | Installations liées et nombre de dépôts |
| DELETE | `/api/v1/github/installations/:id` | gestion | Révoque : désinstalle l'App côté GitHub et délie |

**Sessions et MFA (§10.2)** : les jetons expirent après 12 h. Les rôles owner/admin doivent avoir activé la MFA pour toute action d'administration (`403 mfa_enrollment_required` sinon) ; `POST /api/v1/auth/mfa/verify` renvoie une nouvelle session qui porte la MFA. Désactivable par `MFA_REQUIRED_FOR_ADMINS=false` (tests).

**Analyse** : secrets et règles de code exécutés par le moteur Rust (WebAssembly, arbre syntaxique pour JS/TS — voir `services/scan-engine`), repli TypeScript automatique ; `GET /health` renvoie `scanEngine`. Dépendances enrichies en ligne (OSV : vulnérabilités connues ; registre npm : paquet inexistant/halluciné, âge, mainteneurs, licence, scripts d'installation, popularité) et détection de prompt injection (détournement d'instructions, ordres adressés à un agent, faux messages système, exfiltration de secrets, caractères invisibles / Trojan Source, fichiers de consignes d'agents) — chaque détection est journalisée (`security.prompt_injection_detected`).

## Approbations, membres, secrets, GitLab

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/approvals` | tous | `?status=pending\|approved\|denied\|expired` — demandes d'approbation humaine |
| POST | `/api/v1/approvals/:id/decision` | owner/admin/security_manager | `{ decision: approve\|deny, reason? }` ; un déploiement approuvé passe `authorized`, refusé `blocked` |
| GET | `/api/v1/agent/approvals/:id` | tous | Statut d'une demande, interrogé par l'agent |
| PATCH | `/api/v1/organization/members/:id` | owner/admin | `{ role?, active? }` — jamais sans owner actif, pas sur soi-même, l'admin ne touche pas aux owners |
| GET | `/api/v1/secrets/:id/revocation` | tous | Procédure de révocation guidée par fournisseur (AWS, Stripe, OpenAI, Anthropic, GitHub, Google, Slack, clé privée, base de données) |
| POST | `/api/v1/secrets/:id/revoked` | dev+ | Preuve de remédiation : secret marqué révoqué, PR re-notée |
| PUT | `/api/v1/integrations/gitlab/api` | gestion | `{ baseUrl (https), accessToken }` — jeton vérifié puis chiffré ; les MR sont alors analysées sur leur vrai diff et reçoivent un statut « CodeGate » + une note |

`POST /api/v1/agent/guard` : quand la politique exige une approbation, la réponse contient `approvalId` ; une même action redemandée réutilise la même demande, et une approbation reste valable 24 h. Le Deploy Gate crée aussi une demande quand il renvoie `requires_approval` (notification Slack). Les dépendances sont analysées pour npm, PyPI (`requirements*.txt`, `pyproject.toml`) et Go (`go.mod`).

## Infra Shield — serveurs (extension §3)

Un agent **en lecture seule** (`/agent/codegate-agent.py`, Python 3 sans dépendance) tourne sur le serveur et envoie ses constats. CodeGate ne scanne jamais un hôte depuis l'extérieur : détenir le token d'agent sur la machine vaut preuve de propriété.

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| POST | `/api/v1/servers/connect` | owner/admin/security_manager | `{ name, environment?, provider? }` → serveur + **token d'agent affiché une seule fois** (`cg_srv_…`, stocké haché) |
| GET | `/api/v1/servers` | tous | Liste avec score et compteurs (critique / élevé / total) |
| GET | `/api/v1/servers/:id` | tous | Détail : constats triés par gravité + derniers faits remontés |
| GET | `/api/v1/servers/:id/security-score` | tous | `{ securityScore, lastReportAt }` |
| POST | `/api/v1/servers/:id/rotate-token` | owner/admin/security_manager | Révoque l'ancien token, en émet un nouveau |
| DELETE | `/api/v1/servers/:id` | owner/admin/security_manager | Retire le serveur et ses constats |
| GET | `/api/v1/reports/infrastructure` | tous | Rapport d'organisation (score moyen, constats par serveur) |
| POST | `/api/v1/agent/report` | bearer `cg_srv_…` | Ingestion du rapport d'agent → règles → constats + score 0–100 ; alerte Slack si critique |

Contrôles : ports dangereux publics (Docker API, bases, Redis, Elasticsearch, Memcached, 8080 — y compris ports publiés par Docker), SSH (root, mot de passe, MaxAuthTries), firewall (UFW / nftables / iptables), Fail2ban / CrowdSec si SSH est exposé, conteneurs (socket Docker, privileged, capacités, root, limite mémoire), mises à jour de sécurité en attente et automatiques. Une valeur non vérifiable (agent non root) est signalée comme telle, jamais considérée comme sûre.

## BruteForce Shield (extension §4)

**Protection de CodeGate lui-même** (`/api/v1/auth/*`) : compteurs en base, par compte **et** par IP.

| Point d'entrée | Seuil | Blocage |
|---|---|---|
| Login, par compte | 5 échecs / 10 min | 5 min, doublé à chaque récidive (max 1 h) |
| Login, par IP | 20 échecs / 10 min | idem |
| Code MFA (TOTP), par compte | 3 échecs / 5 min | idem |
| Inscription, par IP | 5 demandes / heure | 1 h |

Réponse en cas de blocage : `429 { error: "too_many_attempts", message, retry_after }` + en-tête `Retry-After`. Un email inconnu coûte le même temps de hachage qu'un mauvais mot de passe (pas d'énumération par le temps). Verrouillage d'un compte → audit `auth.lockout` + alerte Slack.

**Tests autorisés des applications du client** — uniquement sur une origine HTTPS vérifiée (DNS TXT `_codegate-verification.<hôte>` = `codegate-verification=<token>`, ou fichier `/.well-known/codegate-verification.txt`), adresses publiques uniquement, pas de redirection suivie, 20 requêtes max, espacées, 10 tests / heure / organisation, confirmation explicite pour la production.

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/bruteforce/policies` | tous | Politiques attendues |
| POST | `/api/v1/bruteforce/policies` | owner/admin/security_manager | Upsert par endpoint `{ endpoint, maxAttempts, windowSeconds, lockoutSeconds, strategy?, applyTo?, captchaAfter?, alertAfter? }` |
| DELETE | `/api/v1/bruteforce/policies/:id` | owner/admin/security_manager | Supprimer |
| GET / POST | `/api/v1/bruteforce/targets` | tous / gestion | Cibles `{ name, origin (https), environment }` → token de vérification |
| POST | `/api/v1/bruteforce/targets/:id/verify` | gestion | Vérifie la preuve DNS ou fichier |
| DELETE | `/api/v1/bruteforce/targets/:id` | gestion | Retirer la cible et ses résultats |
| POST | `/api/v1/bruteforce/tests` | gestion | `{ targetId, testType: login_lockout\|account_enumeration, endpoint, testAccount, emailField?, passwordField?, maxAttempts? (≤20), confirmProduction? }` → résultat `pass/warn/fail`, seuil mesuré, portée (compte / IP), preuves |
| GET | `/api/v1/bruteforce/tests[/:id]` | tous | Historique et détail |

## Backup Shield — sauvegardes (extension §5)

CodeGate ne reçoit **jamais** les données : l'outil `codegate-backup` (`/agent/codegate-backup.py`, Python 3 sans dépendance) déclare des métadonnées avec un token par job (`cg_bkp_…`, stocké haché).

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/backups` | tous | Jobs avec statut (`healthy`/`attention`/`critical`), score de récupération, prêt-ransomware |
| POST | `/api/v1/backups` | gestion | `{ name, type: postgres\|mysql\|mongodb\|files\|other, frequencyHours?, serverId? }` → token affiché une fois |
| GET | `/api/v1/backups/:id` | tous | Job, 30 dernières exécutions, 10 derniers tests de restauration, contrôles §5.4 |
| POST | `/api/v1/backups/:id/verify` | tous | Réévalue maintenant (chiffrement, intégrité, fraîcheur…) |
| POST | `/api/v1/backups/:id/restore-test` | gestion | Renvoie la commande de restauration isolée à lancer côté client (PostgreSQL) |
| POST | `/api/v1/backups/:id/rotate-token` | gestion | Nouveau token, l'ancien est révoqué |
| DELETE | `/api/v1/backups/:id` | gestion | Retire le suivi (les sauvegardes ne sont pas touchées) |
| GET | `/api/v1/reports/backup` | tous | Score de récupération, part chiffrée, part testée par restauration |
| POST | `/api/v1/backups/agent/run` | bearer `cg_bkp_` | Exécution : sha256, taille, chiffrement détecté, transit, emplacement de clé, stockage, immutabilité, rétention |
| POST | `/api/v1/backups/agent/verify` | bearer `cg_bkp_` | `{ sha256 }` d'une copie re-téléchargée → intègre ou altérée (alerte) |
| POST | `/api/v1/backups/agent/restore-test` | bearer `cg_bkp_` | Résultat d'une restauration dans un conteneur jetable `--network none` |

Contrôles : exécution reçue, fraîcheur (> 1,5 × fréquence ⇒ sauvegarde manquante, détectée à la lecture), succès, chiffrement au repos (algorithme détecté depuis l'en-tête : age, OpenPGP, openssl…), en transit, clé hors serveur, SHA-256, intégrité revérifiée, copie hors site, compte séparé, rétention ≥ 30 j, immutabilité, restauration testée < 30 j. L'agent Infra (v1.1) signale aussi une base de données sans aucun job de sauvegarde (noms d'outils uniquement, jamais les lignes de commande).

## RGPD, maintenance et Linear

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/organization/export` | owner/admin | Export JSON complet (portabilité) — sans hachés de mot de passe, secrets MFA, jetons ni identifiants d'intégration |
| DELETE | `/api/v1/organization` | owner | `{ confirmName }` (nom exact) → effacement définitif de l'organisation et de toutes ses données (cascade) |
| DELETE | `/api/v1/account` | tous | Le membre efface son compte (refusé pour le dernier owner) |
| GET/POST | `/api/v1/cron/maintenance` | `Authorization: Bearer <CRON_SECRET>` | Quotidien (Vercel Cron) : purge de rétention (PR > `RETENTION_DAYS`, audit > `AUDIT_RETENTION_DAYS`), alerte « sauvegarde manquante » et « agent serveur silencieux » (une fois, réarmée au rapport suivant) |
| POST | `/api/v1/integrations/linear/webhook` | gestion | Génère l'URL et le secret du webhook Linear |
| POST | `/webhooks/linear/:orgId` | `linear-signature` (HMAC-SHA256) | Issue terminée/annulée → statut de remédiation synchronisé ; terminée ⇒ problèmes de la PR résolus. Anti-rejeu 5 min |

Le dossier de preuves (`/api/v1/audit/export`) inclut désormais l'infrastructure (scores et points ouverts par serveur), les politiques et tests anti brute force, et l'état des sauvegardes (score de récupération, contrôles en échec). L'agent Infra v1.2 audite aussi le TLS des écoutes locales (443/8443/9443) : protocole, TLS 1.0/1.1 acceptés, expiration et auto-signature du certificat.

## Inventaire d'actifs & Vulnerability Hub (extension plateforme §4.1, §4.6)

Chaque dépôt, serveur (et ses conteneurs / services en écoute), cible web vérifiée et job de sauvegarde a un **actif**, créé automatiquement. Chaque module (PR, analyse de dépôt, rapport d'agent, sauvegarde) envoie au hub l'ensemble de ses constats pour son périmètre : ce qui n'est plus remonté passe `fixed`, ce qui revient après correction est rouvert. Une PR fermée ou fusionnée (webhooks GitHub `closed`, GitLab `close`/`merge`) sort du hub : l'analyse du dépôt prend le relais.

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/assets` | tous | Inventaire (`type`, `status`, `team`, `q`) avec compteurs de vulnérabilités ouvertes ; crée au passage les actifs manquants |
| GET | `/api/v1/assets/:id` | tous | Actif, composants, relations, historique, vulnérabilités ouvertes (enfants inclus) |
| PATCH | `/api/v1/assets/:id` | owner/admin/security_manager | Criticité (1–5), environnement, exposition, propriétaire, équipe, étiquettes, données sensibles, statut → historique, priorités recalculées, responsable / équipe propagés aux vulnérabilités non réassignées |
| POST | `/api/v1/assets` | gestion | Déclare un actif (domaine, URL, API, base, ressource cloud…) |
| POST | `/api/v1/assets/import` | gestion | `{ csv }` — en-tête `type,name,environment,criticality,team,owner_email,tags,internet_facing,sensitive_data`, séparateur `,` ou `;`, étiquettes séparées par `|`, 1 000 lignes max |
| DELETE | `/api/v1/assets/:id` | gestion | Actifs déclarés uniquement (`409 asset_managed_by_module` sinon) |
| GET | `/api/v1/vulnerabilities` | tous | Triées par priorité ; filtres `status` (`active` par défaut, `all`, ou un statut), `severity`, `source` (`pr`/`repo_scan`/`infra`/`backup`), `assetId`, `assigneeId` (`me`/`none`/uuid), `team`, `overdue`, `q`, `limit`, `offset` |
| GET | `/api/v1/vulnerabilities/summary` | tous | Score global 0–100, ouvertes par sévérité / origine, hors délai, respect des SLA (90 j), délai moyen de correction des critiques, actifs critiques exposés |
| GET | `/api/v1/vulnerabilities/:id` | tous | Détail, dont `priorityDetail` (facteurs et points du score) |
| PATCH | `/api/v1/vulnerabilities/:id` | owner/admin/security_manager/developer | `status`, `reason`, `assigneeId`, `team`, `dueAt`. `accepted` / `false_positive` : triage uniquement, justification obligatoire. Faux positif sur du code ⇒ suppression mémorisée ; risque accepté sur un serveur ⇒ acceptation Infra Shield. Un développeur ne peut s'assigner que lui-même |
| POST | `/api/v1/vulnerabilities/bulk` | triage | `{ ids[], status?, assigneeId?, team? }` (200 max) |
| POST | `/api/v1/vulnerabilities/:id/ticket` | owner/admin/security_manager/developer | `{ provider: linear | jira | github }` → ticket créé, lien enregistré, statut `in_progress`. GitHub Issues : dépôts GitHub uniquement, permission App `issues: write` |
| GET/PUT | `/api/v1/sla-policy` | tous / owner-admin | Délais en jours par sévérité (défaut 7 / 30 / 90 / 180) ; un PUT recalcule toutes les échéances ouvertes |

**Priorité (0–100)** : base = sévérité (critique 70, haute 50, moyenne 30, basse 12) ou CVSS × 7 ; + 20 si la CVE est au catalogue CISA KEV ; + 3 / 7 / 12 selon l'EPSS (≥ 1 % / 10 % / 50 %) ; ± exposition (+ 10 Internet, − 5 interne) ; ± criticité de l'actif (+ 10 … − 10) ; + 5 données sensibles ; + 3 correctif disponible. EPSS (FIRST) et KEV (CISA) sont rafraîchis chaque jour par la maintenance ; seuls des identifiants CVE sont envoyés à ces services.

**Maintenance quotidienne** : crée les actifs manquants, réévalue les sauvegardes (fraîcheur), rafraîchit EPSS / KEV et rescore, puis envoie une alerte Slack par organisation pour les vulnérabilités dont l'échéance vient d'être dépassée (une fois, réarmée à la réouverture ou au changement d'échéance).

## Clés d'API (extension plateforme §8.2)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/api-keys` | owner/admin | Clés de l'organisation (préfixe, droits, expiration, dernier usage, révocation) |
| POST | `/api/v1/api-keys` | owner/admin (pas avec une clé) | `{ name, scope: read | write, expiresInDays (défaut 90, null = jamais) }` → la clé `cgk_…` n'est renvoyée qu'une fois ; seul son SHA-256 est stocké |
| DELETE | `/api/v1/api-keys/:id` | owner/admin | Révocation immédiate |

Utilisation : `Authorization: Bearer cgk_…`. Une clé `read` agit comme `viewer`, une clé `write` comme `security_manager` ; aucune n'est owner/admin (pas de gestion des membres, connecteurs ou clés). Clé inconnue, expirée ou révoquée ⇒ `401 invalid_api_key`.

## Web Shield — applications web et API (extension plateforme §4.3, phase B)

Contrôle **passif** d'origines HTTPS dont la propriété est prouvée (même preuve que BruteForce Shield : TXT `_codegate-verification.<hôte>` ou fichier `/.well-known/codegate-verification.txt` ; une origine déjà prouvée pour BruteForce Shield l'est d'office). Garde-fous : HTTPS et adresses publiques uniquement (pas de SSRF), aucune redirection suivie hors de l'origine, budget de requêtes (15–100, 40 par défaut), 200 ms entre deux requêtes, User-Agent identifiable, fenêtre horaire UTC optionnelle, arrêt pris en compte avant la requête suivante.

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/scan-targets` | tous | Cibles, état de vérification, dernier scan |
| POST | `/api/v1/scan-targets` | owner/admin/security_manager/devops | `{ name, origin (https://hôte[:port]), environment, openapiPath?, windowStartHour?, windowEndHour?, maxRequests? }` |
| PATCH / DELETE | `/api/v1/scan-targets/:id` | gestion | Réglages / retrait (résultats et actif supprimés) |
| POST | `/api/v1/scan-targets/:id/verify` | gestion | Vérifie la preuve de propriété |
| POST | `/api/v1/scan-targets/:id/scans` | gestion | Lance un scan (`409 target_not_verified`, `outside_scan_window`, `scan_in_progress`) |
| GET | `/api/v1/web-scans/:id`, `/api/v1/scan-targets/:id/scans` | tous | Statut, requêtes envoyées, score, constats |
| POST | `/api/v1/web-scans/:id/stop` | gestion | Arrêt immédiat |
| POST | `/api/v1/scan-targets/:id/discover` | gestion | Sous-domaines de l'hôte vérifié depuis Certificate Transparency (crt.sh) → actifs `domain` enfants, marqués non vérifiés, jamais contactés |
| POST | `/api/v1/openapi/analyze` | tous | `{ document }` (OpenAPI 3 / Swagger 2 en JSON, 2 Mo) → opérations sans authentification, écritures anonymes, routes d'administration exposées, serveurs HTTP, clé d'API en query, Basic, flux implicite, champs sans `maxLength`. Rien n'est appelé ni conservé |

Contrôles : CSP absente ou `unsafe-inline` sans nonce, HSTS absent ou court, `nosniff`, clickjacking (ni X-Frame-Options ni `frame-ancestors`), Referrer-Policy, version divulguée (`Server`, `X-Powered-By`), cookies sans `Secure` / `HttpOnly` / `SameSite`, CORS qui reflète une origine étrangère (avec ou sans identifiants), HTTP sans redirection HTTPS, certificat expiré / proche de l'expiration / non reconnu / pour un autre nom, TLS 1.0 / 1.1 acceptés, fichiers sensibles exposés (`.env`, `.git`, dumps SQL, `config.yml`, `wp-config.php.bak`, `server-status`, `phpinfo.php`, `.DS_Store`) reconnus à leur contenu (une page 200 générique n'est pas un fichier exposé). Un scan complet alimente le Vulnerability Hub (origine `web`).

## Infrastructure as Code (extension plateforme §4.5, phase B)

Règles appliquées aux PR et aux analyses de dépôt (moteur `config`) : Terraform, manifestes Kubernetes et templates Helm, CloudFormation — `IAC_OPEN_ADMIN_PORT` (0.0.0.0/0 sur SSH, RDP, bases, Docker, kubelet… — le port est cherché dans le même bloc), `IAC_OPEN_INGRESS`, `IAC_PUBLIC_BUCKET`, `IAC_PUBLIC_ACCESS_BLOCK_DISABLED`, `IAC_UNENCRYPTED_STORAGE`, `IAC_PUBLIC_DATABASE`, `IAC_IAM_WILDCARD_ACTION`, `IAC_PUBLIC_PRINCIPAL`, `IAC_HARDCODED_SECRET`, `IAC_IMDSV1_ALLOWED`, `K8S_PRIVILEGED_CONTAINER`, `K8S_ALLOW_PRIVILEGE_ESCALATION`, `K8S_HOST_NAMESPACE`, `K8S_HOSTPATH_MOUNT`, `K8S_RUN_AS_ROOT`, `K8S_DANGEROUS_CAPABILITY`, `K8S_UNPINNED_IMAGE`, `K8S_SECRET_IN_ENV_VALUE`, `K8S_CLUSTER_ADMIN_BINDING`.

## SSO OpenID Connect (extension plateforme §8.2)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET / PUT / DELETE | `/api/v1/integrations/oidc` | owner/admin | `{ issuer, clientId, clientSecret, allowedDomains[], jitProvisioning }` — découverte vérifiée à l'enregistrement, secret chiffré |
| GET | `/oidc/:orgId/login` | public | Redirection vers le fournisseur (code + PKCE S256, `state` chiffré, cookie lié au navigateur, 10 min) |
| GET | `/oidc/:orgId/callback` | public | Vérifie l'ID token (signature JWKS RS256/PS256/ES256 — jamais `none` ni HMAC —, émetteur, audience, expiration, nonce, e-mail vérifié, domaine autorisé), puis redirige vers `/login#sso_token=…` (fragment, jamais envoyé à un serveur) ; échec → `/login#sso_error=<code>` |

**Rôle `devops`** : gère les actifs et les cibles web, traite les vulnérabilités (statut, responsable, tickets) ; n'accepte pas de risque et n'écarte pas de faux positif (réservé owner/admin/security_manager).

## Detect & Respond — événements, règles, incidents (extension plateforme §4.7, phase C)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| POST | `/api/v1/events` | owner/admin/security_manager (ou clé d'API `write`) | `{ format: codegate \| cloudtrail \| ecs \| okta \| entra_signin \| entra_audit, payload }` — 1 000 événements par lot, horodatage dans ±24 h / 30 j, IP validées, clés ressemblant à des secrets masquées dans `raw`, conservation 90 j. La détection tourne après la réponse |
| GET | `/api/v1/events` | SOC, sécurité, audit | Recherche (`type`, `source`, `ip`, `user`, `hours`, `limit`) |
| GET | `/api/v1/integrations/idp-logs` | SOC, sécurité, audit | Connecteurs de journaux d'identité (Okta, Entra ID) : réglages non secrets, dernier passage, statut |
| PUT | `/api/v1/integrations/idp-logs/okta` | owner/admin/security_manager | `{ authMode: "api_token", domain, apiToken }` ou `{ authMode: "oauth", domain, clientId, privateKey, keyId? }` — domaine `*.okta.com` uniquement, secret chiffré |
| PUT | `/api/v1/integrations/idp-logs/entra` | owner/admin/security_manager | `{ tenantId, clientId, clientSecret }` — secret chiffré |
| POST | `/api/v1/integrations/idp-logs/:provider/test` | owner/admin/security_manager | Authentifie et lit un événement par journal ; rien n'est stocké. 422 `{ error }` si refus |
| POST | `/api/v1/integrations/idp-logs/:provider/pull` | owner/admin/security_manager | Synchronisation immédiate (au plus une par minute), puis détection sur la période couverte |
| PATCH / DELETE | `/api/v1/integrations/idp-logs/:provider` | `{ enabled }` / owner, admin | Pause ou déconnexion (les événements importés restent) |
| GET/POST | `/api/v1/cron/idp-logs` | `Bearer CRON_SECRET` | Passage périodique de tous les connecteurs actifs (aussi inclus dans la maintenance quotidienne) |
| GET | `/api/v1/detection-rules` | tous | Règles intégrées (AUTH-001 force brute puis succès T1110, AUTH-002, AUTH-003 pulvérisation, NET-001 balayage de ports T1046, WEB-001 rafale WAF T1190, CLOUD-001 journalisation coupée T1562.008, CLOUD-002 clé d'accès créée, PRIV-001 élévation T1098) et personnalisées |
| POST | `/api/v1/detection-rules` | owner/admin/security_manager | `{ code (ABC-123), name, severity, mitre[], definition }` — `single`, `threshold`, `distinct`, `sequence` (voir `ruleDefinitionSchema`) |
| PATCH / DELETE | `/api/v1/detection-rules/:code` | idem | Activer / désactiver (règles intégrées comprises) ; supprimer une règle personnalisée |
| POST | `/api/v1/detection/run` | idem | Relancer la détection |
| GET | `/api/v1/incidents`, `/api/v1/incidents/:id` | SOC, sécurité, audit, lecture | Liste ; détail avec chronologie, événements et premières vérifications |
| PATCH | `/api/v1/incidents/:id` | owner/admin/security_manager/soc_analyst | `status` (open, investigating, contained, closed, false_positive — conclusion obligatoire pour clore), `assigneeId`, `resolution` |
| POST | `/api/v1/incidents/:id/notes` | idem | Note dans la chronologie |
| POST | `/api/v1/incidents/:id/actions` | idem | `notify_slack`, `create_ticket` (Linear sinon Jira), `export_evidence` (incident + événements en JSON) immédiats ; `disable_member`, `revoke_api_key` (comptes et clés CodeGate) **uniquement après approbation** (page Approbations, 24 h) |

Une même règle qui se redéclenche pour le même groupe (IP, compte…) enrichit l'incident actif au lieu d'en ouvrir un autre ; des événements déjà rattachés à un incident clos ne le rouvrent pas. Bloquer une adresse ou isoler une machine reste du ressort des outils du client (pare-feu, WAF, EDR).

## Compliance Center (extension plateforme §4.8, phase C)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/compliance` | tous | Score par référentiel : ISO/IEC 27001:2022 (annexe A), CIS Controls v8 (sélection), NIS2 art. 21 §2, RGPD art. 32, PCI DSS v4.0, OWASP ASVS 4.0.3 niveau 1 |
| GET | `/api/v1/compliance/:framework` | tous | Contrôles avec statut, raisons, écarts (liens vers le Vulnerability Hub) et conduite à tenir |
| PUT / DELETE | `/api/v1/compliance/:framework/controls/:code` | owner/admin/security_manager | Attestation `{ status, note, evidenceUrl, team, reviewBy }` — contrôles organisationnels ; un contrôle mesuré ne peut être que déclaré `not_applicable` (`422 measured_control`) |

Un contrôle est mesuré par les points ouverts du hub (motifs de règles), par des signaux (MFA ou SSO de tous les membres, journaux reçus sous 7 j, analyse de moins de 30 j, actifs attribués) ou par attestation (revue annuelle par défaut). Sans source de données il reste **non évalué** et n'entre pas dans le score.

## Posture cloud — import Prowler (extension plateforme §4.5, phase C)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| POST | `/api/v1/cloud/prowler-import` | owner/admin/security_manager/devops | `{ report }` — rapport Prowler JSON (OCSF ≥ v4, ou JSON classique v3), 20 Mo. Le compte devient un actif, chaque ressource en échec un actif enfant, chaque contrôle en échec une vulnérabilité (origine `cloud`, famille `cloud.<iam\|mfa\|network\|storage\|encryption\|access\|config>.<check>`). L'import remplace l'état précédent du compte |

Avec l'import Prowler, les identifiants cloud restent chez le client. Les connecteurs directs ci-dessous sont l'alternative en lecture seule.

### Connecteurs cloud directs et dérive IaC (phase C / D)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/cloud/connections` | tous | Connexions de l'organisation (jamais de secret ; pour AWS, la relation d'approbation à créer avec l'external id) |
| POST | `/api/v1/cloud/connections` | owner/admin/security_manager/devops | AWS `{ provider, name, accountId, roleArn, regions[≤6] }` (external id généré) · Azure `{ subscriptionId, tenantId, clientId, clientSecret }` (rôle Reader) · GCP `{ projectId, serviceAccountKey }` (rôle Viewer). Secrets chiffrés AES-256-GCM. 409 si le compte est déjà connecté |
| PATCH | `/api/v1/cloud/connections/:id` | idem | `{ name?, repositoryIds?, regions?, clientSecret?, serviceAccountKey? }` — dépôts liés pour la dérive, rotation du secret |
| DELETE | `/api/v1/cloud/connections/:id` | idem | Supprime la connexion (les actifs et constats importés restent) |
| POST | `/api/v1/cloud/connections/:id/test` | idem | Vérifie les identifiants (AWS : AssumeRole + GetCallerIdentity sur le bon compte) ; `{ ok, identity }` ou `{ ok: false, code, message }` |
| POST | `/api/v1/cloud/connections/:id/sync` | idem | Inventaire en lecture seule (machines, stockages, bases, groupes de sécurité / NSG / pare-feu, utilisateurs IAM AWS) : chaque ressource devient un actif `cloud_resource`, chaque défaut une vulnérabilité d'origine `cloud` (`cloud.storage.bucket_public`, `cloud.network.admin_port_open`, `cloud.mfa.user_without_mfa`, `cloud.iam.access_key_old`…). Appels paginés, espacés (~20/s), plafonnés (1 500 appels, 2 000 ressources) ; un inventaire partiel ne clôt aucun constat |
| GET | `/api/v1/cloud/connections/:id/inventory` | tous | Dernier inventaire normalisé (attributs de sécurité uniquement) |
| GET | `/api/v1/cloud/connections/:id/drift` | tous | Par dépôt lié (dernière analyse terminée) : ressources Terraform `missing`, `changed` (public, chiffrement, versionnement, ports ouverts à Internet, avec fichier et ligne), `unresolved` (nom calculé) ; et `extra` (dans le compte, dans aucun dépôt) |

AWS : la session assumée est restreinte par une politique de session listant les seules actions de lecture utilisées ; le principal CodeGate est `CLOUD_AWS_PRINCIPAL_ARN` (identifiants de la chaîne AWS standard). L'analyse d'un dépôt enregistre désormais les ressources Terraform déclarées (adresse, fichier, ligne, attributs de sécurité littéraux — pas de code).

## Direction, exports, synthèse e-mail, périmètres (extension plateforme §4.9, §8.1)

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/dashboard/executive` | owner/admin/security_manager/auditor | Indicateurs (score, critiques, délais, actifs critiques exposés, incidents, conformité), tendance 90 j (relevé quotidien), principaux risques, incidents majeurs |
| GET | `/api/v1/vulnerabilities/export` | tous (périmètre appliqué) | `format=xlsx` (défaut) ou `csv`, mêmes filtres que la liste, 20 000 lignes ; cellules commençant par `= + - @` neutralisées |
| GET / PUT | `/api/v1/reports/subscription` | idem direction | `{ frequency: weekly \| monthly \| null }` — synthèse envoyée le lundi ou le 1er du mois (maintenance quotidienne, Resend) |
| PUT | `/api/v1/organization/members/:id/scope` | owner/admin | ABAC : `{ scopeTeams[] }` — le membre ne voit et ne traite que les actifs (et leurs vulnérabilités) de ces équipes ; vide = toutes. Owners, admins et clés d'API ne sont jamais restreints |

**Rôle `soc_analyst`** : événements, incidents (statut, assignation, notes, actions — les actions sensibles restant soumises à approbation par owner/admin/security_manager).

## Phase D — DAST actif, ZAP, PR de correctif, admission Kubernetes

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| POST | `/api/v1/scan-targets/:id/active-scans` | owner/admin/security_manager/devops | Scan actif léger sur une cible vérifiée : marqueurs inertes dans les paramètres de requête des routes GET (document OpenAPI de la cible, sans paramètre de chemin, plus `q`, `search`, `next`, `redirect`, `url` sur `/`), 15 points au plus, même budget, rythme, fenêtre et bouton d'arrêt que le scan passif. Constats prouvés par la réponse : `DAST_REFLECTED_XSS` (marqueur non échappé dans du HTML), `DAST_SQL_ERROR` (erreur SQL absente de la réponse à la valeur normale), `DAST_OPEN_REDIRECT` (Location vers `redirect-probe.codegate.invalid`). Cible `staging` ou `development` → `202 { scanId }` ; toute autre → `202 { approvalId }` (approbation `active_scan`, 24 h, un scan par approbation). Un scan coupé par son budget ajoute ce qu'il a prouvé et ne ferme rien |
| POST | `/api/v1/scan-targets/:id/zap-import` | idem | `{ report }` — rapport OWASP ZAP JSON (`traditional-json`), 20 Mo. Seules les alertes du site correspondant à l'origine de la cible sont retenues (`422 origin_mismatch` sinon, rien n'est modifié) ; alertes informatives et faux positifs (confiance 0) ignorés ; une entrée du hub par type d'alerte et par chemin. L'import remplace l'état ZAP précédent de la cible |
| GET | `/api/v1/vulnerabilities/:id/fix-pr` | tous (périmètre appliqué) | `{ available, plan \| reason }` — PR possible pour une dépendance npm vulnérable d'un dépôt GitHub, avec une version qui corrige tous les avis connus |
| POST | `/api/v1/vulnerabilities/:id/fix-pr` | owner/admin/security_manager/devops/developer | Demande d'approbation `remediation_pr`. Après approbation : branche `codegate/fix-<paquet>-<version>`, `package.json` racine modifié (style de plage conservé), **PR en brouillon** ; jamais de fusion, ni de push sur la branche par défaut, ni de modification du fichier de verrouillage. Nécessite la permission « Contents: write » de l'App GitHub (non demandée par défaut) : sinon `github_permission_missing` |
| GET | `/api/v1/iac/admission-policies` | tous | Politiques Kyverno (`ClusterPolicy`) reprenant les règles Kubernetes de CodeGate ; `?mode=enforce` (défaut Audit), `?format=json` pour la liste |

**Détection comportementale** : deux nouveaux types de règle, `novelty` (`field`, `baselineDays` ≤ 30, `minBaseline`, `groupBy` obligatoire — une valeur jamais vue pour ce groupe pendant la référence) et `spike` (`baselineDays`, `factor`, `minCount` — un volume très au-dessus de la moyenne du groupe par fenêtre). Règles intégrées BEHAV-001 (adresse inhabituelle pour un compte, T1078), BEHAV-002 (hôte jamais utilisé par un compte, T1021), BEHAV-003 (pic d'échecs d'authentification, T1110). Un compte sans historique n'est jamais signalé comme inhabituel.

**Approbations** : la décision renvoie `executed` pour les types qui agissent (`active_scan_started:<id>`, `fix_pr_opened`, ou le motif d'échec).

## Scanners tiers en worker isolé (ZAP, Prowler, Checkov / KICS)

Exécutés par le processus worker dans un conteneur jetable : image épinglée par digest (`GET …/capabilities`), utilisateur non root, aucune capacité Linux, `no-new-privileges`, système de fichiers en lecture seule (tmpfs `noexec`), quotas CPU / mémoire / processus / durée (conteneur tué au-delà), environnement reconstruit (aucun secret de la plateforme), `--pull never`. Réseau : aucun pour Checkov / KICS ; ZAP sans résolveur DNS, seul le nom de la cible résout vers l'adresse vérifiée publique ; Prowler en sortie seule. Activé par `SCANNER_WORKER=docker` (mode `queue`) ; ailleurs (Vercel, `inline`) chaque demande est enregistrée `skipped` / `no_docker_worker`.

| Méthode | Route | Rôle | Description |
|---|---|---|---|
| GET | `/api/v1/scanner-runs/capabilities` | tous | `{ available, reason, iacTool, images }` |
| POST | `/api/v1/scanner-runs` | owner/admin/security_manager/devops | `{ tool: "zap", scanTargetId, mode: "baseline" | "active" }` (cible vérifiée ; `active` hors staging / development ⇒ demande d'approbation `active_scan`, la décision lance l'exécution) · `{ tool: "checkov" | "kics", repositoryId }` · `{ tool: "prowler", provider: "aws" | "azure" | "gcp" }` (sans connecteur cloud : `skipped` / `no_cloud_connector`). `202 { id, status, reason }` |
| GET | `/api/v1/scanner-runs` · `/api/v1/scanner-runs/:id` | tous | Statut (`queued`, `running`, `done`, `skipped`, `failed`), motif, image, résumé chiffré — jamais la sortie brute |

Résultats : ZAP → même import que `zap-import` (portée `zap:<cible>`) ; Prowler → même import que le rapport cloud ; Checkov / KICS → constats corroborant une règle IaC CodeGate (même fichier, même règle : pas de doublon, confiance relevée) ou nouveaux constats dans la portée `iac_tool:<dépôt>`. Après une analyse de dépôt contenant de l'IaC, une exécution `SCANNER_IAC_TOOL` est lancée automatiquement quand le worker est disponible.

## Webhooks

| Méthode | Route | Signature | Description |
|---|---|---|---|
| POST | `/webhooks/github` | `x-hub-signature-256` (HMAC-SHA256) | `pull_request` (opened/synchronize/reopened) → upsert + analyse (file Redis, ou inline si `ANALYSIS_MODE=inline`) ; `installation*` |
| POST | `/webhooks/gitlab` | `x-gitlab-token` (secret partagé, haché) | `Merge Request Hook` (open/reopen/update) → upsert + enqueue analyse |
| POST | `/webhooks/vercel` | `x-vercel-signature` (HMAC-SHA1) | `deployment.created` → Deploy Gate → décision persistée |

Les deux webhooks vérifient la signature, sont **idempotents** (le verrou de livraison est libéré en cas d'échec pour permettre les retries), et renvoient `503` si l'intégration n'est pas configurée.

## Événements d'audit (actions)

`org.created`, `auth.login`, `auth.saml_login`, `auth.mfa_enabled`, `member.invited`, `policy.created`, `pr.opened`, `pr.analyzed`, `pr.feedback_posted`/`_failed`, `pr.rescan_requested`, `remediation.created`/`_failed`, `agent_policy.updated`, `agent.action_allow`/`_deny`/`_require_approval`, `deploy.authorized`/`warning`/`blocked`/`requires_approval`, `scim.user_provisioned`/`_deactivated`/`_reactivated`, `integration.{linear,slack,gitlab,jira,scim,saml}_connected`/`_disconnected`, `audit.exported`, `server.connected`/`_token_rotated`/`_removed`/`_scanned`, `auth.lockout`, `bruteforce.policy_saved`/`target_added`/`target_verified`/`test_run`, `finding.<statut>`, `integration.github_connected`/`_disconnected`, `security.prompt_injection_detected`, `platform.github_app_created`, `approval.requested`/`approved`/`denied`, `member.role_changed`/`deactivated`/`reactivated`, `secret.revoked`, `integration.gitlab_api_configured`, `org.data_exported`, `user.erased`, `backup.missing`, `server.agent_silent`, `remediation.done`/`canceled`, `integration.linear_webhook_configured`, `backup.job_created`/`_removed`/`token_rotated`/`run_reported`/`integrity_ok`/`integrity_mismatch`/`restore_success`/`restore_failed`, `asset.created`/`updated`/`imported`/`deleted`, `vulnerability.updated`/`bulk_updated`/`sla_breached`, `sla.updated`, `api_key.created`/`revoked`, `scan_target.created`/`updated`/`removed`/`verified`/`subdomains_discovered`, `web_scan.started`/`done`/`stopped`/`failed`/`stop_requested`, `integration.oidc_connected`/`_disconnected`, `auth.oidc_login`/`oidc_refused`, `incident.opened`/`updated`/`action_*`/`action_requested`/`evidence_exported`/`member_disabled`/`api_key_revoked`, `detection_rule.created`/`enabled`/`disabled`/`removed`, `compliance.attested`/`attestation_removed`, `cloud.report_imported`, `vulnerability.exported`, `report.subscribed`/`unsubscribed`, `member.scope_changed`, `web_scan.active_requested`/`active_started`/`active_done`/`active_partial`/`active_stopped`/`active_failed`/`zap_imported`, `vulnerability.fix_pr_requested`/`fix_pr_opened`.
`org.created`, `auth.login`, `auth.saml_login`, `auth.mfa_enabled`, `auth.password_changed`, `member.invited`, `member.password_reset`, `policy.created`, `pr.opened`, `pr.analyzed` (métadonnées `engines`), `pr.analysis_unavailable`, `pr.analysis_failed`, `pr.feedback_posted`/`_failed`, `pr.rescan_requested`, `remediation.created`/`_failed`, `agent_policy.updated`, `agent.action_allow`/`_deny`/`_require_approval`, `deploy.authorized`/`warning`/`blocked`/`requires_approval`, `scim.user_provisioned`/`_deactivated`/`_reactivated`, `integration.{github,linear,slack,gitlab,jira,scim,saml}_connected`/`_disconnected`, `integration.github_link_refused`, `settings.analysis_updated`, `repository.settings_updated`, `audit.exported`.
