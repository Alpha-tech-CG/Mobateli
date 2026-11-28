# CodeGate — Extension plateforme de cybersécurité

**Document d'évolution produit : de la sécurisation du code IA à la gestion centralisée de la surface d'attaque**

Version : 1.0
Date : 28 novembre 2026
Produit : CodeGate
Statut : Cahier des charges d'extension, aligné sur l'existant
Documents liés : [`cahier-des-charges.md`](cahier-des-charges.md) (socle) · [`cahier-extension-infra-bruteforce-backup.md`](cahier-extension-infra-bruteforce-backup.md) (Infra / BruteForce / Backup Shield) · [`ROADMAP.md`](ROADMAP.md)

> Ce document reprend le cahier des charges « Plateforme de cybersécurité » et le **rattache à ce que CodeGate fait déjà**. Il ne repart pas de zéro : chaque exigence est classée *existant*, *à étendre* ou *à construire*, avec le fichier qui la porte aujourd'hui. L'architecture proposée par le cahier source (microservices FastAPI) est adaptée à la stack réellement en place.

Légende : ✅ en place · 🟡 partiel, à étendre · ⬜ à construire · ⛔ hors périmètre (décision motivée en §11)

---

## 1. Résumé exécutif

CodeGate couvre déjà la chaîne :

```text
Code IA  ->  Pull request  ->  Dépôt  ->  Déploiement  ->  Serveur / VPS  ->  Accès  ->  Sauvegardes
```

Le cahier source demande une **vision centralisée de la surface d'attaque** : inventaire des actifs, vulnérabilités de toutes origines consolidées et priorisées, cloud / IaC, détection d'événements, conformité multi-référentiels et rapports par profil.

L'évolution se fait en cinq nouveaux blocs, construits sur les modules existants :

| Bloc | Rôle | S'appuie sur |
|---|---|---|
| **Asset Inventory** | Inventaire unique des actifs (dépôts, serveurs, domaines, URL, conteneurs, ressources cloud) et de leurs relations | `Repository`, `Server`, `BruteForceTarget`, rapports de l'agent |
| **Vulnerability Hub** | Consolidation, déduplication, priorisation, attribution, SLA de tous les constats | `Finding`, `ServerFinding`, `RepositoryScan`, `FindingSuppression`, Linear / Jira |
| **Web & Cloud Shield** | Contrôles web externes (en-têtes, TLS, CORS, fichiers exposés) et analyse IaC / cloud en lecture seule | `config-rules.ts`, preuve de propriété de BruteForce Shield, agent TLS |
| **Detect & Respond** | Ingestion d'événements, règles de corrélation, incidents, playbooks sous approbation | `AuditEvent`, `ApprovalRequest`, Slack, BruteForce Shield |
| **Compliance Center** | Score de conformité par référentiel, contrôles, preuves, écarts | `expert-mappings.ts`, Compliance Evidence Pack, rapports signés |

La promesse produit devient :

> **CodeGate donne à une équipe la vue complète de ce qu'elle expose, de ce qui est vulnérable, de ce qu'il faut corriger en premier — et la preuve qu'elle l'a fait.**

---

## 2. Principes non négociables

Ils prolongent ceux du socle (§10) et de l'extension infra (§2), qui restent en vigueur.

1. **Aucun scan sans preuve de propriété.** Réutiliser le mécanisme existant de BruteForce Shield (`verifyOwnership`, jeton de vérification DNS / fichier) pour toute cible web ou réseau externe. Un serveur n'est jamais scanné depuis l'extérieur : c'est l'agent installé dessus qui rapporte (déjà le cas).
2. **Lecture seule par défaut.** Les connecteurs cloud utilisent des rôles en lecture seule (`SecurityAudit` AWS, `Reader` Azure, `Viewer` GCP). Aucune écriture sans une action explicite et approuvée.
3. **Aucune action de réponse irréversible sans humain.** Blocage IP, désactivation de compte, révocation de token passent par `ApprovalRequest` (expiration 24 h, journalisée).
4. **Mode sûr par défaut** pour tout scan actif : débit limité, aucun payload destructif, fenêtre de scan, arrêt immédiat possible.
5. **Aucun secret en clair**, ni stocké ni affiché (AES-256-GCM, masquage dans les rapports — déjà appliqué).
6. **Isolation stricte par organisation** (`organizationId` sur chaque table, déjà la règle).
7. **Le contenu externe n'est jamais une instruction** (détection de prompt injection existante, appliquée aussi aux logs et aux titres ingérés).

---

## 3. Correspondance cahier source → CodeGate

Vue d'ensemble, section par section du cahier source.

| § source | Exigence | État | Où aujourd'hui |
|---|---|---|---|
| 3.1 | Inventaire centralisé des actifs | 🟡 | Dépôts (`Repository`), serveurs (`Server`), cibles web vérifiées (`BruteForceTarget`) — mais trois listes séparées, sans modèle commun |
| 3.1 | Découverte domaines / sous-domaines / IP | ⬜ | Hostnames remontés par l'agent uniquement |
| 3.1 | Découverte services, ports, technos | ✅ | Agent Infra Shield (`codegate-agent.py`, sockets en écoute, Docker) |
| 3.1 | Intégration AWS / Azure / GCP / K8s | ⬜ | — |
| 3.1 | Docker | ✅ | Agent (conteneurs, socket, réseau, privilèges) |
| 3.1 | Propriétaire, équipe, criticité, tags, historique | ⬜ | `Server.environment` seulement |
| 3.2 | SAST | ✅ | `analysis/sast.ts` + moteur Rust oxc (`services/scan-engine`) |
| 3.2 | SCA (dépendances) | ✅ | `dependency-scanner.ts`, `dependency-intel.ts` (OSV, typosquatting, paquets inexistants — npm, PyPI, Go) |
| 3.2 | Secrets (code, config, dépôts) | ✅ | `secret-scanner.ts`, Rust `secrets.rs`, révocation guidée |
| 3.2 | Intégration GitHub / GitLab / CI | ✅ | GitHub App, GitLab MR, Check Runs, CI GitHub Actions |
| 3.2 | Bitbucket | ⬜ | — |
| 3.2 | En-têtes HTTP, TLS, certificats | 🟡 | Côté serveur via l'agent (`tls_audit`, catégorie `http`) ; pas de contrôle externe d'une URL |
| 3.2 | CSP / HSTS / CORS / cookies | 🟡 | CORS wildcard dans `vercel.json` (`config-rules.ts`) ; pas d'analyse de réponse HTTP |
| 3.2 | Fichiers sensibles exposés (`.env`, `.git`…) | ⬜ | — |
| 3.2 | DAST, scan API / OpenAPI, SQLi / XSS / SSRF / IDOR | ⬜ | SAST statique seulement |
| 3.3 | Ports, services, versions, interfaces admin | ✅ | Agent (`port.public`, `admin.exposed`, `admin.auth_broken`) |
| 3.3 | Pare-feu hôte, règles trop permissives | ✅ | Agent (`firewall.inactive`, `firewall.docker_bypass`) |
| 3.3 | Groupes de sécurité cloud, segmentation | ⬜ | Dépend du connecteur cloud |
| 3.3 | Analyse de trafic, C2, exfiltration, latéral | ⛔ | Voir §11 |
| 3.4 | Dockerfile, docker-compose | ✅ | `config-rules.ts` (`COMPOSE_PRIVILEGED`, `COMPOSE_DOCKER_SOCKET`, `DOCKER_LATEST_TAG`…) |
| 3.4 | Terraform, CloudFormation, Helm, K8s | ⬜ | — |
| 3.4 | IAM, MFA, clés statiques, buckets publics | ⬜ | — |
| 3.4 | Dérive IaC ↔ réel | ⬜ | Phase tardive |
| 3.4 | Policy as code (OPA / Rego) | 🟡 | Policy Engine maison (`analysis/policy.ts`, observe / warn / block) |
| 3.5 | Consolidation de tous les scanners | 🟡 | Rapport organisation agrégé (`expert.ts`) ; pas de liste unifiée de constats |
| 3.5 | Déduplication | 🟡 | Clés d'action dans `expert.ts` ; faux positifs mémorisés (`FindingSuppression`) |
| 3.5 | Score de risque | ✅ | `analysis/risk.ts` (PR / dépôt), score 0–100 serveur et sauvegarde |
| 3.5 | Priorisation CVSS / EPSS / KEV / exposition / criticité actif | 🟡 | Sévérité contextuelle (exposition) dans `infra.ts` ; pas d'EPSS / KEV ni criticité d'actif |
| 3.5 | Attribution, SLA, notifications de retard | ⬜ | — |
| 3.5 | Tickets Jira / Linear / GitHub Issues | 🟡 | Linear et Jira ✅ (`RemediationIssue`) ; GitHub Issues, Azure DevOps ⬜ |
| 3.6 | Collecte et normalisation des logs | ⬜ | Seul l'audit CodeGate (`AuditEvent`) est stocké |
| 3.6 | Règles de corrélation, MITRE ATT&CK, incidents | ⬜ | — |
| 3.6 | Réponse : notification Slack, ticket | ✅ | `notify.ts`, Linear, Jira |
| 3.6 | Réponse : blocage IP, désactivation compte | 🟡 | Verrouillage progressif sur l'auth CodeGate (`AuthThrottle`) ; pas d'action sur un système tiers |
| 3.7 | Mapping ISO 27001, OWASP, CIS, ANSSI | ✅ | `lib/expert.ts` (`REF`) + `expert-mappings.ts` |
| 3.7 | NIS2, RGPD, PCI DSS, OWASP ASVS, CIS Controls v8 | ⬜ | Seuls CIS Benchmarks (Linux, Docker) sont présents |
| 3.7 | Preuves, rapports d'audit, risques acceptés | ✅ | Compliance Evidence Pack, rapports PDF signés, `ServerRiskAcceptance` |
| 3.7 | Contrôles attribués, plan d'action, historique des audits | 🟡 | Plan de remédiation priorisé dans les rapports ; registre `AuditReport` |
| 3.8 | Tableau de bord technique | 🟡 | `apps/web/src/app/dashboard` (PR, serveurs, scans) |
| 3.8 | Tableau de bord direction | 🟡 | Synthèse exécutive + analyse de l'auditeur (Gemini) dans les rapports signés ; pas de vue web |
| 3.8 | Exports PDF / CSV / JSON | ✅ | `routes/audit.ts` |
| 3.8 | Export Excel, rapports planifiés par e-mail | ⬜ | — |
| 8.2 | Mot de passe, MFA, SSO SAML, SCIM, sessions | ✅ | argon2id, TOTP obligatoire owner/admin, SAML, SCIM 2.0, sessions 12 h |
| 8.2 | SSO OIDC (Google, Entra ID) | ⬜ | — |
| 8.2 | API keys d'organisation, rotation | ⬜ | Pas de clé d'API publique aujourd'hui |
| 8.2 | ABAC | ⬜ | RBAC seul (`Role`) |
| 9.2 | Autorisation avant scan, preuve de propriété | ✅ | Agent à jeton par serveur ; `verifyOwnership` pour les cibles web |
| 9.3 | Agents : moindre privilège, approbation, journal | ✅ | Agent Guard, `ApprovalRequest`, invariant « un agent ne modifie jamais les secrets » |

---

## 4. Modules

Chaque module est décrit en trois parties : ce qui existe, ce qu'il faut construire, ce qui est volontairement repoussé.

### 4.1 Asset Inventory (nouveau — pivot de l'extension)

**Pourquoi d'abord :** tout le reste du cahier (priorisation par criticité, regroupement par équipe, tableau de bord « actifs critiques exposés », cartographie) suppose un modèle d'actif commun. Aujourd'hui, dépôts, serveurs et cibles web sont trois mondes séparés.

**Existant réutilisé**
- `Repository` (GitHub / GitLab), `Server` + `lastReport` (ports, conteneurs, hostnames, OS), `BruteForceTarget` (origine web vérifiée), `BackupJob`.

**À construire**
- Modèle `Asset` commun (voir §6), avec types : `repository`, `server`, `container`, `domain`, `url`, `api`, `cloud_resource`, `database`, `backup`.
- Création automatique des actifs depuis l'existant : chaque `Repository`, `Server`, `BruteForceTarget` reçoit son `Asset` (migration de données + hooks à la création).
- Actifs dérivés des rapports de l'agent : conteneurs, hostnames, services en écoute → actifs enfants du serveur.
- Attributs : propriétaire, équipe, environnement, criticité métier (1–5), tags, données sensibles (oui / non), statut (`active`, `inactive`, `deleted`, `quarantined`), `lastSeenAt`.
- Relations (`AssetRelation`) : dépôt → déploie sur → serveur, serveur → héberge → conteneur, conteneur → utilise → base, domaine → pointe vers → serveur.
- Historique (`AssetChange`) : apparition / disparition d'un port, changement de criticité, d'environnement.
- Import CSV et API.
- Détection des actifs « fantômes » : hostname vu par l'agent ou dans un certificat sans actif déclaré.
- Page web `/assets` (liste filtrable par type / tag / équipe / criticité) et `/assets/[id]` (constats, relations, historique).

**Découverte de domaines (phase B)**
- Sous-domaines par sources passives uniquement : Certificate Transparency (crt.sh), DNS du domaine vérifié. Aucun brute force DNS, aucune résolution de domaine non vérifié.

### 4.2 Code Shield (existant — à compléter)

**Existant** : analyse de PR et de dépôt complet (`analyzer.ts`, `repo-scan.ts`), SAST TypeScript + Rust/oxc, secrets (motifs + entropie), dépendances npm / PyPI / Go avec OSV, fichiers de configuration (workflows GitHub, compose, Dockerfile, `vercel.json`), prompt injection, faux positifs mémorisés, Check Run + commentaire, statut GitLab.

**À construire**
- Rattacher chaque constat de PR / scan à l'`Asset` du dépôt (pour le Vulnerability Hub).
- Champs normalisés : `cwe`, `owaspRef`, `cveId`, `cvss` sur les constats (aujourd'hui `ruleId` + description).
- Nouvelles règles SAST prioritaires : SSRF (`fetch`/`axios` sur URL issue de l'entrée), désérialisation, IDOR évident (requête par `id` sans filtre d'appartenance), XXE (parsers XML).
- Écosystèmes de dépendances : Maven / Gradle, Composer, RubyGems, Cargo.
- Bitbucket comme troisième SCM (même pipeline que GitLab).
- GitHub Issues comme cible de remédiation (à côté de Linear / Jira).

### 4.3 Web Shield (nouveau — contrôles externes non intrusifs)

Cible : une URL appartenant à une origine **vérifiée** (`verifyOwnership` existant, étendu à un objet `ScanTarget` générique).

**Phase B — contrôles passifs (une requête GET par contrôle, mode sûr)**
- En-têtes : CSP, HSTS, X-Content-Type-Options, X-Frame-Options / `frame-ancestors`, Referrer-Policy, Permissions-Policy.
- Cookies : `Secure`, `HttpOnly`, `SameSite`.
- CORS : réponse à une origine arbitraire, `Access-Control-Allow-Credentials` avec wildcard.
- TLS externe : versions acceptées, chaîne, expiration, nom — réutiliser la logique de `tls_audit` de l'agent.
- Redirection HTTP → HTTPS.
- Fichiers sensibles exposés : liste fermée et courte (`/.env`, `/.git/HEAD`, `/backup.sql`, `/config.yml`, `/.DS_Store`, `/server-status`…), uniquement `HEAD`/`GET`, vérification du contenu pour éviter les faux positifs sur les pages 200 génériques.
- Analyse d'un fichier OpenAPI / Swagger fourni : endpoints sans `security`, schémas sans limites, verbes dangereux.

**Phase D — DAST actif (optionnel, sous approbation explicite)**
- Intégration OWASP ZAP en mode *baseline* puis *API scan*, exécuté dans un worker isolé, sur environnement de staging uniquement par défaut.
- Aucun test d'injection sur une cible marquée `production` sans approbation `ApprovalRequest`.

### 4.4 Infra Shield (existant — étendu au réseau)

**Existant** : agent VPS en lecture seule, contrôles ports / SSH / pare-feu / brute force / Docker / mises à jour / TLS / secrets / admin / HTTP / démon, sévérité contextuelle, chaînes d'attaque, score 0–100, ré-audit à la demande, acceptations de risque, rapports signés, alerte « agent silencieux ».

**À construire**
- Rattacher `ServerFinding` à l'`Asset` serveur (ou conteneur) concerné.
- Versions de services exposés → correspondance CVE (OSV / NVD) : « nginx 1.18 exposé sur 443 → CVE connues ».
- Protocoles non chiffrés en écoute publique (FTP, Telnet, Redis sans TLS…).
- Analyse de règles de pare-feu cloud via le connecteur cloud (§4.5) plutôt que depuis l'agent.

### 4.5 Cloud & IaC Shield (nouveau)

**IaC — phase B (dans le pipeline PR / dépôt existant)**
Étendre `config-rules.ts` (même format de règle, déjà appliqué aux PR et aux scans de dépôt) puis, pour aller au-delà des règles ligne à ligne, intégrer **Checkov** ou **KICS** dans un worker :
- Terraform : `0.0.0.0/0` sur 22 / 3389 / ports de base, bucket `public-read`, stockage / RDS / disques non chiffrés, IAM `"Action": "*"`, `"Principal": "*"`.
- Kubernetes / Helm : `privileged: true`, `hostNetwork`, `hostPath`, `runAsNonRoot` absent, `allowPrivilegeEscalation`, secrets en variables d'environnement, images `:latest`.
- CloudFormation : mêmes contrôles que Terraform.
- Chaque constat porte fichier + ligne (déjà le format des constats de PR).

**Cloud — phase C (connecteurs lecture seule)**
- Connecteurs AWS (rôle IAM assumé avec `ExternalId`, politique `SecurityAudit`), Azure (`Reader`), GCP (`Viewer` + `iam.securityReviewer`). Identifiants chiffrés comme les autres connecteurs.
- Inventaire → `Asset` de type `cloud_resource`.
- Contrôles CSPM prioritaires : buckets publics, groupes de sécurité ouverts, instances avec IP publique, chiffrement au repos, utilisateurs sans MFA, clés d'accès > 90 jours, rôles assumables publiquement.
- Outil recommandé : **Prowler** (AWS / Azure / GCP, sortie normalisée) exécuté dans un worker, plutôt qu'une réimplémentation.

**Repoussé (phase D)** : dérive IaC ↔ réel, Kyverno / admission controller, CIEM avancé.

### 4.6 Vulnerability Hub (nouveau — consolidation)

**Existant réutilisé** : constats de PR (`Finding`, `SecretFinding`, `Dependency`), de dépôt (`RepositoryScan.result`), de serveur (`ServerFinding`), de sauvegarde ; faux positifs (`FindingSuppression`) ; acceptations (`ServerRiskAcceptance`) ; tickets (`RemediationIssue`) ; expert layer (domaines, effort, impact, référentiels).

**À construire**
- Table `Vulnerability` unifiée (voir §6) : une ligne par problème *distinct* sur un *actif*, alimentée par tous les modules. Les tables sources restent la preuve détaillée ; le hub en est l'index.
- Empreinte de déduplication : `hash(assetId, source, ruleId/checkId, cve, location)`. Un même constat revu par un nouveau scan met à jour `lastSeenAt` au lieu de créer une ligne. Un constat absent du scan suivant passe `fixed` automatiquement (avec date).
- Cycle de vie aligné : `open → in_progress → fixed | accepted | false_positive` (l'enum `FindingStatus` actuel — `acknowledged`, `resolved` — est conservé et mappé).
- Score de priorité 0–100 déterministe et explicable :

  | Facteur | Source |
  |---|---|
  | Sévérité / CVSS | règle ou OSV |
  | EPSS | API FIRST (quotidien, cache) |
  | Présent dans CISA KEV | catalogue KEV (quotidien) |
  | Exposition Internet | agent (`exposure`), Web Shield, cloud |
  | Criticité de l'actif | `Asset.criticality` |
  | Données sensibles | `Asset.sensitiveData` |
  | Correctif disponible | OSV `fixed` |

  Le détail du calcul est affiché à côté du score (même exigence d'explicabilité que le Risk Explainer).
- Attribution à une personne ou à une équipe ; héritée par défaut du propriétaire de l'actif.
- SLA par sévérité configurables par organisation (ex. critique 7 j, haute 30 j, moyenne 90 j) ; alerte Slack / e-mail au dépassement via la maintenance quotidienne existante (`lib/maintenance.ts`, Vercel Cron).
- Ticket automatique Linear / Jira / GitHub Issues selon une règle (ex. « critique sur actif de production »).
- Page web `/vulnerabilities` : filtres par actif, équipe, source, statut, SLA ; actions en masse.

### 4.7 Detect & Respond (nouveau — phase C, périmètre volontairement réduit)

Le cahier source décrit un SIEM complet. CodeGate n'a pas vocation à remplacer Elastic, Wazuh ou Sentinel ; le module se limite à ce qui sert les actifs et les shields existants.

**Phase C — socle**
- Ingestion d'événements par webhook HTTPS signé (même vérification que les webhooks existants) et par l'agent (journaux SSH / `auth.log`, Fail2ban, Docker).
- Sources prioritaires : agent, Cloudflare / AWS WAF, CloudTrail, Okta / Entra ID (connexions), logs applicatifs JSON.
- Normalisation vers un schéma commun inspiré d'ECS (Elastic Common Schema).
- Stockage : PostgreSQL partitionné par mois avec rétention par organisation (aujourd'hui 365 j pour les données, 730 j pour l'audit) ; passage à OpenSearch seulement si le volume l'impose.
- Règles de détection en YAML (format du §7 du cahier source), évaluées par un worker : seuil sur fenêtre, séquence, groupement. Premières règles : brute force puis succès (T1110), connexion root SSH réussie, nouveau port public, création de clé d'accès cloud, désactivation de CloudTrail.
- Mapping MITRE ATT&CK sur chaque règle.
- Incidents : création automatique, gravité, analyste assigné, chronologie (événements + actions), statut, lien vers les actifs et vulnérabilités.

**Réponse**
- Automatique et sans risque : notification Slack / Teams / e-mail, création de ticket, collecte de preuves (export des événements liés dans le Evidence Pack).
- **Toujours sous approbation humaine** (`ApprovalRequest`) : blocage d'IP (via l'agent, règle de pare-feu temporaire, ou Cloudflare), désactivation de compte (SCIM / Okta / Entra), révocation de token.
- ⛔ Isolation d'hôte, actions EDR : uniquement via le connecteur de l'EDR du client (CrowdStrike, SentinelOne, Defender), phase D.

### 4.8 Compliance Center (étend l'existant)

**Existant** : correspondance constats → OWASP Top 10, OWASP LLM Top 10, ISO 27001:2022 (A.5 / A.8), CIS Benchmarks Linux / Docker, ANSSI (`lib/expert.ts`) ; Compliance Evidence Pack JSON / CSV / PDF ; rapports PDF signés (PKCS#7, QR code de vérification publique) ; acceptations de risque ; RGPD de la plateforme elle-même (export, effacement, rétention).

**À construire**
- Passer d'une liste de références (`REF`) à un **catalogue de contrôles** versionné : `Framework` → `Control` → mapping vers des `checkId` / `ruleId`.
- Nouveaux référentiels : CIS Controls v8 (IG1 d'abord), OWASP ASVS niveau 1, NIS2 (art. 21 — mesures de gestion des risques), RGPD art. 32, PCI DSS v4 (exigences techniques 1, 2, 6, 8, 10, 11).
- Score de conformité par référentiel = contrôles couverts sans écart / contrôles évaluables. Les contrôles non mesurables automatiquement (organisationnels) sont déclarés manuellement avec une preuve jointe.
- Contrôles attribués à une équipe, statut, preuve (fichier ou lien vers un rapport signé).
- Écarts → plan d'action (réutilise le plan de remédiation priorisé de `expert.ts`).
- Historique des audits : déjà porté par `AuditReport` ; ajouter une vue chronologique par référentiel.

### 4.9 Reporting et tableaux de bord (étend l'existant)

**Existant** : dashboard web, rapports signés par organisation / PR / scan / serveur / cible brute force / sauvegarde, synthèse exécutive, maturité par domaine, plan priorisé, analyse de l'auditeur (Gemini, sans code ni secret envoyé).

**À construire**
- Tableau de bord technique : actifs surveillés, vulnérabilités par sévérité, services exposés, ports publics, certificats expirant < 30 j, non-conformités cloud, alertes et incidents ouverts, top 10 par score de priorité, tendance 90 j.
- Tableau de bord direction (`/executive`) : score global, tendance, actifs critiques exposés, respect des SLA, conformité par référentiel, incidents majeurs, actions en cours. Réservé aux rôles owner / admin / auditor.
- Snapshots quotidiens des indicateurs (table `MetricSnapshot`) pour les courbes d'évolution, calculés par la maintenance quotidienne.
- Export Excel (XLSX) en plus de PDF / CSV / JSON.
- Rapports planifiés par e-mail (hebdomadaire / mensuel), filtrés par environnement ou équipe.
- API publique d'export (nécessite les clés d'API, §8).

---

## 5. Architecture technique

### 5.1 Décision : on garde la stack en place

Le cahier source propose FastAPI ou NestJS, Celery ou Temporal, Kafka, Elasticsearch et une découpe en microservices. CodeGate a déjà fait ces choix et les a mis en production ; les changer n'apporterait rien au client.

| Besoin (cahier source) | Choix CodeGate | Statut |
|---|---|---|
| Backend | Fastify 5 + TypeScript (`apps/api`) | ✅ |
| Frontend | Next.js 15 + Tailwind v4 (`apps/web`) | ✅ |
| Workers de scan | BullMQ (`apps/api/src/workers`) ou mode `inline` sans Redis | ✅ |
| Scanners performants | Rust compilé en WebAssembly (`services/scan-engine`) | ✅ |
| IA | Python FastAPI (`services/ai-engine`) + Gemini pour les rapports | 🟡 |
| Base relationnelle | PostgreSQL (Neon, Francfort) + Prisma | ✅ |
| Files d'attente | Redis / BullMQ | ✅ |
| Recherche et logs | PostgreSQL partitionné ; OpenSearch si le volume l'exige | ⬜ |
| Stockage de fichiers | S3-compatible (preuves, exports, rapports) | ⬜ |
| Scanners web | OWASP ZAP (phase D), contrôles passifs maison (phase B) | ⬜ |
| Dépendances | OSV maison ; Trivy pour les images | 🟡 |
| Secrets | Moteur maison (TS + Rust) ; Gitleaks en option pour l'historique Git | ✅ |
| IaC | `config-rules.ts` + Checkov / KICS | 🟡 |
| Cloud | Prowler | ⬜ |
| Politiques | Policy Engine maison ; OPA en option | 🟡 |
| Observabilité | OpenTelemetry, Sentry (déjà dans « reste à faire ») | ⬜ |

**Règle :** les outils tiers (Checkov, Prowler, Trivy, ZAP) tournent dans un worker isolé, sans secret de la plateforme dans leur environnement, et leur sortie est normalisée vers le format de constat CodeGate. On n'expose jamais leur sortie brute.

### 5.2 Organisation du code

Le monorepo existant accueille les nouveaux modules sans nouvelle arborescence de microservices :

```text
codegate/
├── apps/
│   ├── api/src/
│   │   ├── analysis/          # moteurs déterministes (existant)
│   │   │   ├── web.ts           ⬜ contrôles Web Shield
│   │   │   ├── iac.ts           ⬜ Terraform / K8s / Helm (ou extension de config-rules.ts)
│   │   │   ├── cloud.ts         ⬜ normalisation Prowler
│   │   │   ├── priority.ts      ⬜ score de priorité du Vulnerability Hub
│   │   │   └── detection/       ⬜ moteur de règles + règles YAML
│   │   ├── lib/
│   │   │   ├── assets.ts        ⬜ création / rattachement / relations
│   │   │   ├── vuln-hub.ts      ⬜ ingestion, déduplication, cycle de vie
│   │   │   ├── epss-kev.ts      ⬜ flux FIRST EPSS + CISA KEV
│   │   │   └── compliance.ts    ⬜ catalogue de contrôles (à partir de expert-mappings.ts)
│   │   ├── routes/
│   │   │   ├── assets.ts  vulnerabilities.ts  web-targets.ts  cloud.ts
│   │   │   ├── events.ts  incidents.ts  compliance.ts  api-keys.ts   ⬜
│   │   └── workers/
│   │       ├── scan-runner      ⬜ Checkov / Prowler / ZAP isolés
│   │       └── detection        ⬜ évaluation des règles
│   └── web/src/app/
│       ├── assets/  vulnerabilities/  incidents/  compliance/  executive/   ⬜
├── packages/
│   ├── db/                    # Prisma (nouveaux modèles §6)
│   └── shared/                # schémas Zod des nouveaux objets
├── services/
│   ├── scan-engine/           # Rust (existant)
│   └── ai-engine/             # Python (existant)
└── apps/web/public/agent/     # agent VPS : + collecte de logs (phase C)
```

---

## 6. Modèle de données (extension Prisma)

Les tables existantes ne sont pas renommées. Les nouveaux modèles s'y rattachent.

```prisma
enum AssetType {
  repository
  server
  container
  domain
  url
  api
  cloud_resource
  database
  backup
}

enum AssetStatus {
  active
  inactive
  deleted
  quarantined
}

model Asset {
  id             String      @id @default(uuid()) @db.Uuid
  organizationId String      @db.Uuid
  type           AssetType
  name           String
  /// Clé naturelle stable : "github:org/repo", "server:<id>", "aws:arn:…", "https://app.example.com"
  externalKey    String
  environment    String?     // production | staging | development
  /// 1 = critique … 5 = faible
  criticality    Int         @default(3)
  sensitiveData  Boolean     @default(false)
  internetFacing Boolean?
  ownerUserId    String?     @db.Uuid
  team           String?
  tags           String[]
  status         AssetStatus @default(active)
  /// Faits techniques non sensibles : IP, port, OS, technos, région, fournisseur.
  attributes     Json?
  // Liens vers les objets existants (un seul renseigné selon le type)
  repositoryId   String?     @unique @db.Uuid
  serverId       String?     @unique @db.Uuid
  firstSeenAt    DateTime    @default(now())
  lastSeenAt     DateTime    @default(now())

  @@unique([organizationId, externalKey])
  @@index([organizationId, type])
  @@map("assets")
}

model AssetRelation {
  id       String @id @default(uuid()) @db.Uuid
  fromId   String @db.Uuid
  toId     String @db.Uuid
  kind     String // deploys_to | hosts | uses | resolves_to | backs_up
  @@unique([fromId, toId, kind])
  @@map("asset_relations")
}

model AssetChange {
  id        String   @id @default(uuid()) @db.Uuid
  assetId   String   @db.Uuid
  field     String
  before    Json?
  after     Json?
  source    String   // agent | user | cloud | import
  createdAt DateTime @default(now())
  @@index([assetId, createdAt])
  @@map("asset_changes")
}

enum VulnStatus {
  open
  in_progress
  fixed
  accepted
  false_positive
}

/// Index unifié des constats de tous les modules (§4.6).
model Vulnerability {
  id             String     @id @default(uuid()) @db.Uuid
  organizationId String     @db.Uuid
  assetId        String     @db.Uuid
  fingerprint    String     // hash(asset, source, rule, cve, location)
  source         String     // pr | repo_scan | infra | web | iac | cloud | backup | detection
  category       String     // secret | dependency | sast | config | network | cloud | compliance
  ruleId         String
  title          String
  severity       Severity
  cvss           Decimal?   @db.Decimal(3, 1)
  cveId          String?
  cwe            String?
  owaspRef       String?
  epss           Decimal?   @db.Decimal(5, 4)
  inKev          Boolean    @default(false)
  fixAvailable   Boolean?
  priorityScore  Int        // 0–100, calculé par analysis/priority.ts
  priorityDetail Json       // facteurs et poids, affichés tels quels
  location       String?    // fichier:ligne, port, ressource
  evidence       String?    // sans secret
  remediation    String?
  status         VulnStatus @default(open)
  assigneeId     String?    @db.Uuid
  team           String?
  dueAt          DateTime?  // SLA
  /// Pointeur vers la preuve détaillée dans la table source.
  sourceRef      Json
  firstSeenAt    DateTime   @default(now())
  lastSeenAt     DateTime   @default(now())
  resolvedAt     DateTime?

  @@unique([organizationId, fingerprint])
  @@index([organizationId, status, priorityScore])
  @@index([assetId])
  @@map("vulnerabilities")
}

/// Cible externe dont la propriété est prouvée (généralise BruteForceTarget).
model ScanTarget {
  id                String    @id @default(uuid()) @db.Uuid
  organizationId    String    @db.Uuid
  assetId           String?   @db.Uuid
  origin            String    // https://app.example.com
  verificationToken String
  verifiedAt        DateTime?
  /// Fenêtres autorisées, débit max, modes permis (passive | active).
  rules             Json
  @@map("scan_targets")
}

model CloudConnection {
  id                   String   @id @default(uuid()) @db.Uuid
  organizationId       String   @db.Uuid
  provider             String   // aws | azure | gcp
  /// Rôle / identifiants en lecture seule, chiffrés AES-256-GCM.
  credentialsEncrypted String
  lastSyncAt           DateTime?
  @@map("cloud_connections")
}

model SecurityEvent {
  id             String   @id @default(uuid()) @db.Uuid
  organizationId String   @db.Uuid
  assetId        String?  @db.Uuid
  eventTime      DateTime
  source         String   // agent | waf | cloudtrail | idp | app
  eventType      String   // authentication_failed, port_opened…
  severity       Severity
  sourceIp       String?
  destinationIp  String?
  userRef        String?
  normalized     Json
  raw            Json?    // tronqué, secrets masqués
  @@index([organizationId, eventTime])
  @@map("security_events")
}

model DetectionRule {
  id             String   @id @default(uuid()) @db.Uuid
  organizationId String?  @db.Uuid // null = règle fournie par CodeGate
  code           String   // AUTH-001
  name           String
  severity       Severity
  mitre          String[]
  definition     Json     // YAML parsé et validé (Zod)
  enabled        Boolean  @default(true)
  @@map("detection_rules")
}

model Incident {
  id             String   @id @default(uuid()) @db.Uuid
  organizationId String   @db.Uuid
  ruleId         String?  @db.Uuid
  title          String
  severity       Severity
  status         String   // open | investigating | contained | closed | false_positive
  assigneeId     String?  @db.Uuid
  timeline       Json
  createdAt      DateTime @default(now())
  closedAt       DateTime?
  @@map("incidents")
}

model ComplianceControl {
  id          String @id @default(uuid()) @db.Uuid
  framework   String // iso27001 | nis2 | gdpr | pci_dss | cis_v8 | asvs
  code        String // A.8.20, Art.21(2)(d), 1.2.1…
  title       String
  /// checkId / ruleId CodeGate qui mesurent ce contrôle.
  checks      String[]
  automated   Boolean
  @@unique([framework, code])
  @@map("compliance_controls")
}

model ApiKey {
  id             String    @id @default(uuid()) @db.Uuid
  organizationId String    @db.Uuid
  name           String
  keyHash        String    @unique // sha256, la clé n'est montrée qu'une fois
  scopes         String[]
  expiresAt      DateTime?
  lastUsedAt     DateTime?
  revokedAt      DateTime?
  @@map("api_keys")
}
```

**Migration des données existantes**
1. Un `Asset` par `Repository`, `Server`, `BruteForceTarget`, `BackupJob`.
2. Backfill de `Vulnerability` depuis les `Finding` / `SecretFinding` / `Dependency` des PR ouvertes, le dernier `RepositoryScan` de chaque dépôt et les `ServerFinding` courants.
3. Les `FindingSuppression` et `ServerRiskAcceptance` deviennent `false_positive` / `accepted` sur les lignes correspondantes.
4. À partir de là, chaque module écrit dans sa table *et* appelle `vuln-hub.ts` (ingestion idempotente).

---

## 7. API (ajouts)

Même conventions que [`API.md`](API.md) : préfixe `/api/v1`, JWT, validation Zod, audit des actions sensibles.

| Méthode | Route | Rôle minimal |
|---|---|---|
| GET / POST | `/assets`, `/assets/import` (CSV) | viewer / security_manager |
| GET / PATCH | `/assets/:id` (criticité, équipe, tags, statut) | viewer / security_manager |
| GET | `/assets/:id/relations`, `/assets/:id/history` | viewer |
| GET | `/vulnerabilities` (filtres, tri par priorité) | viewer |
| PATCH | `/vulnerabilities/:id` (statut, assignation, échéance) | developer (si assigné) / security_manager |
| POST | `/vulnerabilities/:id/ticket` | developer |
| GET / PUT | `/sla-policy` | admin |
| POST | `/scan-targets`, `/scan-targets/:id/verify`, `/scan-targets/:id/scan` | security_manager |
| POST | `/scans/:id/stop` | security_manager |
| POST / DELETE | `/cloud/connections` | admin |
| POST | `/events` (ingestion, clé d'API à scope `events:write`) | clé d'API |
| GET / POST | `/detection-rules` | security_manager |
| GET / PATCH | `/incidents`, `/incidents/:id` | soc_analyst |
| POST | `/incidents/:id/actions` (→ `ApprovalRequest`) | soc_analyst |
| GET | `/compliance/:framework` | auditor |
| GET | `/dashboard/technical`, `/dashboard/executive` | viewer / auditor |
| POST / DELETE | `/api-keys` | admin |

---

## 8. Utilisateurs, rôles et sécurité de la plateforme

### 8.1 Rôles

L'enum `Role` existant couvre déjà la plupart des profils du cahier source ; deux rôles sont ajoutés.

| Rôle cahier source | Rôle CodeGate | État |
|---|---|---|
| Administrateur plateforme | opérateur du déploiement (`isPlatformOperator`, `lib/platform.ts`) | ✅ |
| Administrateur client | `owner`, `admin` | ✅ |
| Ingénieur sécurité | `security_manager` | ✅ |
| Analyste SOC | `soc_analyst` | ⬜ (phase C, avec les incidents) |
| DevOps / Infrastructure | `devops` | ⬜ (phase B : écriture sur actifs infra / cloud, lecture code) |
| Développeur | `developer` | ✅ |
| Auditeur | `auditor` | ✅ |
| Lecteur | `viewer` | ✅ |

**ABAC (phase C)** : restreindre un rôle à des actifs par équipe, environnement ou tag (ex. un développeur ne voit que les actifs de son équipe). Implémentation simple par filtres de portée stockés sur le membre, appliqués dans une fonction unique d'autorisation ; OpenFGA seulement si les règles deviennent complexes.

### 8.2 Sécurité de la plateforme (§8.2 et §9 du cahier source)

| Exigence | État |
|---|---|
| E-mail + mot de passe (argon2id) | ✅ |
| MFA TOTP (obligatoire owner / admin) | ✅ |
| SSO SAML, provisioning SCIM 2.0 | ✅ |
| SSO OIDC (Google Workspace, Entra ID) | ⬜ phase B |
| Sessions (12 h), révocation | ✅ |
| Clés d'API d'organisation, scopes, rotation | ⬜ phase A (prérequis de l'ingestion et des exports API) |
| RBAC | ✅ · ABAC ⬜ phase C |
| Isolation par organisation | ✅ |
| Journal d'audit immuable | ✅ |
| Chiffrement au repos (AES-256-GCM), TLS en transit | ✅ |
| Rotation des secrets de la plateforme | 🟡 procédure documentée à écrire |
| Rate limiting, protection anti-abus | ✅ (+ BruteForce Shield) |
| Autorisation et preuve de propriété avant scan | ✅ (agent, `verifyOwnership`) · généralisé par `ScanTarget` |
| Arrêt immédiat d'un scan, fenêtres de scan, listes blanche / noire | ⬜ avec `ScanTarget` |
| Agents IA : moindre privilège, approbation, journal, prompt injection | ✅ |
| Hébergement UE (Francfort) | ✅ |

---

## 9. Plan d'implémentation

Les phases du cahier source sont réordonnées : la phase 1 « MVP » est en grande partie déjà livrée (étapes 0 à 11 de la [`ROADMAP`](ROADMAP.md)). Les nouvelles phases s'ajoutent à la suite.

### Phase A — Inventaire et consolidation (4 semaines) — *le socle de tout le reste*

> **État (28 nov. 2026)** : livrée — voir [`ROADMAP.md`](ROADMAP.md) étape 12 et [`API.md`](API.md) « Inventaire d'actifs & Vulnerability Hub ». Écart assumé par rapport au §6 : `scopeKey` ajouté à `Vulnerability` (unité remplacée par chaque analyse) et `CveIntel` / `SlaPolicy` en tables dédiées.

1. Modèles `Asset`, `AssetRelation`, `AssetChange` + migration des objets existants.
2. Actifs dérivés des rapports de l'agent (conteneurs, services, hostnames).
3. Modèle `Vulnerability`, ingestion idempotente depuis PR / scans / serveurs / sauvegardes, backfill.
4. Score de priorité (`analysis/priority.ts`) avec EPSS + KEV.
5. Attribution, SLA, alertes de dépassement (maintenance quotidienne).
6. Pages `/assets` et `/vulnerabilities`.
7. Clés d'API d'organisation.
8. GitHub Issues comme cible de remédiation.

### Phase B — Surface externe et IaC (5 semaines)

> **État (28 nov. 2026)** : livrée hors trois points reportés — CVE des versions de services (l'agent ne remonte pas les versions), Checkov / KICS en worker, OpenAPI YAML. Voir [`ROADMAP.md`](ROADMAP.md) et [`API.md`](API.md).

1. `ScanTarget` (généralise la vérification de BruteForce Shield), arrêt de scan, fenêtres.
2. Web Shield passif : en-têtes, cookies, CORS, TLS externe, fichiers exposés.
3. Analyse OpenAPI.
4. IaC : règles Terraform / Kubernetes / Helm dans `config-rules.ts`, puis Checkov en worker.
5. Sous-domaines par Certificate Transparency sur domaine vérifié.
6. CVE des versions de services exposés (agent).
7. Rôle `devops`, SSO OIDC.

### Phase C — Cloud, conformité et détection (8 semaines)

> **État (28 nov. 2026)** : livrée avec deux adaptations — la posture cloud passe par l'**import de rapports Prowler** exécutés chez le client (ses identifiants ne quittent pas son environnement ; connecteurs directs reportés) et les actions de réponse portent sur ce que CodeGate opère (membres, clés d'API) ; bloquer une IP ou isoler un hôte reste dans les outils du client. Voir [`ROADMAP.md`](ROADMAP.md) et [`API.md`](API.md).

1. Connecteurs AWS / Azure / GCP en lecture seule + Prowler.
2. Catalogue de contrôles : CIS Controls v8 IG1, NIS2, RGPD art. 32, PCI DSS, ASVS L1 ; scores par référentiel ; page `/compliance`.
3. Ingestion d'événements (agent + webhooks), normalisation, règles YAML, MITRE ATT&CK.
4. Incidents, rôle `soc_analyst`, actions de réponse sous approbation.
5. Tableau de bord direction, snapshots quotidiens, export Excel, rapports planifiés.
6. ABAC par équipe / environnement.

### Phase D — Automatisation avancée (au fil de l'eau)

> **État (28 nov. 2026)** : livrés — DAST actif léger (GET seulement, marqueurs inertes, approbation hors staging), import des rapports ZAP, PR de correctif de dépendance npm sous approbation, détection comportementale déterministe (nouveauté, pic), politiques d'admission Kyverno. Reportés : ZAP exécuté dans un worker, dérive IaC, connecteurs EDR / pare-feu, Bitbucket / Azure DevOps, marketplace. Voir [`ROADMAP.md`](ROADMAP.md) et [`API.md`](API.md).

DAST actif (ZAP) sous approbation · dérive IaC · Kyverno / admission · connecteurs EDR et pare-feu (Fortinet, Palo Alto, pfSense) · remédiation automatisée sous approbation (PR de correctif générée) · détection comportementale · Bitbucket, Azure DevOps · marketplace de connecteurs.

---

## 10. Critères d'acceptation (cahier source §13)

> Mis à jour le 28 nov. 2026, après les phases A à D. « Test » renvoie aux tests unitaires (`*.test.ts`) et d'intégration (`routes.itest.ts`, exécutés en CI sur Postgres).

| Critère | État | Commentaire |
|---|---|---|
| Créer une organisation et des utilisateurs avec rôles distincts | ✅ | Membres, rôles (dont DevOps et analyste SOC), SCIM, SSO SAML / OIDC, périmètre par équipe (ABAC) |
| Ajouter ou découvrir des actifs | ✅ | Inventaire unifié (manuel, CSV, dépôts, serveurs, conteneurs, cibles web, sauvegardes, comptes cloud Prowler), sous-domaines par Certificate Transparency |
| Lancer un scan réseau autorisé | ✅ | Agent Infra Shield (depuis le serveur, propriété prouvée par jeton) |
| Lancer un scan web autorisé | ✅ | Scan passif et scan actif léger sur cible vérifiée, fenêtre, budget et arrêt ; actif hors staging sous approbation à usage unique ; import ZAP (test d'intégration) |
| Analyser un Terraform, Dockerfile ou Kubernetes | ✅ | Règles IaC Terraform / CloudFormation / Kubernetes / Helm dans les PR et les scans de dépôt ; politiques d'admission Kyverno générées |
| Détecter et afficher des vulnérabilités | ✅ | Vulnerability Hub : PR, dépôts, serveurs, sauvegardes, web, cloud, dédupliqués et priorisés |
| Attribuer une vulnérabilité à un responsable | ✅ | Responsable et équipe hérités de l'actif, modifiables, SLA par sévérité |
| Suivre le statut d'une vulnérabilité | ✅ | Cycle unifié, correction et réouverture automatiques, faux positifs et acceptations avec expiration, tickets Linear / Jira / GitHub, PR de correctif sous approbation |
| Générer une alerte à partir d'événements de sécurité | ✅ | Ingestion (CodeGate, CloudTrail, ECS), règles seuil / séquence / valeurs distinctes / comportement (test d'intégration) |
| Créer un incident depuis une règle de corrélation | ✅ | Incident regroupé par règle et groupe, chronologie, assignation, clôture motivée, actions sensibles sous approbation (test d'intégration) |
| Générer un rapport technique et exécutif | ✅ | Rapports signés, tableau de bord direction, synthèse e-mail hebdomadaire / mensuelle |
| Afficher un score de sécurité global | ✅ | Score d'organisation, tendance 90 jours, score de conformité par référentiel |
| Exporter en CSV, PDF et JSON | ✅ | Evidence Pack, rapports PDF, export Excel / CSV du hub, preuves d'incident en JSON |
| Journaliser les actions sensibles | ✅ | `AuditEvent` immuable (scans actifs, imports, approbations, PR de correctif compris) |
| Empêcher les scans non autorisés | ✅ | Agent à jeton, preuve de propriété DNS / fichier, refus `target_not_verified`, adresses privées refusées, approbation pour le DAST hors staging |

**Reste hors critères, reporté** : connecteurs cloud directs, ZAP et Prowler exécutés par CodeGate, dérive IaC, connecteurs EDR / pare-feu, Bitbucket / Azure DevOps (voir [`ROADMAP.md`](ROADMAP.md)).

---

## 11. Décisions de périmètre

| Exigence du cahier source | Décision | Raison |
|---|---|---|
| Analyse de trafic réseau, détection C2 / exfiltration / mouvement latéral | ⛔ en natif — ✅ via ingestion des alertes Suricata / Zeek / EDR existants (phase C) | Exige des sondes réseau et une capacité de traitement d'un NDR ; CodeGate corrèle les alertes, il ne remplace pas la sonde |
| Scan de ports externe type Masscan / Nmap sur des plages IP | ⛔ | Le principe « aucun scan sans preuve de propriété » est mieux tenu par l'agent installé sur le serveur ; un scan externe ne sera proposé que sur une IP prouvée et à faible débit (phase D) |
| Détection d'injections SQL / XSS / SSRF par DAST en production | Phase D, sous approbation, staging par défaut | Risque d'impact sur la production du client |
| Isolation d'hôte | Uniquement via l'EDR du client, sous approbation | Action irréversible sur un système que CodeGate n'opère pas |
| SIEM généraliste (toutes sources, recherche plein texte illimitée) | Périmètre réduit (§4.7) | Positionnement : corréler ce qui concerne les actifs suivis, pas concurrencer Elastic / Sentinel |
| Microservices FastAPI / NestJS, Kafka, Temporal | Non retenu | Stack existante en production (§5.1) ; découpe en services seulement sur besoin mesuré |
| « Analyse basée sur l'IA », ML comportemental | Phase D | L'IA reste explicative (rapports, triage) ; la décision reste déterministe (principe du socle) |

---

## 12. Indicateurs de succès

| Indicateur | Cible |
|---|---|
| Actifs rattachés automatiquement (sans saisie) | ≥ 80 % |
| Taux de doublons dans le Vulnerability Hub | < 2 % |
| Vulnérabilités critiques traitées dans le SLA | ≥ 90 % |
| Délai moyen de remédiation (critique) | < 7 jours |
| Faux positifs signalés sur les contrôles web passifs | < 5 % |
| Organisations avec au moins un référentiel suivi | ≥ 50 % des clients payants |
| Incidents créés puis classés faux positifs | < 20 % |

---

## 13. Risques et parades

| Risque | Parade |
|---|---|
| Dérive de périmètre vers un SIEM / CNAPP complet | Phases strictes ; §11 tranche ce qui n'est pas fait ; chaque phase livre une valeur autonome |
| Le Vulnerability Hub duplique les tables existantes | Le hub est un **index** avec `sourceRef` ; les tables sources restent la preuve détaillée |
| Scan web perçu comme une attaque par l'hébergeur du client | Preuve de propriété, mode passif par défaut, User-Agent identifiable, débit limité, journal |
| Identifiants cloud volés | Lecture seule uniquement, `ExternalId`, chiffrement AES-256-GCM, rotation, aucun accès en écriture |
| Volume d'événements qui sature PostgreSQL | Partitionnement mensuel, rétention par organisation, quotas par plan ; OpenSearch en dernier recours |
| Outils tiers (Checkov, Prowler, ZAP) vulnérables ou bavards | Worker isolé, sans secret plateforme, versions épinglées et scannées, sortie normalisée et filtrée |
| Score de priorité incompris | Détail des facteurs affiché à côté de chaque score, calcul déterministe et documenté |

---

## 14. Conclusion

CodeGate possède déjà l'essentiel de la phase 1 du cahier source : analyse du code (SAST, SCA, secrets, configuration), audit serveur par agent, brute force, sauvegardes, politiques, approbations, conformité ISO / OWASP / CIS et rapports signés.

Ce qui manque n'est pas un nouveau scanner mais **la colonne vertébrale qui relie tout** : un inventaire d'actifs et un hub de vulnérabilités priorisées. C'est donc la phase A. Les phases B et C ouvrent ensuite la surface externe, le cloud, la conformité multi-référentiels et la détection, en réutilisant à chaque fois les mécanismes existants : preuve de propriété, agent en lecture seule, approbation humaine, journal immuable et rapport signé.
