# Roadmap de développement — CodeGate

Avancement par rapport au plan Phase 1 du cahier des charges §14.

## Étape 0 — Fondations ✅
- [x] Structure monorepo (pnpm workspaces)
- [x] Config racine, `.gitignore`, `.gitattributes`, `.env.example`, tsconfig base
- [x] Docker Compose : Postgres + Redis
- [x] Cahier des charges + docs (`README`, `DEVELOPMENT`, `API`)

## Étape 1 — Socle données & API ✅
- [x] `packages/db` : schéma Prisma (15 tables) + client résilient (retry + keep-alive)
- [x] `packages/shared` : enums + schémas Zod
- [x] `apps/api` : Fastify, config validée, logs Pino masqués, helmet/cors/rate-limit
- [x] Authentification + organisations + MFA TOTP (argon2id, JWT, AES-256-GCM)

## Étape 2 — Intégration GitHub ✅
- [x] GitHub App : webhooks signés (HMAC-SHA256), idempotence
- [x] Événements PR → upsert repo + PR, mapping installation→organisation
- [x] File BullMQ + worker d'analyse autonome

## Étape 3 — Moteurs d'analyse ✅
- [x] Secret Scanner (patterns + entropie)
- [x] Dependency Trust Score (typosquatting + heuristiques)
- [x] PR Analyzer (parse diff + règles SAST + score)
- [x] Risk Decision Engine + Risk Explainer
- [x] `services/ai-engine` (FastAPI `/explain`) — scaffold

## Étape 4 — Décision & feedback GitHub ✅
- [x] Check Run + commentaire structuré (upsert)
- [x] Policy Engine (observe/warn/block + seuils)

## Étape 5 — Connecteurs & dashboard ✅
- [x] Linear : issues de remédiation (idempotent)
- [x] Vercel Deploy Gate (webhook signé HMAC-SHA1)
- [x] Dashboard web complet (overview, PR, détail PR, policies, agent guard, déploiements, intégrations, audit)

## Étape 6 — P2 & durcissement ✅
- [x] Agent Guard (permissions des agents IA + enforcement)
- [x] Compliance Evidence Pack (export JSON/CSV/PDF)
- [x] Slack Alerts
- [x] Journal d'audit immuable
- [x] Chiffrement des secrets (AES-256-GCM)
- [x] Tests unitaires (34) + tests d'intégration bout en bout (10)
- [x] Résilience de connexion DB

## Étape 7 — P3 entreprise ✅
- [x] GitLab (2e fournisseur SCM) — webhook Merge Request → même pipeline
- [x] Jira (issues de remédiation entreprise, REST v3 + ADF)
- [x] SCIM 2.0 (provisioning d'utilisateurs, `User.active`)
- [x] SAML SSO (SP par org : métadonnées, login, ACS)

## Étape 8 — Mise en ligne & extension infra 🚧
- [x] API serverless sur Vercel + Neon (migrations au build)
- [x] Analyse des PR sans Redis (`ANALYSIS_MODE=inline`, idempotence en base)
- [x] **Infra Shield** : agent VPS en lecture seule, règles ports/SSH/firewall/Docker/mises à jour, score, page Serveurs
- [x] **BruteForce Shield** : verrouillage progressif compte + IP sur l'auth CodeGate, politiques, cibles vérifiées, tests login / énumération
- [x] BruteForce Shield (suite) : test OTP (codes faux tolérés avant blocage ou invalidation, réutilisation d'un code valide) et test de réinitialisation (limite des demandes, énumération, jeton déjà utilisé, entropie du jeton) ; bac à sable local vulnérable / durci dans les tests
- [ ] BruteForce Shield (reste) : CAPTCHA après N échecs, expiration de l'OTP mesurée, simulation d'attaque distribuée, abus d'API
- [x] **Backup Shield** : déclaration des exécutions, chiffrement / SHA-256 / rétention / immutabilité, revérification d'intégrité, restauration PostgreSQL isolée, score de récupération, découverte dans l'agent
- [x] Backup Shield (suite) : restauration isolée MySQL / MariaDB (`mysqldump`, avec ou sans `--databases`) et MongoDB (`mongodump --archive`, avec ou sans `--gzip`), agent 1.1.0 ; alerte « sauvegarde manquante » (maintenance quotidienne, étape 9)
- [x] Backup Shield : lecture directe sur le bucket (AWS CLI, S3 compatibles via `--s3-endpoint`) d'Object Lock, de la rétention par défaut et du versioning, qui l'emportent sur les valeurs déclarées ; mode GOVERNANCE et Object Lock sans rétention par défaut signalés (agent 1.2.0)
- [x] Écran « Connecter GitHub » (installation, choix des dépôts, révocation) — reste : créer l'App GitHub et renseigner ses clés en production
- [x] Faux positifs mémorisés (US02), vulnérabilités connues OSV + paquets inexistants (US04), prompt injection (§10.5)
- [x] Sessions de 12 h, MFA obligatoire pour owner/admin (§10.2), page Sécurité du compte

## Étape 9 — Conformité & exploitation ✅
- [x] RGPD : export complet, effacement de l'organisation / du compte, rétention 365 j (audit 730 j)
- [x] Hébergement UE réel : API et site à Francfort (fra1), à côté de la base Neon
- [x] Page de sécurité publique (`/security`)
- [x] Maintenance quotidienne (Vercel Cron) : purge + alertes sauvegarde manquante / agent silencieux
- [x] Dossier de preuves étendu à l'infrastructure, au brute force et aux sauvegardes
- [x] Audit TLS dans l'agent (v1.2)
- [x] Webhook Linear (synchronisation des issues de remédiation)
- [x] CI GitHub Actions (typecheck, tests unitaires, tests d'intégration Postgres/Redis, build web)

## Étape 10 — Workflows humains & multi-écosystèmes ✅
- [x] Approbations humaines : actions d'agents (US06) et déploiements (US05), expiration 24 h, page Approbations
- [x] Gestion des membres : rôles, désactivation, garde-fous (§12.1)
- [x] Révocation guidée des secrets + preuve de remédiation (US03)
- [x] Dépendances PyPI et Go (extraction, typosquatting, OSV, paquets inexistants)
- [x] GitLab : analyse du vrai diff des MR, statut de commit et note (feedback équivalent à GitHub)

## Étape 11 — Moteur Rust ✅
- [x] `services/scan-engine` : secrets + SAST sur arbre syntaxique (oxc) pour JS/TS, compilé en WebAssembly et exécuté dans l'API (repli TypeScript automatique)
- [x] Construction sans installation locale (image Docker officielle `rust`), tests Rust et build WebAssembly dans la CI

## Étapes 12+ — Extension plateforme de cybersécurité ⬜
Détail : [`cahier-extension-plateforme-cybersecurite.md`](cahier-extension-plateforme-cybersecurite.md) §9.
- [x] **Phase A — Inventaire et consolidation**
  - [x] Modèles `Asset` / `AssetRelation` / `AssetChange` (migration `20261128100000_asset_inventory_vuln_hub`) ; actifs créés automatiquement pour dépôts, serveurs, cibles web, sauvegardes ; conteneurs et services en écoute dérivés des rapports de l'agent, avec historique d'apparition / disparition
  - [x] Vulnerability Hub : index unifié PR / dépôt / serveur / sauvegarde, déduplication par empreinte, correction et régression détectées automatiquement, reprise des données existantes à la première lecture
  - [x] Score de priorité explicable (sévérité / CVSS, CISA KEV, EPSS, exposition, criticité, données sensibles, correctif), CVE issues d'OSV
  - [x] Attribution (personne / équipe), SLA par sévérité, alerte Slack de dépassement (maintenance quotidienne), score global d'organisation
  - [x] Verdicts synchronisés : faux positif ⇄ suppression mémorisée, risque accepté ⇄ acceptation Infra Shield
  - [x] Tickets Linear / Jira / **GitHub Issues** depuis une vulnérabilité (permission App `issues: write` ajoutée au manifeste — les installations existantes doivent l'accepter)
  - [x] Clés d'API d'organisation (`cgk_…`, lecture / écriture, expiration, révocation)
  - [x] Pages Vulnérabilités, Actifs (+ fiche, import CSV), Clés d'API
  - [ ] Tests d'intégration du hub sur base réelle (à écrire et passer avec Postgres)
- [x] **Phase B — Surface externe et IaC** (migration `20261128120000_web_shield_oidc_devops`)
  - [x] `ScanTarget` : preuve de propriété (DNS / fichier, reprise de BruteForce Shield), fenêtre horaire, budget de requêtes, arrêt immédiat
  - [x] Web Shield passif : en-têtes, cookies, CORS, HTTP → HTTPS, TLS et certificat, fichiers sensibles reconnus à leur contenu, score, alimentation du Vulnerability Hub ; page Applications web
  - [x] Analyse OpenAPI / Swagger (JSON) : sur la cible (`openapiPath`) ou document collé
  - [x] Règles IaC Terraform, Kubernetes / Helm, CloudFormation dans le pipeline PR / dépôt
  - [x] Sous-domaines par Certificate Transparency (hôte vérifié uniquement, jamais contactés)
  - [x] Rôle `devops`, SSO OpenID Connect (PKCE, ID token vérifié sans dépendance tierce) ; page SSO
  - [ ] CVE des versions de services exposés : l'agent ne remonte pas encore les versions (évolution de l'agent nécessaire)
  - [ ] Checkov / KICS en worker pour aller au-delà des règles maison (nécessite les binaires dans l'image worker)
  - [x] Documents OpenAPI au format YAML (bibliothèque `yaml`, schéma core : alias limités, clés dupliquées refusées, tags jamais construits)
  - [ ] Tests d'intégration Web Shield / OIDC sur base réelle
- [x] **Phase C — Cloud, conformité, détection** (migration `20261128140000_detection_compliance_executive`)
  - [x] Compliance Center : catalogue versionné ISO 27001, CIS Controls v8, NIS2, RGPD art. 32, PCI DSS v4, OWASP ASVS L1 ; mesure par le hub, par signaux et par attestation avec preuve et revue ; page Conformité
  - [x] Ingestion d'événements (format CodeGate, CloudTrail, ECS), masquage, rétention 90 j
  - [x] Moteur de détection (single, threshold, distinct, sequence), 8 règles intégrées mappées MITRE ATT&CK, règles personnalisées
  - [x] Incidents : regroupement, chronologie, assignation, notes, rôle `soc_analyst` ; actions Slack / ticket / preuves, désactivation de membre et révocation de clé sous approbation
  - [x] Posture cloud par import de rapports Prowler (OCSF / classique) → actifs cloud + hub
  - [x] Tableau de bord direction, relevé quotidien, tendance 90 j, export Excel / CSV, synthèse e-mail hebdomadaire / mensuelle
  - [x] ABAC par équipe
  - [ ] Connecteurs cloud directs (rôle IAM / Reader / Viewer) et Prowler exécuté par CodeGate dans un worker
  - [ ] Collecte de journaux par l'agent serveur (auth.log, Fail2ban) et connecteurs Okta / Entra ID
  - [ ] Actions sur systèmes tiers (pare-feu, WAF, EDR, IdP) — reportées par principe (§11)
  - [x] Tests d'intégration détection / conformité / import Prowler (`routes.itest.ts`, CI Postgres)
- [x] **Phase D — Automatisation avancée** (migration `20261128160000_active_dast_remediation`)
  - [x] DAST actif léger (GET, marqueurs inertes : XSS réfléchie, erreur SQL, redirection ouverte) ; staging / développement direct, toute autre cible sous approbation à usage unique
  - [x] Import des rapports OWASP ZAP (JSON) par cible vérifiée → hub
  - [x] PR de correctif en brouillon pour une dépendance npm vulnérable, sous approbation (permission GitHub « Contents: write » optionnelle)
  - [x] Détection comportementale déterministe : nouveauté (`novelty`) et pic (`spike`) par rapport à l'historique du groupe, règles BEHAV-001 à 003
  - [x] Politiques d'admission Kyverno générées depuis les règles Kubernetes
  - [ ] ZAP exécuté par CodeGate dans un worker isolé (aujourd'hui : rapport importé)
  - [ ] Dérive IaC ↔ réel (nécessite les connecteurs cloud directs)
  - [ ] Connecteurs EDR / pare-feu (Fortinet, Palo Alto, pfSense), Bitbucket, Azure DevOps, marketplace — nécessitent des comptes de test
  - [ ] PR de correctif pour d'autres écosystèmes (PyPI, Maven…) et pour les manifestes hors racine
  - [x] Tests d'intégration DAST (garde-fous, approbation à usage unique) / ZAP / PR de correctif / Kyverno (`routes.itest.ts`, CI Postgres) — l'exécution réelle d'un scan actif et l'ouverture d'une PR GitHub restent non testées (réseau)

## Reste à faire (post-MVP)
- [ ] Observabilité (OpenTelemetry, Sentry) — nécessite un compte
- [ ] Facturation Stripe — nécessite un compte
- [x] Création de l'App GitHub en un clic depuis CodeGate (flux manifeste, clés chiffrées) — reste : cliquer sur « Créer l'App sur GitHub »
- [ ] Enrichissement IA des explications via Gemini — nécessite une clé API

---

**Principe directeur :** Claude Code écrit, mais CodeGate vérifie. Revue humaine, tests, scan de deps et de secrets sur chaque PR — y compris pour le dev de CodeGate lui-même.
