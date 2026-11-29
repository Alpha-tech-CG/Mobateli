# Guide de développement — CodeGate

## 1. Prérequis

| Outil | Version | Rôle |
|---|---|---|
| Node.js | ≥ 22 | API, web, workers |
| pnpm | ≥ 11 | gestionnaire de paquets (monorepo) |
| Docker | récent | Postgres + Redis en local |
| Python | ≥ 3.12 | moteur IA (optionnel) |

## 2. Installation

```bash
pnpm install
```

Les scripts de build natifs sont bloqués par défaut (durcissement supply-chain). Seuls `@prisma/client`, `@prisma/engines`, `argon2`, `esbuild`, `prisma` et `sharp` sont autorisés (voir `pnpm-workspace.yaml` → `onlyBuiltDependencies`).

## 3. Infrastructure locale

```bash
docker compose -f infra/docker/docker-compose.yml up -d
```

- **Postgres** sur l'hôte `localhost:5434` (conteneur `codegate-postgres`)
- **Redis** sur l'hôte `localhost:6380` (conteneur `codegate-redis`)

Les ports sont décalés (5434/6380 au lieu de 5432/6379) pour ne pas entrer en conflit avec d'autres stacks locales.

## 4. Variables d'environnement

Copier `.env.example` → `.env` et renseigner au minimum `DATABASE_URL`, `JWT_SECRET`, `ENCRYPTION_KEY`.

| Variable | Requis | Description |
|---|---|---|
| `NODE_ENV` | — | `development` (défaut), `test`, `production` |
| `API_PORT` | — | port de l'API (défaut 4000) |
| `DATABASE_URL` | ✅ | `postgresql://codegate:codegate@127.0.0.1:5434/codegate` |
| `REDIS_URL` | — | défaut `redis://127.0.0.1:6380` |
| `JWT_SECRET` | ✅ | ≥ 32 caractères |
| `ENCRYPTION_KEY` | ✅ | 32 octets encodés en base64 : clé de chiffrement de clés (KEK) locale courante |
| `ENCRYPTION_KEY_ID` | — | identifiant de la clé courante, inscrit dans chaque chiffré (défaut `k1`) |
| `ENCRYPTION_KEYS_PREVIOUS` | — | clés retirées encore lisibles, `id:base64,id:base64` (voir § 9.1) |
| `KMS_KEY_ID` / `KMS_REGION` | — | clé AWS KMS (id, ARN ou alias) : les clés de données viennent alors de KMS |
| `WEB_ORIGIN` | — | origine CORS en production (défaut `http://localhost:3000`) |
| `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` / `GITHUB_WEBHOOK_SECRET` | — | GitHub App (sinon les routes GitHub renvoient 503) |
| `VERCEL_WEBHOOK_SECRET` | — | vérification du webhook Vercel |
| `PUBLIC_API_URL` | — | base publique de l'API (URLs SAML SP), défaut `http://localhost:4000` |
| `NEXT_PUBLIC_API_URL` | — | (web) URL de l'API, défaut `http://127.0.0.1:4000` |
| `SENTRY_DSN` / `SENTRY_ENVIRONMENT` | — | remontée d'erreurs Sentry de l'API (et du serveur Next.js) — voir §12 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME` | — | export des traces OpenTelemetry (OTLP/HTTP) — voir §12 |
| `METRICS_TOKEN` / `WORKER_METRICS_PORT` | — | `/metrics` Prometheus protégé par jeton — voir §12 |
| `NEXT_PUBLIC_SENTRY_DSN` / `NEXT_PUBLIC_SENTRY_ENVIRONMENT` | — | (web) Sentry côté navigateur, lu au build |

> `127.0.0.1` est préféré à `localhost` dans `DATABASE_URL` (évite une résolution IPv6 capricieuse sous Windows).

Générer les secrets :

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"   # ENCRYPTION_KEY
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))" # JWT_SECRET
```

En production, CORS est verrouillé sur `WEB_ORIGIN` ; en développement, toute origine `localhost`/`127.0.0.1` est acceptée.

## 5. Base de données

```bash
pnpm --filter @codegate/db exec prisma migrate dev     # applique les migrations
pnpm --filter @codegate/db exec prisma studio          # explorateur de données
```

Modèle de données : voir `packages/db/prisma/schema.prisma`. Tables — `organizations`, `users` (dont `active` pour SCIM), `repositories`, `pull_requests`, `findings`, `dependencies`, `secret_findings`, `policies`, `audit_events`, `github_installations`, `gitlab_connections`, `linear_connections`, `jira_connections`, `slack_connections`, `scim_tokens`, `saml_connections`, `remediation_issues`, `agent_policies`, `deploy_checks`.

## 6. Lancer les services

```bash
pnpm --filter @codegate/api dev        # API Fastify (watch)  → :4000
pnpm --filter @codegate/api worker     # worker BullMQ d'analyse de PR
pnpm --filter @codegate/web dev        # dashboard Next.js     → :3000
```

Le worker et l'API démarrent un **keep-alive** de la connexion Postgres (ping toutes les 30 s) ; voir la note Docker ci-dessous.

### Worker en production

Le worker est un processus long (BullMQ) : il ne tourne pas dans une fonction serverless. L'image `infra/docker/worker.Dockerfile` embarque tout ce qu'il appelle, pour qu'aucune analyse ne soit sautée en silence :

```bash
docker build -f infra/docker/worker.Dockerfile -t codegate-worker .
docker run --env-file .env codegate-worker
```

- `codegate-scan` (moteur Rust, release) → `CODEGATE_SCAN_BIN`
- Semgrep 1.178 avec le ruleset `p/ci` figé dans l'image → `CODEGATE_SEMGREP_CONFIG` (pas de téléchargement à chaque analyse)

Hors image, renseignez ces deux variables vous-même ; sinon le moteur concerné apparaît « échec » dans le commentaire de PR et sur la page de la PR (couverture de l'analyse).

## 7. Tests

```bash
pnpm --filter @codegate/api test                 # unitaires (node:test via tsx)
pnpm --filter @codegate/api test:db:setup        # (re)crée codegate_test + migrations (psql)
pnpm --filter @codegate/api test:integration     # intégration bout en bout (app.inject)
```

- **Unitaires** (`src/**/*.test.ts`) : parseur de diff, Secret Scanner, Dependency Trust, SAST, moteur de décision, Policy Engine, Agent Guard, builders Linear/Slack/deploy-gate.
- **Intégration** (`src/**/*.itest.ts`) : montent la vraie app contre `codegate_test` et couvrent les parcours HTTP réels. Nécessitent Postgres + Redis up et `test:db:setup` lancé au moins une fois.

### Benchmark de justesse (précision / rappel)

`apps/api/bench/golden/` est un jeu de cas dont chaque faille est annotée à
l'avance (`VULN:` / `SAFE:`, voir son README). Le benchmark compte vrais/faux
positifs et faux négatifs par catégorie :

```bash
pnpm --filter @codegate/api bench -- --verbose                      # moteur déterministe
pnpm --filter @codegate/api bench -- --engines core,rust --verbose  # + moteur Rust (cargo build --release)
pnpm --filter @codegate/api bench -- --engines core,rust --check    # échoue si régression
```

`bench/baseline.json` fige les résultats actuels : `--check` échoue si une
catégorie perd un vrai positif ou gagne un faux positif. Après une
amélioration, relancer avec `--update-baseline` et committer la baseline.

## 8. Explication IA (optionnel)

Avec `ANTHROPIC_API_KEY` (modèle `ANTHROPIC_MODEL`, par défaut `claude-opus-5-5`),
l'API ajoute aux principales alertes d'une PR une explication en langage clair
et un correctif suggéré (commentaire PR et fiche de l'alerte,
`POST /api/v1/findings/:id/explain` à la demande). `GEMINI_API_KEY` sert
d'alternative (`AI_EXPLAIN_PROVIDER=auto|claude|gemini|off`). Sans clé, en cas
d'erreur ou au-delà de `AI_EXPLAIN_TIMEOUT_MS`, seule l'explication
déterministe est affichée. L'IA ne décide jamais : ni le score ni la décision
ne lisent son texte. Le code et les textes du dépôt lui sont envoyés comme
données délimitées, secrets masqués et taille plafonnée ; une tentative
d'injection est journalisée (`ai_explainer.injection_attempt`).

## 9. Intégrations

- **GitHub App** : renseigner `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` / `GITHUB_WEBHOOK_SECRET`, pointer le webhook sur `POST /webhooks/github`. Permissions minimales (PR, checks, commentaires).
- **Linear** : dashboard → Intégrations → coller la clé API + Team ID. Déclenche la création d'issues de remédiation sur risque bloquant.
- **Vercel** : webhook sur `POST /webhooks/vercel` (signature HMAC-SHA1) ; le déploiement est évalué avant mise en production.

### Déployer l'API (bot GitHub) sur Vercel avec le moteur Rust

Le bot doit embarquer le moteur Rust, sinon il ne lance que les règles regex
(rappel bien plus faible, pas de corroboration). Le binaire doit être un build
Linux **statique** : c'est l'artefact CI `codegate-scan-linux-musl`.

```bash
gh run download --repo Alpha-tech-CG/Mobateli -n codegate-scan-linux-musl -D /tmp/engine   # run CI de main
CODEGATE_SCAN_LINUX_BIN=/tmp/engine/codegate-scan pnpm --filter @codegate/api build:vercel
cd apps/api/.vercel-deploy && vercel deploy --prod   # projet Vercel codegate-api
```

Le build refuse de produire un bundle sans moteur, sauf avec
`CODEGATE_ALLOW_NO_ENGINE=1` (choix explicite).

Le build Vercel **de production** applique les migrations Prisma en attente (`prisma migrate
deploy`, via `DATABASE_URL_UNPOOLED` si présent) avant `prisma generate` : les
URL de base de production sont des variables sensibles, lisibles seulement par
Vercel. Si une migration échoue, le build échoue et le déploiement précédent
reste en production. Un déploiement d'aperçu ne migre jamais.
- **Slack** : dashboard → Intégrations → URL de webhook entrant ; alertes sur PR bloquée, secret, déploiement bloqué.
- **GitLab** (P3, 2ᵉ SCM) : dashboard → Intégrations → « Connecter GitLab » génère un token ; à coller dans le webhook GitLab (événement *Merge request*) pointant sur `POST /webhooks/gitlab`.
- **Jira** (P3) : dashboard → Intégrations → `baseUrl`, email, jeton API, clé de projet ; crée des issues de remédiation (REST v3).
- **SCIM** (P3, provisioning SSO) : dashboard → Intégrations → « Activer SCIM » génère un bearer token ; endpoint IdP `/scim/v2`.
- **SAML** (P3, SSO) : dashboard → Intégrations → IdP entityId/SSO URL/certificat ; métadonnées SP sur `/saml/:orgId/metadata`, ACS sur `/saml/:orgId/acs`.

Les secrets d'intégration (clé Linear, URL Slack, secret TOTP) sont **chiffrés au repos** (AES-256-GCM) et ne sont jamais renvoyés par l'API.

### 9.1 Clés de chiffrement : ajout, rotation, retrait (cahier §10.3)

**Principe (chiffrement d'enveloppe).** Chaque secret a sa propre clé de données (DEK, 256 bits, aléatoire) ; le secret est chiffré par la DEK (AES-256-GCM) et la DEK est stockée à côté, chiffrée par une clé de chiffrement de clés (KEK). La KEK est soit locale (`ENCRYPTION_KEY`), soit une clé **AWS KMS** (`KMS_KEY_ID`, qui ne quitte jamais AWS : `GenerateDataKey` / `Decrypt`). Format stocké : `cg2.<kek>.<DEK chiffrée>.<secret chiffré>`, où `<kek>` vaut `local-<ENCRYPTION_KEY_ID>` ou `kms-<empreinte de la clé>` (l'ARN n'est pas stocké). L'en-tête est authentifié : un chiffré modifié ou redirigé vers une autre clé est refusé. Les anciens chiffrés (sans en-tête, d'avant la gestion des clés) restent lisibles avec la clé courante ou une clé précédente.

Code : `apps/api/src/lib/crypto.ts` (`sealSecret` / `openSecret`, `LocalKeyProvider`, `KmsKeyProvider`), job : `apps/api/src/lib/key-rotation.ts`. Toute nouvelle colonne chiffrée doit être ajoutée à `ENCRYPTED_COLUMNS` dans ce fichier.

**Ajouter une clé et faire la rotation (clé locale).**

1. Générer la nouvelle clé : `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`.
2. Dans l'environnement de l'API **et** du worker :
   - `ENCRYPTION_KEYS_PREVIOUS` ← ajouter l'ancienne clé avec son id, ex. `k1:<ancienne clé>` ;
   - `ENCRYPTION_KEY` ← la nouvelle clé, `ENCRYPTION_KEY_ID` ← un nouvel id (ex. `k2`).
   Redéployer. Les nouveaux secrets sont chiffrés sous `k2` ; les anciens se lisent toujours.
3. Ré-chiffrer l'existant : la maintenance quotidienne (`/api/v1/cron/maintenance`) le fait par tranches de 15 s jusqu'à épuisement, ou l'opérateur de la plateforme (propriétaire de l'organisation plateforme) le déclenche :
   - état : `GET /api/v1/platform/encryption-keys` → nombre de secrets par clé (`byKey`) et restants (`stale`) ;
   - rotation : `POST /api/v1/platform/encryption-keys/rotate` `{}` (options : `batchSize`, `force: true` pour donner une nouvelle DEK à tout, `cursor` renvoyé quand la limite de 45 s est atteinte — relancer avec ce `cursor`, ou sans : le job est idempotent et saute ce qui est déjà à jour).
   Chaque passage est journalisé (`encryption_keys.rotated`, comptes et ids uniquement, jamais de valeur). Les lignes illisibles sont listées par id (`failedIds`) sans bloquer les autres.

**Retirer une clé.** Quand `GET …/encryption-keys` ne montre plus ni `legacy` ni `local-k1` (`stale` = 0, hors lignes en échec traitées à part), retirer `k1:` de `ENCRYPTION_KEYS_PREVIOUS` et redéployer. Une clé retirée trop tôt rend illisibles les secrets encore sous elle : vérifier l'inventaire d'abord. Garder une copie de l'ancienne clé dans le coffre de secrets le temps de la rétention des sauvegardes de la base (une sauvegarde restaurée contient des chiffrés sous l'ancienne clé).

**Passer à AWS KMS.** Créer une clé KMS symétrique (`SYMMETRIC_DEFAULT`) avec la rotation automatique annuelle activée ; autoriser le rôle de l'API à `kms:GenerateDataKey` et `kms:Decrypt` sur cette clé (contexte de chiffrement `application=codegate`, `purpose=secret-dek`). Définir `KMS_KEY_ID` (et `KMS_REGION` si la région n'est pas dans l'environnement AWS), garder `ENCRYPTION_KEY` (lecture de l'existant), redéployer, puis lancer la rotation : tout passe sous `kms-…`. La rotation automatique de KMS ne demande aucun ré-chiffrement ; un changement de `KMS_KEY_ID` si, via la même procédure (les anciens blobs restent déchiffrables tant que l'IAM l'autorise). Les tests n'appellent jamais AWS (client KMS simulé).

## 10. Note Docker Desktop (Windows)

Sur Docker Desktop (Windows), une connexion Postgres **inactive** est coupée par le NAT ; Prisma peut alors servir une connexion morte et le premier appel échoue en `P1001`/`P1017`. Mitigations en place :

- **keep-alive** : `startDbKeepAlive()` (API + worker) ping `SELECT 1` toutes les 30 s ;
- **retry** : le client Prisma (`packages/db`) réessaie automatiquement les erreurs de connexion transitoires (extension + `withDbRetry()` pour les transactions).

Le **schema-engine** de Prisma (migrations) reste capricieux dans cet environnement : si `prisma migrate dev` expire, réessayer, ou appliquer le SQL via le conteneur (`scripts/setup-test-db.mjs` montre le procédé). Le runtime, lui, est fiable.

## 11. Qualité

- TypeScript strict partout (`tsconfig.base.json`, `exactOptionalPropertyTypes`).
- `pnpm -r typecheck` vérifie tous les paquets.
- Fins de ligne normalisées en LF (`.gitattributes`).

## 12. Observabilité (§9.5, §13.1)

Trois briques indépendantes, **chacune désactivée tant que sa variable est absente ou vide** : rien n'est chargé, envoyé ni exposé sinon (les SDK sont importés à la demande).

| Brique | Variables | Ce qui est collecté |
|---|---|---|
| Erreurs (Sentry) | `SENTRY_DSN`, `SENTRY_ENVIRONMENT` (API, serveur Next.js) ; `NEXT_PUBLIC_SENTRY_DSN`, `NEXT_PUBLIC_SENTRY_ENVIRONMENT` (navigateur, lues au build) | erreurs 500 de l'API, échecs d'analyse de PR (dernière tentative seulement), erreurs de rendu et de route handlers Next.js, erreurs non rattrapées du navigateur |
| Traces (OpenTelemetry) | `OTEL_EXPORTER_OTLP_ENDPOINT` (URL de base du collecteur ; les spans partent vers `<endpoint>/v1/traces`), `OTEL_SERVICE_NAME` (défaut `codegate-api`, le worker ajoute `-worker`), `OTEL_EXPORTER_OTLP_HEADERS` (en-têtes du collecteur, ex. clé d'API) | une span serveur par requête HTTP (contexte W3C `traceparent` repris), les requêtes Prisma, les appels sortants (GitHub, GitLab…), et l'analyse de PR : `pr.analysis` → `pr.analysis.fetch_diff`, `pr.analysis.analyze` (une span par moteur, `analysis.engine.<id>`), `pr.analysis.persist`, `pr.analysis.feedback`. Le contexte traverse la file BullMQ : webhook et analyse forment une seule trace |
| Métriques (Prometheus) | `METRICS_TOKEN` (≥ 24 caractères), `WORKER_METRICS_PORT` | voir ci-dessous |

### Nettoyage des données (§10.3)

Avant tout envoi à Sentry, `apps/api/src/lib/telemetry/scrub.ts` retire les corps de requête, cookies, variables locales, l'e-mail et l'IP de l'utilisateur (seul son id reste), ne garde qu'une liste blanche d'en-têtes (pas d'`Authorization`, de `Cookie` ni de signatures de webhooks), remplace toute valeur rangée sous une clé sensible (`password`, `token`, `secret`, `apiKey`…) et masque dans le texte libre les formes connues de secrets : bearer, JWT, jetons GitHub/GitLab/AWS/Slack/Stripe/Google/Resend, clés CodeGate `cgk_`, clés privées PEM, identifiants dans une URL, paramètres `?token=` / `?code=`… La collecte à la source est aussi coupée (`dataCollection`). Les spans ne portent que le chemin (jamais la query string), les URL sortantes y sont nettoyées, et Prisma n'y met pas les valeurs des paramètres SQL.

Le web, déployé hors du workspace, embarque une copie **identique** du nettoyeur (`apps/web/src/lib/sentry-scrub.ts`) ; un test échoue si les deux divergent : modifier `scrub.ts`, puis le recopier.

### Métriques

`GET /metrics` (API) exige `Authorization: Bearer $METRICS_TOKEN` (401 sinon ; sans jeton configuré, la route n'existe pas). En mode `queue`, l'analyse tourne dans le worker : définir `WORKER_METRICS_PORT` pour qu'il expose son propre `/metrics` (même jeton), et le scraper aussi.

| Métrique | Type | Usage |
|---|---|---|
| `codegate_pr_analysis_first_result_seconds{mode}` | histogramme | réception du webhook → décision enregistrée (objectif < 30 s : bucket `le="30"`) |
| `codegate_pr_analysis_full_seconds{mode}` | histogramme | réception → fin, retour GitHub/GitLab compris (objectif < 3 min : bucket `le="180"`) |
| `codegate_pr_analysis_stage_seconds{stage}` | histogramme | `fetch_diff`, `analyze`, `persist`, `feedback` |
| `codegate_pr_analysis_total{outcome}` | compteur | `completed`, `escalated`, `failed` |
| `codegate_scan_duration_seconds{kind,engine,status}` | histogramme | durée de chaque moteur (secrets, SAST, SCA, Semgrep…) et son statut |
| `codegate_queue_depth{queue,state}` | jauge | travaux `waiting` / `active` / `delayed` / `failed` (BullMQ) ; en mode `inline`, analyses en cours dans l'instance |
| `codegate_webhook_failures_total{provider,status_code}` | compteur | webhooks refusés (signature, JSON, non configuré) ou en erreur |
| `codegate_http_request_duration_seconds{method,route,status_code}` | histogramme | latence de l'API par motif de route |
| `codegate_process_*`, `codegate_nodejs_*` | divers | processus Node.js (CPU, mémoire, boucle d'événements) |

Exemple de scrape :

```yaml
scrape_configs:
  - job_name: codegate-api
    scheme: https
    authorization: { credentials_file: /etc/prometheus/codegate-metrics-token }
    static_configs: [{ targets: ["api.codegate.example"] }]
```

Les règles d'alerte correspondant aux objectifs §13.1 sont dans [`docs/observability/prometheus-alerts.yml`](observability/prometheus-alerts.yml).

> Sur Vercel, chaque instance serverless a ses propres compteurs et peut être recyclée : `/metrics` n'y donne qu'une vue partielle. Pour les métriques, préférer le déploiement avec worker. Les traces et Sentry fonctionnent partout (envoi forcé avant la mise en veille de l'instance).

Essai en local : générer un jeton (`node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"`), le mettre dans `METRICS_TOKEN`, puis `curl -H "Authorization: Bearer <jeton>" http://127.0.0.1:4000/metrics`. Pour les traces, un Jaeger local suffit : `docker run --rm -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one`, puis `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318`.
