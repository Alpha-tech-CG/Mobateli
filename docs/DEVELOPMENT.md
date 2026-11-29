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
| `ENCRYPTION_KEY` | ✅ | 32 octets encodés en base64 (AES-256-GCM) |
| `WEB_ORIGIN` | — | origine CORS en production (défaut `http://localhost:3000`) |
| `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` / `GITHUB_WEBHOOK_SECRET` | — | GitHub App (sinon les routes GitHub renvoient 503) |
| `VERCEL_WEBHOOK_SECRET` | — | vérification du webhook Vercel |
| `PUBLIC_API_URL` | — | base publique de l'API (URLs SAML SP), défaut `http://localhost:4000` |
| `NEXT_PUBLIC_API_URL` | — | (web) URL de l'API, défaut `http://127.0.0.1:4000` |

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

## 10. Note Docker Desktop (Windows)

Sur Docker Desktop (Windows), une connexion Postgres **inactive** est coupée par le NAT ; Prisma peut alors servir une connexion morte et le premier appel échoue en `P1001`/`P1017`. Mitigations en place :

- **keep-alive** : `startDbKeepAlive()` (API + worker) ping `SELECT 1` toutes les 30 s ;
- **retry** : le client Prisma (`packages/db`) réessaie automatiquement les erreurs de connexion transitoires (extension + `withDbRetry()` pour les transactions).

Le **schema-engine** de Prisma (migrations) reste capricieux dans cet environnement : si `prisma migrate dev` expire, réessayer, ou appliquer le SQL via le conteneur (`scripts/setup-test-db.mjs` montre le procédé). Le runtime, lui, est fiable.

## 11. Qualité

- TypeScript strict partout (`tsconfig.base.json`, `exactOptionalPropertyTypes`).
- `pnpm -r typecheck` vérifie tous les paquets.
- Fins de ligne normalisées en LF (`.gitattributes`).
