# Bitbucket Cloud et Azure DevOps

Extension plateforme, Phase D. Les pull requests de ces deux fournisseurs suivent le même chemin que les merge
requests GitLab : webhook vérifié → PR enregistrée → même pipeline d'analyse → un statut et **un seul commentaire**
(mis à jour à chaque analyse) renvoyés au fournisseur.

| | Bitbucket Cloud | Azure DevOps Services |
|---|---|---|
| Identifiants | jeton d'accès du workspace, ou consommateur OAuth (client credentials) | PAT, ou principal de service Entra |
| Hôte appelé | `api.bitbucket.org` uniquement | `dev.azure.com/{organisation}` uniquement |
| Webhook | `POST /webhooks/bitbucket/{orgId}` | `POST /webhooks/azure-devops/{orgId}` |
| Authenticité | `X-Hub-Signature: sha256=…` (HMAC-SHA256 du corps, secret propre à l'organisation) | authentification HTTP Basic (mot de passe généré par CodeGate, seul son SHA-256 est stocké) |
| Diff | `GET /pullrequests/{id}/diff` (diff unifié) | changements de la dernière itération (`$compareTo=0`) + blobs, diff recalculé côté CodeGate |
| Statut | statut de build `key=CODEGATE` sur le commit de tête | statut de PR `security/codegate` (utilisable dans « Require a successful status ») |
| Commentaire | commentaire de PR repéré par le marqueur CodeGate, édité en place | fil de commentaires repéré par le marqueur, premier commentaire édité en place |

## Portées minimales

**Bitbucket — jeton d'accès du workspace** : `repository` (lecture du diff et des dépôts), `pullrequest:write`
(commentaire). Le statut de build est écrit avec la portée `repository` selon la référence de l'API ; si un workspace
le refuse, `repository:write` est la seule portée à ajouter. **Consommateur OAuth** (privé) : *Repositories: Read*,
*Pull requests: Write*.

**Azure DevOps — PAT** : *Code (Read & write)* (changements, blobs, fil de commentaires) et *Code (Status)* (statut de
PR). **Principal de service** : application Entra ajoutée à l'organisation (accès Basic), *Contributor* sur les dépôts
à analyser ; le jeton est demandé pour la ressource Azure DevOps (`499b84ac-1321-427f-aa17-267ca6975798/.default`).

## Configuration

1. *Intégrations → Bitbucket Cloud* (ou *Azure DevOps*) : saisir le workspace / l'organisation et les identifiants.
   CodeGate les vérifie par un appel en lecture, les chiffre (`lib/crypto.ts`) et importe les dépôts visibles : ils
   apparaissent dans la liste des dépôts et dans l'inventaire des actifs.
2. Recopier l'URL et le secret affichés **une seule fois** :
   - Bitbucket : *Workspace settings → Webhooks*, déclencheurs *Pull request: Created, Updated, Merged, Declined*,
     champ *Secret*.
   - Azure DevOps : *Project settings → Service hooks → Web Hooks*, événements *Pull request created* et *Pull request
     updated*, authentification de base (utilisateur `codegate`, mot de passe affiché).
3. Le secret / mot de passe se régénère depuis la même carte (l'ancien cesse aussitôt de fonctionner).

## Garde-fous

- **Rejeu** : la livraison est réclamée par l'empreinte SHA-256 du corps (les identifiants de livraison voyagent dans
  des en-têtes non signés) pendant 7 jours, et un événement daté de plus de 24 h (`updated_on` / `createdDate`) est
  refusé (`401 stale_delivery`).
- **Dépôt d'une autre organisation** : refusé (`403 repository_not_owned`), jamais réattribué.
- **Dépôt vu pour la première fois** : confirmé avec les identifiants de l'organisation avant création — un webhook
  ne peut pas injecter un dépôt que ses identifiants ne voient pas (et les « livraisons de test » des fournisseurs, qui
  portent des dépôts fictifs, n'entrent pas dans l'inventaire).
- **Diff illisible** : comme pour GitHub/GitLab, la PR passe en *escaladée* (jamais « réussie » sans analyse).
- Fichiers binaires ou de plus de 1 Mo ignorés dans le diff Azure DevOps ; au-delà de 300 fichiers modifiés, les
  suivants ne sont pas lus.

## Limites connues

- L'analyse de branche complète (scan du dépôt) n'est pas encore branchée pour ces deux fournisseurs : seules les
  pull requests sont analysées (le dépôt est marqué « analyse des pull requests uniquement »).
- `.codegateignore` n'est lu que pour GitHub (comme pour GitLab aujourd'hui).
- Azure DevOps Server (sur site) n'est pas pris en charge : seul `dev.azure.com` est accepté.
