# Connecteurs de journaux d'identité — Okta et Microsoft Entra ID

Cahier d'extension plateforme, phase C (« connecteurs Okta / Entra ID »). CodeGate **lit** les journaux de connexion et d'administration du fournisseur d'identité, les normalise en événements de sécurité (`security_events`) et les passe au moteur de détection. Rien n'est jamais écrit chez le fournisseur.

## Ce qui est importé

| Fournisseur | Source | Événements normalisés (exemples) |
| --- | --- | --- |
| Okta | System Log (`GET /api/v1/logs`) | `user.session.start`, `user.authentication.sso` → `authentication_success` / `authentication_failed` ; `user.account.privilege.grant` → `role_granted_admin` ; ajout à un groupe « admin » → `user_added_to_admin_group` ; `system.api_token.create` → `access_key_created` ; `system.log_stream.lifecycle.deactivate/delete` → `audit_log_disabled` ; verrouillage, réinitialisation MFA, menace détectée |
| Entra ID | Graph `auditLogs/signIns` | `errorCode 0` → `authentication_success` ; mot de passe erroné et autres échecs → `authentication_failed` ; interruptions normales (MFA demandée, « rester connecté ? »…) → `authentication_interrupted` (non comptées comme force brute) ; `50053` → `account_locked` ; niveau de risque → sévérité |
| Entra ID | Graph `auditLogs/directoryAudits` | « Add member to role » (rôle *Administrator*) → `role_granted_admin` ; ajout à un groupe admin → `user_added_to_admin_group` ; identifiants d'application → `access_key_created` ; suppression / modification d'accès conditionnel → `security_policy_changed` ; consentement d'application, suppression de méthode MFA |

Les règles intégrées s'appliquent telles quelles : AUTH-001 (force brute puis succès, T1110), AUTH-002/003, BEHAV-001 (adresse inhabituelle pour le compte, T1078), BEHAV-002 (application jamais utilisée par le compte), BEHAV-003, PRIV-001 (T1098), CLOUD-001 (journal coupé, T1562.008), CLOUD-002 (T1098.001). Les comptes sont mis en minuscules pour être regroupés d'un fournisseur à l'autre. La ville et le pays de la connexion figurent dans le message et l'événement brut (masqué) ; il n'existe pas encore de règle « voyage impossible ».

## Permissions — strictement en lecture

### Okta (au choix)

- **Jeton API** (`SSWS`) créé par un compte disposant du seul rôle **Read-Only Administrator**. Okta ne permet pas de restreindre un jeton : c'est le rôle du compte qui le limite.
- **Application de service OAuth** (recommandé) : *API Services*, authentification `private_key_jwt` (clé publique enregistrée sur l'application, clé privée PKCS#8 donnée à CodeGate), portée accordée **`okta.logs.read` uniquement**, DPoP désactivé. CodeGate ne demande que cette portée et refuse un jeton qui en porterait d'autres.
- Domaine : `<org>.okta.com` (ou `oktapreview`, `okta-emea`, `okta-gov`, `okta-mil`). Les domaines personnalisés sont refusés : CodeGate n'appelle jamais une adresse arbitraire.

### Microsoft Entra ID

- Inscription d'application, **permissions d'application** Microsoft Graph avec consentement administrateur : **`AuditLog.Read.All`** et **`Directory.Read.All`** (exigée par Graph pour les journaux de connexion). Secret client.
- Le jeton est inspecté : si l'application a une permission d'écriture (`*.ReadWrite.*`, etc.), la connexion est refusée avant toute lecture.
- Les journaux de connexion exigent une licence **Entra ID P1 ou P2** (sinon Graph répond 403, affiché dans l'interface).

## Fonctionnement

- **Incrémental** : Okta reprend au lien de pagination `next` (curseur `after`) conservé après la dernière page lue, en mode `since` + `sortOrder=ASCENDING` ; Entra ID filtre sur `createdDateTime` / `activityDateTime ge <dernier vu − 15 min>` (les journaux Graph arrivent parfois en retard) et suit `@odata.nextLink`. Premier passage : 7 jours en arrière.
- **Idempotent** : l'identifiant du fournisseur (`uuid` Okta, `id` Graph) est unique par organisation ; relire une page ne stocke rien en double.
- **Plafonné** : 20 pages et 10 000 événements par passage (moitié pour chaque journal Entra) ; le reste est lu au passage suivant.
- **Quotas** : arrêt dès que `X-Rate-Limit-Remaining` ≤ 5 (le quota Okta est partagé avec les autres intégrations du client) ; un 429 est réessayé une fois si l'attente annoncée (`Retry-After` / `X-Rate-Limit-Reset`) est ≤ 10 s, sinon le passage s'arrête et le curseur ne bouge pas.
- **Sûreté de la pagination** : un lien `next` qui pointe hors du domaine Okta ou de `graph.microsoft.com/v1.0/auditLogs/` est ignoré.
- **Détection** : après chaque passage, la détection est rejouée par pas de 30 min sur la période couverte (48 h au plus), pour qu'une force brute de la nuit soit vue même si elle est importée le matin. Les incidents ne sont pas dupliqués.
- **Planification** : la maintenance quotidienne synchronise toutes les connexions actives ; `GET /api/v1/cron/idp-logs` (avec `CRON_SECRET`) permet un passage plus fréquent (par exemple toutes les 15 min). Bouton « Synchroniser maintenant » limité à une fois par minute.
- **Secrets** : chiffrés AES-256-GCM (`lib/crypto.ts`), jamais renvoyés ni journalisés ; les erreurs affichées ne contiennent que le code du fournisseur.

Configuration : **Intégrations → Journaux d'identité (Okta, Entra ID)**, puis « Tester la connexion ».
