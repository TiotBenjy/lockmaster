# 06 : API REST, publication vers le serveur de dépôt, CLI

## 1. Principes

- Préfixe `/api/v1`. JSON uniquement (sauf upload binaire et exports). Schémas zod ->
  validation + types + OpenAPI (`/api/v1/openapi.json`, réservé aux utilisateurs authentifiés).
- Authentification API : `Authorization: Bearer lkm_<...>` (jeton d'API). Les cookies de session
  sont **ignorés** sur `/api/v1` (pas de CSRF possible). L'UI n'appelle pas l'API JSON : elle a
  ses propres routes de formulaires/fragments sous `/` (même logique métier, autre transport).
- Chaque route déclare `config: { perm: 'pkg:upload', repoParam: 'repo' }` ; un hook global
  `onRoute` refuse le démarrage si une route n'a ni `perm` ni `public: true`, ou si une permission à portée
  dépôt n'a pas de résolveur de ressource (§2, SEC-11).
- Pagination par curseur : `?limit=50&cursor=<opaque>` -> `{ items, nextCursor }`, `limit` <= 200.
- Erreurs : `{ "error": { "code": "PKG_DUPLICATE", "message": "...", "requestId": "..." } }`.
  Codes HTTP : 400 validation, 401 non authentifié, 403 interdit, 404, 409 conflit,
  413 trop gros, 422 paquet invalide, 429 limite, 503 dépendance indisponible.
- Idempotence : uploads idempotents par sha256 ; `Idempotency-Key` accepté sur les POST de décision/promotion.
- Limites de débit : par jeton et par IP (`@fastify/rate-limit`), plus strictes sur `/login`.

## 2. Endpoints (permission requise ; `R` = portée dépôt)

Règles transverses (détail : `docs/02` §3.5) :
- **Toute route `GET` d'administration** (utilisateurs, sources, réglages, file de revue,
  promotions, waivers, jobs, clés) accepte sa permission d'écriture **ou** `system:read`
  (rôle auditor, lecture seule globale).
- Portée dépôt de `import:run` = dépôt cible de la source ; de `waiver:manage` = `waiver.repo_id`
  (waiver global : rôle global requis).
- Portée déclarée par la route et vérifiée par le crochet d'autorisation avant le gestionnaire :
  `repoParam` (paramètre de l'URL), `repoOf` (dépôt de la ressource, par exemple celui du paquet de
  `/packages/:id/decisions` ; null = global, ressource inconnue = 403 comme un dépôt interdit) ou
  `anyRepo` (liste, GET sur une URL sans paramètre : la permission sur un dépôt au moins suffit, le service filtre ensuite par
  dépôt) ou `scopeFromBody` (écriture dont le dépôt est dans le corps, illisible au contrôle d'accès : la
  permission sur un dépôt au moins, puis revérification obligatoire par le service, ainsi `POST /waivers`).
  Une route volontairement globale malgré une permission à portée dépôt (création de dépôt,
  `POST /targets/:name/resync`) déclare `globalScope: true` : la permission doit alors valoir globalement.
  `readAlternative` (GET seulement) accepte `system:read` global à la place de la permission. `anySession` ouvre à
  toute session complète, sans permission, ce qui appartient à l'appelant ; réservé aux URL sous `/me/`.
- Qui accède à chaque route est écrit en clair dans `test/security/SEC-11-route-matrix.test.ts`, qui relève les routes
  déclarées : une route sans attente le fait échouer.

### Paquets
| Méthode | Chemin | Perm |
|---|---|---|
| PUT/POST | `/repos/:repo/packages` (corps brut ou multipart) -> 202 | `pkg:upload` R |
| GET | `/repos/:repo/packages?name=&state=&channel=&arch=` | `repo:read` R |
| GET | `/packages/:id` (`?wait=120` long-poll jusqu'à état terminal) | `repo:read` R |
| GET | `/packages/:id/events` (SSE progression pipeline) | `repo:read` R |
| GET | `/packages/:id/findings` | `repo:read` R |
| GET | `/packages/:id/sbom` (CycloneDX) | `repo:read` R |
| GET | `/packages/:id/download` | `repo:read` R |
| DELETE | `/packages/:id` (retire de tous les canaux, état `deleted`, blob purgé par la rétention) | `pkg:delete` R |
| POST | `/packages/:id/rescan` | `pkg:upload` R |

### Revue, décisions, waivers, politique
| Méthode | Chemin | Perm |
|---|---|---|
| GET | `/review?repo=&sort=` | `review:decide` R ou `system:read` |
| POST | `/packages/:id/decisions` `{verdict, reason, waiver?}` | `review:decide` R (4 yeux) |
| GET/POST | `/waivers` ; DELETE `/waivers/:id` (révocation) | `waiver:manage` |
| GET | `/policy` ; PUT `/policy` (validée, versionnée) | `repo:read` / `policy:manage` |
| POST | `/policy/simulate` `{document}` -> impact sur le catalogue actuel | `policy:manage` |
| GET | `/vulns?kev=&severity=` ; GET `/vulns/:id` (paquets affectés) | `repo:read` |
| GET | `/rematch/escalations?repo=&limit=` (aggravations du re-matching dans le catalogue publié) | `repo:read` (liste) |
| GET | `/rematch/failures?repo=&limit=` (paquets publiés que le re-matching ne réévalue plus) | `repo:read` (liste) |

Revue et waivers (M4) :
- `GET /review?repo=&sort=age|severity` -> `{items}` : paquets en revue des dépôts visibles, avec
  constats (CVSS, EPSS, KEV), règles déclenchées, scripts mainteneur, échéance `slaDueAt` et `overdue`.
- `POST /packages/:id/decisions` `{verdict: allow|block, reason, waiver?: {vulnId, expiresAt,
  allPackages?}}` -> 200 `{state, channel, waiverId}`. Erreurs : 403 `REVIEW_FOUR_EYES`
  (déposant qui approuve ou joint un waiver) ou `ACCESS_DENIED` (waiver joint sans `waiver:manage`), 409
  `REVIEW_NOT_DECIDABLE`, `CHANNEL_BUDGET_EXCEEDED` (canal plein) ou `INDEX_COST_UNKNOWN` (coût en cours de recalcul,
  réessayer ensuite ; `docs/04` §3.1), 422 `REVIEW_REASON_REQUIRED` ou `WAIVER_INVALID` (waiver invalide ou joint à un
  verdict autre que `allow`). Un paquet inconnu donne 403, comme un dépôt hors portée.
- `GET /rematch/escalations?repo=&limit=` -> `{items, truncated}` : paquets encore approuvés des dépôts
  lisibles (`repo:read`) dont la dernière évaluation du re-matching compte des couples règle-vulnérabilité de
  niveau revue ou blocage que l'évaluation acceptée à l'approbation ne couvre pas (`docs/04` §5), avec verdict,
  date et couples non acceptés regroupés par règle (au plus 16 règles et 10 vulnérabilités par règle, total
  exact `vulnCount` ; `null` si l'état enregistré est illisible). `GET /rematch/failures?repo=&limit=` ->
  `{items, truncated}` : paquets encore approuvés dont la série d'échecs du re-matching est ouverte, avec le
  code et la date du premier échec. Lecture seule, plus récents d'abord ; `limit` de 1 à 200 (défaut 50),
  `truncated` vrai s'il reste des lignes. La permission sur un dépôt au moins suffit aux deux routes
  (`anyRepo`), un dépôt demandé mais non lisible rend une liste vide.
- `POST /waivers` `{vulnId, packageName?, repo?, reason, expiresAt}` -> 201 ; portée lue dans le corps
  (`repo` absent : waiver global, rôle global). `GET /waivers` rend aussi les waivers expirés ou
  révoqués (`active`). `DELETE /waivers/:id` -> 204, 409 `WAIVER_ALREADY_REVOKED`.

### Canaux, promotions, publication
| Méthode | Chemin | Perm |
|---|---|---|
| POST | `/packages/:id/promote` `{to}` -> 200 ou 202 (demande) | `pkg:promote` R |
| GET | `/promotions?state=pending` | `pkg:promote` R |
| POST | `/promotions/:id/approve` / `/reject` `{reason}` | `pkg:promote` R (4 yeux) |
| GET | `/repos/:repo/channels/:ch/generations` | `repo:read` R |
| POST | `/repos/:repo/channels/:ch/publish` (forcer) | `repo:manage` R |
| POST | `/repos/:repo/channels/:ch/rollback` `{generation, reason}` | `repo:manage` R |
| GET/POST | `/repos/:repo/channels/:ch/snapshots` ; DELETE `.../snapshots/:name` | `repo:read` / `repo:manage` R |

### Dépôts, sources amont, import
| Méthode | Chemin | Perm |
|---|---|---|
| GET/POST | `/repos` ; GET/PATCH/DELETE `/repos/:repo` (DELETE refusé si non vide) | `repo:read` / `repo:manage` |
| GET/POST/DELETE | `/repos/:repo/credentials` (identifiants clients apt/dnf/apk, secret affiché une fois) | `repo:manage` R |
| GET | `/repos/:repo/client-setup?client=apt|dnf|apk&channel=&target=` | `repo:read` R |
| GET/POST/PATCH/DELETE | `/sources`, `/sources/:id` | `source:manage` |
| POST | `/sources/:id/refresh` (job) | `import:run` |
| GET | `/sources/:id/search?q=` | `import:run` |
| POST | `/sources/:id/resolve` `{packages:[...]}` -> plan (manquants, déjà présents, introuvables) | `import:run` |
| POST | `/sources/:id/import` `{packages, withDependencies}` -> job | `import:run` |

Configuration client (M5) : `GET /repos/:repo/client-setup` -> `{repo, target, client, channel,
architectures, key, files, commands, warnings}`.
- `files` : fichiers à écrire en entier, dans l'ordre, `{purpose, path, mode, content}` (clé publique
  comprise) ; `commands` : `{purpose, command}`, la vérification de la clé en premier ; `key` :
  emplacement, empreinte, empreinte telle que l'outil l'affiche, commande de vérification ; `warnings` :
  `{code, message}`. Contenu par format : `docs/03` §2.5, §3.5 et §4.4.
- `channel` : par défaut le dernier canal de la chaîne de promotion. `target` : par défaut la cible
  principale (§3).
- Dépôt privé : marqueurs `REMPLACER_IDENTIFIANT` et `REMPLACER_SECRET`, jamais un secret.
- Erreurs : 400 requête mal formée ; 404 `CHANNEL_NOT_FOUND` ou `TARGET_NOT_FOUND` ; 409
  `CLIENT_SETUP_KEY_UNAVAILABLE` (clé absente ou non active), `CLIENT_SETUP_NOT_PINNED` (motifs de noms
  absents ou qui couvrent tout, pour apt et dnf ; motifs que dnf lirait autrement, `docs/03` §3.5), `CLIENT_SETUP_URL_INVALID` (`public_url` inutilisable),
  `CLIENT_SETUP_NO_TARGET`, `REPO_ORIGIN_RESERVED` ou `REPO_DISTRO_UNSUPPORTED` ; 422 `CLIENT_SETUP_CLIENT_MISMATCH` (client
  d'un autre format). Un dépôt inconnu donne 403, comme un dépôt hors portée.
- `REPO_ORIGIN_RESERVED` ne touche qu'un dépôt créé avant ce contrôle avec l'Origin d'une distribution. L'Origin
  fait partie de l'identité de la clé et ne se modifie pas : le dépôt doit être recréé avec une autre Origin.
- La variante `dockerfile` de `docs/07` arrive avec l'interface (M6).

### Identités, accès, audit, système
| Méthode | Chemin | Perm |
|---|---|---|
| GET/PATCH | `/users`, `/users/:id` (pas de DELETE : désactivation par `disabled` ; création et profil : `/admin/users`) | `user:manage` |
| GET | `/groups` (groupes locaux), `/groups/:id`, `/groups/:id/members` (écritures : `/admin/groups`) | `user:manage` |
| GET/POST/DELETE | `/directory-groups` (groupes d'annuaire connus : recherche dans l'AD, ajout pour mapping) | `user:manage` |
| GET | `/group-roles` (liaison groupe local ou d'annuaire -> rôle global ou par dépôt ; écritures : `/admin/group-roles`) | `user:manage` |
| GET | `/directory/status` (connecteurs : joignable, dernière synchronisation, contrôleur actif) ; POST `/directory/sync` | `system:read` / `user:manage` |
| GET | `/access-requests?state=` (demandes à 4 yeux sur les droits, `pending` par défaut) | `user:manage` |
| GET/DELETE | `/users/:id/tokens`, `/users/:id/tokens/:tokenId` (révocation ; ses propres jetons : `/me/tokens`, hors `/api/v1`) | `user:manage` |
| GET | `/audit?actor=&action=&target=&from=&to=` ; `/audit/export?format=jsonl|csv` | `audit:read` |
| POST | `/audit/verify` | `audit:read` |
| GET | `/keys` (publiques) ; POST `/keys/rotate` ; POST `/keys/:id/retire` | `repo:read` / `key:manage` |
| GET/PATCH | `/settings` (rétention, planifs, notifications ; secrets masqués) | `settings:manage` |
| GET | `/jobs`, `/jobs/:id`, `/jobs/:id/events` (SSE) ; POST `/jobs/:id/cancel` | `system:read` / créateur |
| GET | `/system/status` (versions, âge des bases, santé scanners, disque) | `system:read` |
| GET | `/stats/downloads?repo=&from=&to=` | `repo:read` |
| GET | `/targets` (cibles de publication : génération active par canal, dernière vérification HTTP, erreurs) | `system:read` |
| POST | `/targets/:name/resync` (republication complète vers une cible, ex. nouveau miroir) | `repo:manage` (global) |

Administration des identités (M6, `docs/02` §3.5) :
- Sous `/api/v1` (jeton) : les lectures, `PATCH /users/:id` `{disabled: true}` pour un compte non privilégié, et la
  révocation d'un jeton. Toutes les autres écritures sont sous `/admin` (session) ; un jeton n'y a pas accès, et
  `PATCH /api/v1/users/:id` répond 403 `SESSION_REQUIRED` à toute autre demande.
- `GET /users?limit=&cursor=` -> `{items, nextCursor}`, sans rôles ; `GET /users/:id` ajoute `roles` avec leur groupe
  d'origine. `POST /admin/users` `{username, password, displayName?, email?}` -> 201, compte local sans rôle.
  `PATCH /admin/users/:id` : soit `{displayName?, email?}`, soit `{disabled}`.
- `POST /admin/groups` `{name, description?}` -> 201 ; `PATCH /admin/groups/:id` ; `DELETE /admin/groups/:id` ;
  `POST /admin/groups/:id/members` `{accountId}` ; `DELETE /admin/groups/:id/members/:accountId` ;
  `POST /admin/group-roles` `{group: {kind: local|directory, id}, role, repo}` (`repo` : nom du dépôt, ou `null` écrit
  explicitement pour un rôle global) ; `DELETE /admin/group-roles/:id`. Le nom d'un groupe est rendu normalisé.
- Changement de droits : 200 `{status: applied}`, ou 202 `{status: pending, request}` s'il attend les 4 yeux.
  `GET /access-requests` -> `{items, soleAdministrator}` ; `summary.members` décrit les comptes touchés :
  `{accountId, username, disabled, email, createdAt, totpEnabled, createdBy, controllers}`, avec `controllers` :
  `[{adminId, username, reason: created|password|email, at}]`. `summary.memberCount` est leur nombre exact ;
  `summary.membersTruncated` vaut `true` si la liste s'arrête à 200, ce qui n'arrive que pour un retrait.
- Erreurs : 403 `ACCOUNT_PRIVILEGED`, `ACCESS_FOUR_EYES`, `ACCESS_APPROVER_RECENT`, `ACCESS_APPROVER_CONTROLLER`, `TOKEN_SCOPE_DENIED`,
  `TOKEN_BREAK_GLASS` ; 404 `ACCOUNT_NOT_FOUND`, `GROUP_NOT_FOUND`, `GROUP_MEMBER_NOT_FOUND`, `GROUP_ROLE_NOT_FOUND`,
  `TOKEN_NOT_FOUND` (aussi pour le jeton d'un autre), `ACCESS_REQUEST_NOT_FOUND` ; 409 `LAST_ADMIN`,
  `BREAK_GLASS_PROTECTED`, `BREAK_GLASS_LOCAL_ONLY`, `ACCOUNT_DIRECTORY`, `ACCOUNT_DISABLED`, `ACCOUNT_NOT_DISABLED`,
  `ACCOUNT_PASSWORD_KNOWN`, `ACCESS_TOO_MANY_MEMBERS`, `TOKEN_REVOKED`, `..._EXISTS`, `ACCESS_REQUEST_CLOSED`, `ACCESS_REQUEST_EXPIRED`, `ACCESS_REQUEST_STALE` ; 422
  `ACCOUNT_INVALID`, `PASSWORD_WEAK`, `PASSWORD_INVALID`, `GROUP_INVALID`, `ROLE_SCOPE_INVALID`, `TOKEN_INVALID`,
  `ACCESS_REASON_REQUIRED`. `ACCOUNT_PASSWORD_KNOWN` et `ACCESS_APPROVER_CONTROLLER` ajoutent `accounts` à l'erreur :
  les noms des comptes qui bloquent.

### Hors `/api/v1`
| Chemin | Accès |
|---|---|
| `/healthz` | public (`ok`) |
| `/readyz` | public : `ready`/`not ready` seulement ; détail via `/api/v1/system/status` |
| `/metrics` | jeton ou écoute locale (config) |
| `POST /login` | public ; formulaire `username`, `password`, `_csrf`, `next` (facultatif) ; `security.login_rate_per_minute` par client |
| `POST /logout` | toute session, second facteur attendu compris ; formulaire `_csrf` |
| `GET/POST /me/tokens`, `DELETE /me/tokens/:id` | toute session complète (`anySession`), ses propres jetons seulement ; `POST` `{name, scopes, expiresInDays}` (1 à 366) -> 201 avec la valeur, montrée une seule fois |
| `/admin/users`, `/admin/groups`, `/admin/group-roles` | `user:manage` ; écritures par une session (JSON, en-tête `X-CSRF-Token`), 4 yeux si le rôle ou le groupe est privilégié |
| `POST /admin/users/:id/password` `{password}` | `user:manage` ; 204, refusé pour un compte privilégié ou d'annuaire |
| `POST /admin/access-requests/:id/approve`, `/reject` `{reason}`, `/cancel` | `user:manage` ; 204 ; un autre admin approuve ou rejette, le demandeur retire |

`POST /login` répond 303 vers `next`, ou vers `/login/mfa?next=...` si le second facteur est attendu. `next` doit
être un chemin interne (`src/domain/internal-path.ts`) hors `/login` et `/logout` ; sinon, il est remplacé par `/`
sans erreur. Autres réponses : 401 `LOGIN_FAILED` pour tout refus, sans motif ; 413 au-delà de 20 Kio ; 429 au-delà
du quota par minute ou de 3 essais simultanés du même client ; 503 si la file de vérification est pleine (`docs/02`
§3.4). Les 429 et 503 portent `Retry-After`.

`POST /logout` répond 303 vers `/login`. Une écriture sans jeton CSRF valide donne 403 `CSRF_INVALID`, une requête
d'un autre site 403 `CROSS_SITE`, une session qui attend son second facteur 403 `MFA_REQUIRED` (`docs/02` §3.4 et
§3.6).

## 3. Ce que l'application publie pour le serveur de dépôt

L'application **ne sert aucun fichier de dépôt** (ADR-0008). Les URL `/apt/...`, `/rpm/...`, `/apk/...`,
`/snapshots/...` et `/keys/...` sont servies par nginx sur l'hôte du dépôt (`public_url` de chaque
cible), à partir de l'arborescence décrite dans ADR-0003. L'application y écrit :

- `public/` : générations signées, fichiers de paquets approuvés, clés publiques actives ;
- `private/htpasswd/<repo>.htpasswd` : un fichier par dépôt privé, régénéré à chaque changement de
  `repo_credential` ; mots de passe au format `crypt()` SHA-512 (`$6$`, accepté par nginx sur glibc,
  libxcrypt et musl) ; les secrets sont aléatoires (32 o) et affichés une seule fois à la création ;
- `private/public-repos/<repo>` : marqueur vide présent **seulement** si le dépôt est déclaré public
  (`repository.require_auth = 0`). Absence = authentification exigée (refus par défaut) ;
- `.lockmaster-target.json` : identifiant de la cible, numéro de génération par canal, date, utilisé pour
  détecter une dérive (cible modifiée ou restaurée hors de l'application).

Les en-têtes HTTP (types MIME explicites, `Cache-Control` : `no-cache` pour
`InRelease`/`Release`/`Packages`/`repomd.xml`/`APKINDEX.tar.gz`, `immutable` pour `by-hash/`,
paquets et `repodata/<hash>-*`), la lecture seule et l'authentification sont dans
`deploy/nginx/lockmaster-repo.conf`. `GET /api/v1/repos/:repo/client-setup` construit les instructions
à partir du `public_url` de la cible principale (la première déclarée), ou de celle que nomme `target`.

Après chaque bascule, puis toutes les `publish.verify_interval`, `serve` vérifie chaque cible : fichier
d'état comparé à la base, liens `dists/<suite>` vers la génération active, zone `private/` identique à
celle attendue, et `InRelease` servi par nginx (`public_url`, si `verify = true`) identique à celui
signé. Un écart de ce type fait mettre en file une resynchronisation. Un lien ou un fichier spécial que
l'application n'a pas créé est signalé (journal, audit `publish.target.drift`) mais jamais supprimé, de même
qu'une racine servie (`apt/`, `rpm/`...) remplacée par un lien ou un fichier ; les autres contrôles continuent.
Une cible sans `public/` ou `private/` (volume non monté) est déclarée indisponible et n'est pas resynchronisée :
l'arborescence serait recréée sous le point de montage. Pour la même raison, une publication ou une
resynchronisation vers une cible qui a déjà servi une génération échoue (`TARGET_ZONE_MISSING`) sans rien créer.
Une cible en échec est reprise par un job rejoué (30 s, doublé à chaque essai, au plus 15 min) sans
bloquer les autres cibles. Une génération relue en staging n'est renvoyée que si ses fichiers ont
l'empreinte enregistrée à sa construction, si ses signatures se vérifient et si moins des trois quarts de
sa validité sont écoulés. Si elle est altérée, absente, périmée ou refusée par une règle plus récente
qu'elle, le canal est republié ; un staging altéré est en plus audité (`publish.staging.invalid`). Un
staging intact dont la signature ne se vérifie pas (horloge reculée, certificat expiré) n'est pas une
falsification : rien n'est renvoyé ni republié, l'audit est
`publish.staging.unverifiable` et le job échoue (`PUBLISH_SIGNATURE_UNVERIFIABLE`) ; il est rejoué et
aboutit une fois la cause corrigée.

Au démarrage puis toutes les heures, `serve` contrôle aussi l'échéance des index (`Valid-Until` pour APT ; RPM
et APK n'en ont pas). Elle est lue dans les fichiers signés relus en staging, pas dans la configuration : un
changement de `valid_until_days` vaut pour les publications suivantes, sans laisser expirer les précédentes.
- À mi-validité, le canal est republié par un job `publish` ordinaire, même sans nouveau paquet. La demande est
  auditée (`publish.request`, raison `valid_until`, ou `expiry_unknown` si le staging est absent ou altéré).
  Les publications d'un même contrôle sont espacées de 30 s, au plus de la moitié du temps restant avant
  l'expiration, pour qu'un retrait ne les attende pas toutes ; un canal expiré n'attend pas. Une autre demande de
  publication du canal (envoi, retrait) avance celle qui attend.
- Une cible restée sur une ancienne génération à mi-validité, alors qu'une plus récente existe, est seulement
  resynchronisée (`publish.target.resync`).
- Une génération purgée (elle cite un paquet retiré) est remplacée sans attendre, raison `generation_purged` :
  c'est le recours si la publication demandée par le retrait a été abandonnée.
- Un canal jamais publié est ignoré, et rien n'est ajouté si un job du canal attend déjà.
- Aux trois quarts de la validité, un index encore servi est signalé à chaque contrôle par une erreur
  `publish.renewal.late` (`docs/08` §8). Si son échéance ne peut pas être lue, l'erreur est
  `publish.renewal.unknown`.

## 4. CLI `lockmaster`

Option globale : `--config <fichier>` (sinon `LOCKMASTER_CONFIG`, sinon `/etc/lockmaster/lockmaster.toml`).

```
lockmaster serve                         démarre le service (défaut de l'unité systemd et de l'image)
                                    ; sans clé maîtresse ou base initialisée, refuse de démarrer
                                    avec un message clair « exécuter lockmaster init » (code de sortie 78)
lockmaster init [--non-interactive] [--admin-password-file F] [--admin-username N]
                                    (root, socket du signataire activé avant, ADR-0018) initialise
                                    l'application : clé maîtresse, clé maîtresse du signataire (root:root 0400,
                                    transmise par LoadCredential), base, clé d'audit générée par le signataire
                                    (certificat de révocation affiché une fois), premier admin local du groupe
                                    admins-secours ; init échoue si le signataire est injoignable ; aucune clé
                                    de dépôt (générée à repo create) ; MFA de l'admin imposée à sa première
                                    connexion (M6, ADR-0010 §4 et §5). Admin nommé « admin » par défaut ;
                                    mot de passe lu dans F (contrôlé avant tout effet) ou saisi deux fois sur
                                    le terminal, demandé seulement si aucun admin de secours n'existe
lockmaster doctor                        diagnostic : config, permissions, clamd, grype, bases, clés, horloge, disque,
                                    séparation du signataire (socket 0660 lockmaster-sign, fichiers illisibles par lockmaster)
lockmaster healthcheck                   sonde pour le HEALTHCHECK conteneur (code retour)
lockmaster config check|show             valide / affiche la config effective sans secrets
lockmaster user add --name N [--display-name D] [--email E] [--password-file F]
                                    compte local sans aucun rôle (les rôles viennent des groupes) ; mot de passe
                                    lu dans F ou saisi deux fois sans écho, jamais en argument
lockmaster user passwd --name N [--password-file F] ; lockmaster user disable --name N
                                    sessions et jetons révoqués, demandes à 4 yeux closes ; le dernier admin local
                                    ne se désactive pas : passwd l'arrête (docs/02 §3.5). disable confirme aussi une
                                    désactivation faite depuis l'application
lockmaster user enable --name N          réactive un compte, même admin, avec les rôles de ses groupes
lockmaster user release --name N         atteste qu'aucun admin ne tient plus le compte qu'il a créé ou modifié
                                    (docs/02 §3.5) : à vérifier d'abord auprès du titulaire, audité
lockmaster user list ; lockmaster user mfa-reset
lockmaster token create --user U --name N --scopes P[:dépôt][,...] --expires D
                                    jeton d'API (au plus 366 j), valeur affichée une seule fois ; refusé
                                    pour un compte de secours (ADR-0010 §4)
lockmaster token list [--user U] ; lockmaster token revoke --id I   (révocation immédiate, auditée)
lockmaster repo create --name N --format deb|rpm|apk --distro D --arch A[,A...] [--codename C]
                     [--channels testing,stable] [--components main] [--origin-label O]
                     [--allowed-names motif[,motif...]] [--private] [--key-algorithm rsa4096|ed25519]
                                    clé du dépôt générée par le signataire avec son identité (SEC-05),
                                    clé publique et certificat de révocation affichés une seule fois (SEC-06) ;
                                    canaux dans l'ordre de promotion (le premier reçoit les uploads) ; Origin
                                    par défaut lockmaster-<nom>, celle d'une distribution est refusée
                                    (REPO_ORIGIN_RESERVED) ; dépôt public par défaut jusqu'à M6 ;
                                    --distro <nom>-<version numérique> d'une distribution couverte par
                                    l'analyse CVE pour le format (docs/04 §2.4), sinon refus
                                    REPO_DISTRO_UNSUPPORTED (debian-sid, alpine-edge, centos-stream-9, openSUSE)
lockmaster repo list ; lockmaster source add|list
lockmaster keys gen-master [--out F] | list | rotate | retire | export-public
                                    (rotate/retire : demandes au signataire via le socket, 4 yeux SEC-18)
lockmaster keys rotate-master --new F    rechiffre les secrets de l'application avec une nouvelle clé maîtresse
lockmaster audit verify [--anchor SEQ:HACHAGE] [--trusted-fingerprint E[,E...]]
                                    vérifie la chaîne d'audit et ses points de contrôle signés (SEC-21) ;
                                    code 0 si valide, 1 sinon ; avertissement explicite sans ancre exportée
                                    hors hôte ou sans empreintes de clés d'audit obtenues hors de la base
lockmaster audit export                  audit en JSONL sur la sortie standard (entrées puis points de contrôle)

Service de signature (exécuté sous le compte lockmaster-signer ; ADR-0009) :
lockmaster signer init                   base du signataire, clé maîtresse du signataire si absente et créable
                                    (idempotent ; dev et conteneurs). Paquets : inutile, signer serve fait la
                                    même initialisation au démarrage avec la clé transmise par systemd (ADR-0018)
lockmaster signer serve [--socket P | --socket-activation]
lockmaster signer keys list              clés (parties publiques seulement)
lockmaster signer log [--after N] [--limit N]
                                    journal de signatures : entrées de numéro supérieur à --after
                                    (0 par défaut), --limit entrées au plus (1 à 1000, 100 par défaut) ;
                                    chaîne vérifiée, code de sortie non nul si elle est rompue
Prévues, absentes à ce jour (jalon d'arrivée) :
lockmaster signer keys import --openpgp|--apk --repo R   M9 (SEC-27 : import suivi d'une rotation)
lockmaster signer keys emergency-rotate --repo R          M9 (SEC-06 : rotation d'urgence)
lockmaster signer rotate-master --new F                   M9 (SEC-16 : rotation de la clé maîtresse)

lockmaster publish --all | --repo R [--channel C] [--target T]
lockmaster targets list | check [T]       état des cibles ; check = vérification HTTP et détection de dérive
lockmaster targets keygen T | trust T     clé SSH dédiée à une cible rsync ; épinglage confirmé de la clé d'hôte
lockmaster backup --to F [--verify] ; lockmaster restore --from F
lockmaster feeds update | export --out F | import F --trusted-key K
lockmaster export --channel ... --out F ; lockmaster import-bundle F
```

`publish` ne publie pas lui-même : il met des jobs en file (publication du canal, ou resynchronisation
vers la seule cible `--target`), que `serve` exécute sous ses verrous ; un job déjà en attente n'est pas
doublé. `targets check` sort avec le code 1 si un écart est constaté ; il ne prend pas les verrous de
`serve`, donc un lien en cours de bascule peut y être signalé.

La CLI s'exécute sous l'utilisateur `lockmaster` (refuse root sauf `init`/`doctor`, et `init` corrige
les propriétaires). Les commandes qui écrivent passent par les mêmes services que l'API et
écrivent l'audit avec l'acteur `cli:<utilisateur système>`.

## 5. Exemple CI (GitHub Actions / GitLab)

```bash
curl --fail-with-body -sS -T "dist/app_1.2.3_amd64.deb" \
  -H "Authorization: Bearer $LOCKMASTER_TOKEN" \
  -H "X-Lockmaster-Expected-SHA256: $(sha256sum dist/app_1.2.3_amd64.deb | cut -d' ' -f1)" \
  "https://lockmaster.example.com/api/v1/repos/debian-bookworm/packages" | tee resp.json
id=$(jq -r .id resp.json)
curl --fail-with-body -sS -H "Authorization: Bearer $LOCKMASTER_TOKEN" \
  "https://lockmaster.example.com/api/v1/packages/$id?wait=300" | jq -e '.state == "approved"'
```

Exemples complets dans `examples/ci/` (GitHub Actions, GitLab CI, Jenkins) : jalon M8.
