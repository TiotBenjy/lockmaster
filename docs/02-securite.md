# 02 : Sécurité : modèle de menace, invariants, contrôles

Objectif : scan ClamAV bloquant, scan CVE avec politique, signature, RBAC et audit, sans aucun des
pièges recensés dans `docs/00-perimetre-et-pieges.md`.

## 1. Actifs à protéger

| Actif | Pourquoi c'est critique |
|---|---|
| Clés privées de signature (OpenPGP, RSA APK) | Qui les détient peut faire installer n'importe quoi en root sur toute la flotte |
| Intégrité des dépôts publiés | Idem : un paquet malveillant publié = compromission de la flotte |
| Décisions de sécurité et journal d'audit | Preuve de conformité ; doivent être inaltérables |
| Comptes admin / jetons CI | Permettent de publier ou de lever un blocage |
| Clé maîtresse | Déchiffre clés de signature et secrets |
| Disponibilité du service de dépôt | Les déploiements de la flotte en dépendent |

## 2. Attaquants et scénarios (STRIDE résumé)

| # | Scénario | Contrôles |
|---|---|---|
| A1 | Uploader authentifié (ou jeton CI volé) envoie un paquet piégé, ou usurpe un paquet de la distribution (`openssl 99.0`, `Obsoletes`, epoch...) pour exécuter du code root sur toute la flotte | Règles intégrées non désactivables (`docs/04` §3, SEC-02) : propriété des noms par dépôt, noms protégés, revue 4 yeux pour scripts mainteneur / nouveau nom / epoch / remplacement de paquets ; épinglage côté client ; ClamAV sur les flux **décompressés** (SEC-01) ; audit |
| A2 | Paquet forgé pour exploiter le parseur (zip bomb, en-têtes RPM incohérents, tar path traversal, XML/RFC822 injection dans les métadonnées) | Parsing borné en flux, aucun fichier extrait, validation stricte des champs (regex, longueurs, caractères de contrôle), sérialisation des métadonnées avec échappement, tests de propriétés |
| A3 | Miroir amont compromis ou MITM | Index amont accepté seulement si signature valide avec trousseau explicite ; hash de chaque paquet vérifié contre l'index signé ; TLS vérifié ; puis pipeline de scan complet comme un upload |
| A4 | Vol de session / CSRF / XSS sur l'UI admin | Cookie `__Host-`, `HttpOnly`, `SameSite=Strict` ; CSRF synchronisé ; TSX auto-échappé ; CSP sans `unsafe-*` ; pas de jeton en `localStorage` |
| A5 | Brute-force / credential stuffing | scrypt ; verrouillage par compte ; limite par IP ; MFA TOTP obligatoire pour admin/maintainer ; OIDC recommandé |
| A6 | Jeton CI volé | Jetons à portée minimale (`pkg:upload:<repo>`), expiration obligatoire (<= 1 an), stockés hachés, révocables, `last_used_at` visible, alerte sur usage depuis une nouvelle IP (option) |
| A7 | Escalade de privilèges entre dépôts | RBAC par dépôt ; chaque route déclare sa permission ; test d'énumération des routes ; tests d'autorisation négatifs systématiques |
| A8 | Initié qui approuve son propre paquet bloqué | Principe des 4 yeux imposé en base (trigger sur `decision`, CHECK sur `promotion_request`) pour les levées de blocage, décisions de revue et promotions vers un canal à approbation |
| A9 | Altération du journal d'audit ou de la base | Chaîne de hachage + triggers append-only + points de contrôle signés + export ; `lockmaster audit verify` |
| A10 | Lecture des données au repos (sauvegarde volée) | Clés et secrets chiffrés AES-256-GCM avec clé maîtresse **hors** du répertoire de données et hors des sauvegardes |
| A11 | SSRF via URL de source amont ou de webhook sortant (les `public_url` des cibles, déclarés par l'administrateur dans `lockmaster.toml`, sont explicitement exemptés de la liste d'IP interdites, car souvent en RFC1918) | URL validées (https par défaut, http autorisé seulement explicitement pour l'amont), résolution DNS vérifiée contre une liste d'IP interdites (loopback, link-local, métadonnées cloud 169.254.169.254, RFC1918 sauf autorisation explicite), pas de redirection vers un autre hôte, timeouts, taille max de réponse |
| A12 | Déni de service (uploads énormes, index amont géant, requêtes coûteuses) | Limites de taille, quotas par utilisateur/jeton, files de jobs bornées, pagination obligatoire, `connectionTimeout`/`requestTimeout`, `bodyLimit` |
| A13 | Compromission de la chaîne d'approvisionnement de Lockmaster lui-même | pnpm lockfile, scripts d'installation bloqués, `minimumReleaseAge`, peu de dépendances, binaires (Node, Grype) vérifiés par SHA-256, SBOM et signature des livrables, `pnpm audit` en CI |
| A14 | Exécution de commande via un champ de paquet passé à un processus | Aucune donnée de paquet dans des arguments de processus ; Grype reçoit un fichier SBOM écrit par Lockmaster (nom aléatoire dans `data/tmp`) |
| A15 | Compromission du serveur de dépôt (nginx exposé à la flotte) | Aucune clé privée, aucune base, aucun code Lockmaster sur cet hôte (ADR-0008) : l'attaquant ne peut pas produire de métadonnées ou de paquets acceptés par les clients **à condition que les clés publiques soient installées hors bande** (SEC-03 : jamais `gpgkey=https://...` ni téléchargement depuis `/keys/` en production). Il peut couper le service ou servir une ancienne génération (attaque par gel/rétrogradation) : limitée par `Valid-Until` (APT), détectée par la vérification HTTP périodique de l'application (hash attendu) et la détection de dérive (`.lockmaster-target.json`), contournable par un serveur qui présente les bons fichiers à l'application seulement : la supervision de fraîcheur côté flotte (SEC-05) est la vraie détection |
| A16 | Vol de la clé SSH de publication (cible `rsync`) | Clé dédiée par cible, forcée côté serveur par `command="rrsync /srv/lockmaster-repo",restrict` (pas de shell, pas de redirection, une seule racine) ; empreinte d'hôte épinglée. Sans clé de signature, l'attaquant ne peut pas publier de paquet accepté par les clients. **Mais** il peut écrire dans `private/` : poser un marqueur `public-repos/<repo>` ou remplacer un htpasswd, donc **exposer un dépôt privé**, et couper le service. Contre-mesures : `.lockmaster-target.json` contient le sha256 de chaque fichier de `private/` ; la vérification périodique (`publish.verify_interval`) relit `private/` par rsync (lecture) et compare ; tout écart -> alerte, republication de `private/` et notification ; rotation immédiate de la clé (`lockmaster targets keygen`) |
| A17 | Accès aux dépôts privés | Authentification exigée par défaut côté nginx (marqueur explicite pour un dépôt public, refus si fichier manquant) ; htpasswd hors racine web ; secrets aléatoires 32 o ; TLS obligatoire sur le serveur de dépôt |
| A18 | Usurpation de journaux de statistiques (syslog UDP) | Écoute désactivée par défaut, liée à une interface interne, sources autorisées par IP ; ne contient aucune donnée de décision : au pire, statistiques faussées |
| A19 | Base de vulnérabilités Grype falsifiée (proxy TLS d'entreprise, miroir ou hôte de distribution compromis) : une base qui ne cite plus une CVE laisse publier le paquet vulnérable, c'est un vecteur de publication | `grype db update` seule commande Grype avec réseau, adresse https épinglée, somme de l'archive vérifiée par Grype contre la liste des bases ; base refusée si plus vieille que `max_db_age` ou plus ancienne que la précédente (anti-retour, plancher gardé en base) ; bascule auditée (`feeds.refresh` cible `grype`) ; ni la liste ni l'archive ne sont signées par l'éditeur : seul TLS les protège (`docs/04` §6, SEC-15) |

## 3. Invariants (rappel de CONVENTIONS.md, avec détails)

### 3.1 Pipeline fail-closed
Machine à états unique `src/modules/pipeline/state.ts` ; transitions explicites et testées.
`approved` n'est atteignable que via `policy(allow|warn)` ou `human(allow)` après **tous**
les scans en `pass`. Un scanner indisponible/timeout -> `error` + job de reprise ; un paquet en
`error` n'est jamais publié. Le publieur ne lit que `channel_entry` dont le paquet est `approved`
(double vérification dans la requête de génération).

### 3.2 Parsing borné (`src/formats/common/limits.ts`)

| Limite | Défaut |
|---|---|
| Taille d'un paquet | `http.max_upload_bytes` (2 GiB) |
| Taille décompressée d'un membre de contrôle | 10 MiB |
| Ratio de décompression | <= 100:1 sur les membres décompressés, au-delà d'un plancher de 1 MiB toujours permis (une archive tar vide fait 10 Kio) ; xz et bzip2 : au plus 8 flux concaténés plus 1 par Kio lu (ADR-0015) |
| Entrées tar dans le contrôle | <= 1 000 |
| Champ texte de contrôle | <= 64 KiB, total <= 1 MiB |
| En-tête RPM | nindex <= 65 536, store <= 64 MiB |
| Fichiers listés (RPM) | <= 500 000 |
| Temps de parsing | 30 s (AbortSignal) |

Caractères refusés dans tout champ republié : octet nul, `\r`, caractères de contrôle C0/C1
(sauf `\n` + règles de continuation RFC 822 pour la description Debian), séquences UTF-8 invalides.
Les noms/versions/arch suivent des regex strictes par format avant tout usage.

### 3.3 Cryptographie

| Usage | Choix |
|---|---|
| Hash de mot de passe | scrypt N=2^17, r=8, p=1 (~128 MiB : passer `maxmem: 256 * 1024 * 1024` à `crypto.scrypt`, la valeur par défaut de 32 MiB lève une erreur), sel 16 o, 64 o de sortie, format `scrypt$N$r$p$sel$hash`, appel asynchrone ; limite de 4 calculs simultanés (file) contre l'épuisement mémoire ; re-hachage transparent si les paramètres changent |
| Jetons (session, API, reset) | 32 o `crypto.randomBytes`, base64url ; stockés en SHA-256 ; comparaison `timingSafeEqual` |
| Identifiants clients de dépôt | secret de 32 o `crypto.randomBytes`, stocké au format crypt `$6$` lu par nginx (htpasswd, invariant 6), jamais en clair |
| Chiffrement au repos | AES-256-GCM, nonce 12 o aléatoire, AAD contextuelle, clé maîtresse 32 o |
| Signature APT/RPM | OpenPGP RSA 4096 (défaut), Ed25519 en option pour APT seul |
| Signature APK | RSA 4096, PKCS#1 v1.5 SHA-256 |
| TOTP | RFC 6238, SHA-1, 6 chiffres, pas 30 s, fenêtre ±1, **anti-rejeu** (`totp_last_step`) ; secret 20 o chiffré ; 10 codes de récupération hachés |
| Audit | SHA-256 chaîné + points de contrôle signés OpenPGP |
| Webhooks sortants | HMAC-SHA256 `X-Lockmaster-Signature: t=<ts>,v1=<hex>` (anti-rejeu par horodatage) |

**Deux clés maîtresses** (ADR-0009) : celle de l'application (secrets tiers, TOTP, identifiants)
et celle du signataire (clés de signature), chacune lisible par un seul compte. La clé maîtresse de l'application vient d'un fichier (`security.master_key_file` : pour les
paquets, `root:root` 0400 transmise au service par `LoadCredential=`, chiffrable par
`LoadCredentialEncrypted=` (SEC-29, ADR-0012) ; secret de conteneur lisible par l'UID 10001) ; Lockmaster refuse de démarrer si elle manque,
est trop courte, est lisible par `others`, ou se trouve sous `data_dir`.
La clé maîtresse du signataire suit la même règle (ADR-0018) : paquets, `/etc/lockmaster-signer/master.key`
en `root:root` 0400 créée par `lockmaster init`, qui ne la lit jamais (d'une clé existante, il ne contrôle
que les métadonnées et refuse un lien, une clé dont root n'est pas propriétaire, lisible par un groupe ou
par `others`, de mauvaise taille, ou un dossier parent non sûr), transmise à `lockmaster-signer.service` par `LoadCredential=`
(chiffrable par `LoadCredentialEncrypted=`) ; secret de conteneur lisible par l'UID 10002.
Rotation : `lockmaster keys rotate-master --new <fichier>` rechiffre tout en une transaction.

### 3.4 Authentification et sessions
- Première installation : `lockmaster init` (CLI) crée l'admin **en local sur la machine** ; il n'existe
  **pas** d'assistant web de premier lancement exposé au réseau (piège A5 : fenêtre d'attaque entre
  l'installation et la création de l'admin). Variante conteneur : `lockmaster init` lancé
  via `docker exec`/`podman exec`, ou mot de passe initial lu depuis un secret fichier.
- Session (`src/modules/auth/sessions.ts`) : identifiant 32 o stocké en SHA-256, cookie
  `__Host-lockmaster_session` (Secure, HttpOnly, SameSite=Strict), rotation à la connexion et à l'élévation
  MFA, expiration d'inactivité (30 min) et absolue (12 h), révocation de toutes les sessions au changement de
  mot de passe ou de rôle et à la désactivation, liste des sessions actives visible par l'utilisateur. Compte,
  désactivation et rôles sont relus en base à chaque requête ; la dernière activité n'est écrite qu'une fois
  par minute. Le job `sessions.purge` supprime chaque jour les sessions expirées, déjà refusées à la lecture.
- Second facteur attendu (SEC-10) : la session n'a **aucune** permission et n'atteint que `/login/mfa` et
  `/logout`, seules URL qui peuvent déclarer `config.mfaPending`. Sont concernés les comptes dont la TOTP est
  active, ceux qui ont le rôle admin ou maintainer (global ou sur un dépôt) et les membres d'un groupe de
  secours. `security.mfa_required_roles` ajoute des rôles à cette liste et n'en retire aucun (ADR-0010 §5) :
  s'il omet admin ou maintainer, `serve` le journalise au démarrage (`auth.mfa_roles_incomplete`) et les y
  soumet quand même.
- Connexion locale (`src/modules/auth/local-login.ts`) : même réponse et même coût scrypt pour un compte
  inconnu, désactivé, verrouillé, d'annuaire ou un mauvais mot de passe ; le motif n'est que dans l'audit.
  L'identifiant saisi n'y est jamais écrit (il peut être un mot de passe tapé au mauvais endroit, ou un texte
  que l'audit refuserait) : l'entrée porte le compte visé ou, s'il est inconnu, une empreinte dont la clé
  change à chaque démarrage. File scrypt pleine : 503 aussitôt, sans compter d'échec (SEC-22).
- Verrouillage par compte : `login_max_failures` échecs le bloquent pendant `login_lockout`. Les essais reçus
  pendant ce temps ne le prolongent pas. Un mot de passe juste ne remet pas le compteur à zéro tant que le
  second facteur est attendu : sinon, qui connaît le mot de passe l'essaierait sans limite.
  Risque résiduel : un tiers qui connaît le nom d'un compte, de secours compris, peut le reverrouiller à
  chaque échéance. Chaque verrouillage est audité (`account.lock`) et journalisé, en erreur pour un compte
  local admin ou maintainer. Parade recommandée : deux comptes de secours nominatifs (ADR-0010 §4), aux noms
  peu prévisibles (ni `admin` ni `secours`). Bloquer l'accès de secours demande alors de connaître les deux.
- Limite de débit de `POST /login` : `login_rate_per_minute` par client (IPv4 ou /64 IPv6). Si l'application ne
  voit qu'une adresse pour tous (proxy absent de `http.trusted_proxies`, réseau de conteneurs), ce quota est
  commun : un seul client peut l'épuiser et empêcher les autres de se connecter.
- File scrypt (SEC-22) : 3 essais en cours ou en attente par client, avec le même regroupement d'adresses ;
  au-delà, 429 aussitôt. Un essai dont le client est parti quitte la file ; une fois commencé, son calcul va à son
  terme et son échec est compté. Risque résiduel : une douzaine de clients (IPv4 ou /64 IPv6) remplissent encore les
  36 places par défaut et font répondre 503 aux autres, le temps que la file se vide (quelques secondes) ;
  la limite par minute borne ce que chacun peut renouveler. Si tous partagent une adresse, les 3 places sont
  communes : un quatrième essai simultané est refusé, et un seul client peut les occuper. La file ne peut
  alors plus être remplie, mais la connexion reste facile à gêner tant que l'adresse réelle n'est pas transmise.
- Corps de `/login` et `/logout` : 20 Kio (les champs les plus longs admis, une fois encodés) et 100 champs au
  plus, vérifiés avant tout découpage, car l'analyse précède le contrôle du jeton CSRF.
- Reste à faire avec le second facteur (`/login/mfa`, M6) :
  - à sa validation, ouvrir une session neuve et supprimer la session en attente dans la même transaction ;
  - appeler alors `completeLogin`, seul à remettre le compteur d'échecs à zéro pour ces comptes ;
  - compter chaque code TOTP ou de récupération refusé dans le verrouillage du compte (`recordLoginFailure`) ;
  - limiter le débit de `/login/mfa`, par client et par session ;
  - donner à une session en attente une durée de vie bien plus courte que `session_max_lifetime` (quelques
    minutes) : aujourd'hui, elle a celle d'une session complète.
- Connexion d'un compte local admin ou maintainer : entrée d'audit `login.emergency` et journal
  `auth.emergency_login` distincts à chaque fois (ADR-0010 §4).
- Réinitialisation de mot de passe : jeton 1 h, usage unique, stocké haché, toutes sessions révoquées.
- OIDC : flux code + PKCE + `state` + `nonce`, vérification `iss`/`aud`/`exp`, découverte via HTTPS.

### 3.5 Autorisation

Permissions atomiques (`src/modules/auth/permissions.ts`) :
`repo:read`, `pkg:upload`, `pkg:delete`, `pkg:promote`, `review:decide`, `waiver:manage`,
`policy:manage`, `repo:manage`, `source:manage`, `import:run`, `key:manage`, `user:manage`,
`audit:read`, `settings:manage`, `system:read`.

| Rôle | Permissions (globales ou limitées au dépôt lié) |
|---|---|
| reader | `repo:read` |
| uploader | reader + `pkg:upload` |
| maintainer | uploader + `pkg:delete`, `pkg:promote`, `import:run`, `review:decide`*, `waiver:manage`* |
| auditor | `repo:read`, `audit:read`, `system:read`, globalement uniquement |
| admin | tout |

\* soumis au principe des 4 yeux.

- `system:read` = **lecture seule de tout l'état d'administration** : utilisateurs (sans secrets),
  sources amont, réglages (secrets masqués), politique, file de revue, promotions, jobs, santé.
  Toute route GET d'administration accepte sa permission d'écriture **ou** `system:read`.
- **Portée dépôt** : `pkg:*`, `review:decide`, `repo:read`, `repo:manage` portent sur le dépôt de
  la ressource ; `import:run` sur `upstream_source.target_repo_id` ; `waiver:manage` sur
  `waiver.repo_id` (un waiver global, `repo_id` NULL, exige le rôle global correspondant).
  Résolution unique dans `src/modules/auth/scope.ts`, testée.
- **Deux contrôles d'accès séparés** (`src/http/authorize.ts`) : sous `/api/v1`, `ApiAccess` ne lit que
  l'en-tête `Authorization` (Bearer) ; ailleurs, `WebAccess` ne reçoit que l'en-tête `Cookie`. Un contrôle
  absent refuse en 401 toute route non publique de sa famille.
- **Les rôles s'attribuent uniquement à des groupes** (ADR-0010) : groupes **locaux** (gérés dans
  l'application) et groupes **d'annuaire** (Active Directory en LDAPS, ou claims OIDC). Droits
  effectifs = union des rôles des groupes du compte. Un rôle limité à un dépôt ne peut pas dépasser
  `maintainer` ; `auditor` et `admin` sont uniquement globaux.
- **MFA selon le connecteur** (ADR-0010 §5) : TOTP de l'application pour les comptes locaux et
  LDAPS ; MFA de l'IdP pour les comptes OIDC si `amr`/`acr` et `auth_time` le prouvent, sinon repli
  sur le TOTP de l'application. Jamais d'élévation `admin`/`maintainer` sans second facteur.
- **Continuité si l'AD tombe** : les comptes locaux (dont le groupe de secours `admins-secours`, MFA
  obligatoire, connexion toujours alertée) se connectent normalement ; les comptes d'annuaire ne
  peuvent pas se connecter (aucun mot de passe AD n'est vérifié ni stocké localement) ; leurs jetons
  d'API restent valides avec les appartenances en cache tant que la dernière synchronisation date de
  moins de `auth.directory.max_staleness` (72 h). La désactivation locale prime toujours.
- Les permissions d'un jeton d'API sont l'**intersection** de ses portées et des droits de son
  propriétaire **au moment de l'usage** (rôles relus en base à chaque requête).
- **4 yeux**, imposés en base (`docs/05`) : une décision humaine `allow` sur un paquet ne peut pas
  être prise par son uploader (`decision.actor != package_version.uploaded_by`), et une promotion
  vers un canal à approbation ne peut pas être approuvée par son demandeur. Exception explicite :
  une instance mono-utilisateur peut activer `review.allow_self_approval` (réglage audité,
  désactivé par défaut, bannière permanente dans l'UI).

Administration des identités (`src/modules/auth/identity/`, service unique pour l'API, l'interface et la CLI) :
- **4 yeux sur les droits (SEC-18)**. Attendent l'approbation d'un autre admin : lier ou retirer `admin` ou
  `maintainer` (global ou sur un dépôt) ; ajouter ou retirer un membre d'un groupe qui porte l'un de ces rôles ou
  d'un groupe de secours ; supprimer un tel groupe ; réactiver un compte qui a l'un de ces rôles ou appartient à un
  groupe de secours. Tout autre changement s'applique tout de suite.
- La demande (`access_request`, `docs/05`) fixe son contenu et une **empreinte de l'état visé** : groupe, rôles du
  groupe, membres touchés, et pour chaque compte son nom, son adresse, son mot de passe, son second facteur et sa
  désactivation. Un écart à l'approbation la clôt (`stale`) sans rien appliquer. Elle expire au bout de 7 jours. Les
  membres d'un groupe d'annuaire n'entrent pas dans l'empreinte : l'annuaire les change à chaque synchronisation.
- Pour une élévation, l'approbateur lit **tous** les bénéficiaires, avec leur adresse, leur date de création, leur
  créateur, leurs contrôleurs et leur second facteur. Au-delà de 200 comptes, elle est refusée
  (`ACCESS_TOO_MANY_MEMBERS`) : à répartir en plusieurs groupes. Un retrait de rôle ou une suppression de groupe n'a
  pas de plafond : la demande donne le nombre exact (`memberCount`) et signale une liste coupée (`membersTruncated`) ;
  l'empreinte couvre tous les membres, montrés ou non.
- L'approbateur agit depuis une **session relue dans la transaction** (ouverte, second facteur validé, compte actif,
  rôle admin), n'est pas le demandeur, et n'a été ni créé ni élevé depuis moins de 24 heures. Le demandeur doit être
  encore admin.
- **Demandeur écarté** : un nouveau mot de passe, une désactivation ou la perte du rôle admin clôt ses demandes en
  attente, dans la même transaction.
- **Administrateur unique** : la demande s'applique d'elle-même après 24 heures, sauf si un second admin est apparu
  entre-temps (elle est alors close, à refaire). Un admin désactivé **depuis l'application** compte encore : sinon,
  désactiver l'autre suffirait à se passer de lui. Seule la CLI l'en retire, en le désactivant ou en confirmant sa
  désactivation (`lockmaster user disable`, colonne `account.disabled_by_host`). Une demande ouverte quand un autre admin existait ne s'applique
  jamais seule. L'état s'interroge (`soleAdministrator`) et le journal le rappelle au démarrage puis chaque jour.
- **Prise de contrôle d'un compte** : l'administration ne change ni le mot de passe ni l'adresse d'un compte admin,
  maintainer ou de secours (`ACCOUNT_PRIVILEGED`) ; seule la CLI, sur l'hôte, pose ce mot de passe. Toute autre voie
  qui rend un compte utilisable (réinitialisation, second facteur) doit suivre la même règle.
- **Compte tenu par un admin** (`account_controller`, `docs/05`) : un admin qui crée un compte, en pose le mot de passe
  ou en change l'adresse peut l'ouvrir à la place de son titulaire. Chacun de ces gestes ajoute une ligne que rien ne
  modifie ni n'efface. Elle a deux effets, qui ne cessent pas en même temps :
  - **Élévation refusée** (`ACCOUNT_PASSWORD_KNOWN`, comptes nommés) vers `admin`, `maintainer` ou le secours, à la
    demande et à l'application, y compris pour un groupe qui contient ce compte et pour une réactivation. Elle redevient
    possible quand le titulaire change son mot de passe depuis une session, mot de passe courant vérifié, ou quand
    l'hôte le pose (`lockmaster user passwd`). Un lien de réinitialisation ne suffit pas : il part vers une adresse
    qu'un admin a pu choisir.
  - **Décision interdite à cet admin** : il n'approuve pas l'élévation du compte (`ACCESS_APPROVER_CONTROLLER`), et
    `mayDecideFor` l'écarte de ses dépôts. Le titulaire n'y change rien ; seul l'hôte lève ce contrôle.
- **Levée par l'hôte** : `lockmaster user release --name N` ajoute une ligne `lifted`, auditée (`account.release`), qui
  annule l'effet de toutes les lignes d'avant. À lancer après avoir vérifié auprès de la personne que le mot de passe et
  l'adresse sont les siens ; la commande rappelle l'adresse. Un contrôle repris ensuite compte de nouveau. L'hôte est de
  confiance : qui le tient lit et écrit déjà la base. Un compte créé par `lockmaster init` ou `lockmaster user add` n'a
  donc aucun contrôleur.
- **Mot de passe choisi par le titulaire** : tout code qui l'enregistre passe par `setHolderPassword`
  (`src/modules/auth/holder-password.ts`), avec la preuve donnée (`current_password` ou `reset_link`) ; il clôt aussi
  les demandes du compte.
- **Risque résiduel** : l'admin qui connaît le mot de passe peut se connecter au compte et le changer « en titulaire » ;
  rien dans l'application ne distingue les deux. Il lui faut encore l'accord d'un admin qui n'est pas contrôleur, à qui
  la demande montre les contrôleurs, et qui doit interroger la personne hors de l'application. S'il l'obtient, il
  dispose d'une seconde identité d'admin, et l'adresse qu'il a choisie reçoit toujours les liens de réinitialisation.
  Sans second admin, seuls restent le délai de 24 heures et le journal. Avec deux admins, si l'un et l'autre sont
  contrôleurs d'un compte, seul l'hôte débloque son élévation.
- **Parade prévue** (à faire avec l'inscription au second facteur, M6) : à l'application d'une élévation vers `admin`,
  `maintainer` ou le secours, le second facteur, les codes de récupération, l'inscription et les réinitialisations en
  cours sont effacés, et le nouveau lien d'inscription n'est jamais remis à un contrôleur du compte, même avec l'accord
  d'un autre admin. Point d'accroche unique : `resetElevatedAccount` (`src/modules/auth/identity/role-effects.ts`), qui
  révoque aujourd'hui les jetons d'API.
- **Désactivation** : immédiate, sans 4 yeux, pour réagir à un compte compromis ; depuis une session si le compte est
  privilégié. Elle est auditée et journalisée (`warn`). Conséquence : si l'un des deux admins désactive l'autre, plus
  aucune demande n'aboutit tant que l'hôte n'a pas tranché (`user disable` pour confirmer, `user enable` pour annuler).
- **Admin compromis, recours de l'hôte** : `lockmaster user passwd` ferme ses sessions, révoque ses jetons et clôt ses
  demandes, même pour le dernier admin, que `user disable` refuse. S'il avait écarté l'autre admin,
  `lockmaster user enable` rend la main à celui-ci, puis `user disable` retire le compte compromis. Avant de lui rendre
  son accès, vérifier aussi son adresse et son second facteur.
- **Dernier administrateur** : aucun changement ne retire le dernier admin **local** actif (`LAST_ADMIN`) ; un admin
  d'annuaire ne compte pas, il ne se connecte pas si l'annuaire est en panne. Un groupe de secours garde son rôle
  `admin`, son nom et son existence, n'admet que des comptes locaux, et n'est créé que par `lockmaster init`.
- **Révocation** : un changement de rôle effectif révoque les sessions du compte, dans la même transaction ; un droit
  gagné date `elevated_at`. Désactivation et nouveau mot de passe révoquent sessions et jetons d'API ; gagner `admin`,
  `maintainer` ou l'entrée dans un groupe de secours révoque aussi les jetons, dont les portées vaudraient plus.
- **Session ou jeton** : un jeton `user:manage` lit, désactive un compte non privilégié et révoque un jeton. Toute
  autre écriture exige une session d'admin (`SESSION_REQUIRED`) : comptes, profils, groupes, membres, rôles,
  réactivation, mots de passe, demandes. Un jeton volé ne se fabrique donc pas un accès qui lui survivrait.
- **Autorisation relue** : chaque écriture relit au début de sa transaction la session ou le jeton, le compte et
  `user:manage`. Le contrôle fait à la réception des en-têtes ne suffit pas : un corps lent ou un calcul scrypt laisse
  le temps d'être désactivé.
- **Noms de groupe** : NFKC, espaces rognés, une seule écriture par nom (pas de lettre cyrillique dans un nom latin) ;
  le nom du groupe de secours est réservé, casse et séparateurs ignorés ; aucun caractère sans dessin
  (`Default_Ignorable_Code_Point`), pas plus que dans un nom affiché. Les noms de compte n'admettent que l'ASCII.
  Risque résiduel : deux noms écrits chacun dans un seul alphabet peuvent encore se ressembler.
- **Jetons sans second facteur (risque accepté)** : un compte que ses rôles ne soumettent pas à la MFA crée ses jetons
  avec son seul mot de passe. Celui d'un `auditor` lit tout l'état d'administration : ajouter `auditor` à
  `security.mfa_required_roles` est recommandé.
- **Décisions de revue (limite actuelle)** : `mayDecideFor` (`src/modules/auth/decision-independence.ts`) refuse un
  décideur créé ou élevé depuis moins de 24 heures, l'auteur du dépôt, et tout contrôleur de son compte non levé par
  l'hôte. **La revue des paquets ne l'appelle pas encore** : un admin qui pose le mot de passe d'un uploader peut
  aujourd'hui déposer sous ce nom puis approuver sous le sien. Une fois câblé, une équipe dont un seul admin a créé tous
  les comptes aura besoin d'un second décideur, de comptes créés par la CLI, ou de `lockmaster user release`.

### 3.6 HTTP
- `@fastify/helmet` : CSP (ADR-0004), `Strict-Transport-Security` (si TLS), `X-Content-Type-Options`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`. helmet n'émet pas `Permissions-Policy` : l'ajouter
  dans un hook `onSend` (`camera=(), microphone=(), geolocation=(), payment=(), usb=()`).
- CSRF (`src/http/csrf.ts`) : contrôle global de toute écriture hors `/api/v1`, connexion comprise, qu'une
  route ne peut ni oublier ni désactiver. Une requête d'un autre site est refusée (`Sec-Fetch-Site`, sinon
  `Origin`), puis le jeton, champ `_csrf` ou en-tête `X-CSRF-Token`, est comparé en temps constant à celui de
  la session ou, avant la connexion, à celui du cookie `__Host-lockmaster_login`. `Origin: null` n'est pas un
  refus : `Referrer-Policy: no-referrer` le fait envoyer par nos propres formulaires.
- CORS désactivé. `trustProxy` seulement pour `http.trusted_proxies`.
- Clients lents : en-têtes reçus en 30 s au plus (contrôle à la seconde), corps en 15 s au plus à partir de la fin des en-têtes
  (`src/http/body-deadline.ts`). Ce délai est absolu (un octet de temps en temps ne le repousse pas) et vaut
  aussi pour une route inconnue et pour les refus que Node rend sans passer par le routeur (`Expect` inconnu, trop
  de requêtes sur une connexion) ; au-delà, 408 si aucune réponse n'est partie, et connexion fermée. Seule une
  route qui déclare `longBody: true` (écriture sous permission) le lève, une fois l'appelant autorisé :
  `http.request_timeout` (15 min) la borne alors. Le délai court reprend à la fin de la réponse si le corps
  n'est pas entièrement reçu (envoi refusé sans être lu).
- Connexions TCP simultanées : 1024 au total, 128 par client (`src/http/connection-limit.ts`). Un client est
  une adresse IPv4 (sous forme mappée en IPv6 ou non) ou un /64 IPv6, qu'un seul poste peut parcourir en entier.
  Les adresses de `http.trusted_proxies` sont exemptées : leurs connexions portent le trafic de tous les
  clients, et la limite par client revient alors au proxy (`docs/08` §4). Limites fixes, sans réglage.
  Risque résiduel : la limite gêne un client isolé, pas un attaquant réparti. Huit adresses IPv4 suffisent à
  occuper les 1024 connexions, et un /56 IPv6, attribution courante d'un seul abonné, donne 256 préfixes /64.
- L'application ne sert aucun fichier de dépôt ; `/api/v1/packages/:id/download` (administration)
  répond avec `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `nosniff`.
- Erreurs : `{ "error": { "code": "...", "message": "...", "requestId": "..." } }`, jamais de pile.
- `/metrics` protégé (jeton ou écoute locale), `/healthz` minimal sans détail interne,
  `/readyz` détaillé seulement pour `system:read`.
- OpenAPI/Swagger exposé seulement aux utilisateurs authentifiés.

### 3.7 Exécution
- Utilisateur dédié non-root, `umask 027`, fichiers de données 0640/0750.
- systemd durci et conteneur `read_only`, `cap_drop: ALL` (ADR-0007).
- Sous-processus autorisés : `grype`, `rsync` et `ssh` (lancé par rsync), tous par chemin absolu
  configuré, environnement reconstruit, `stdout` limité à 64 MiB (128 MiB pour
  `grype`, `docs/04` §2.4), `stderr` limité et journalisé tronqué.
- Aucune fonctionnalité ne requiert le socket Docker, sudo, ou un accès à la flotte. Le seul usage
  de SSH est la publication sortante vers une cible `rsync` (deuxième sous-processus autorisé :
  `rsync`, chemin absolu, arguments fixes, `-e "/usr/bin/ssh -F /dev/null -i <clé> -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<fichier épinglé> -o BatchMode=yes"`, aucun nom
  fourni par un utilisateur ; chemins de `rsync`/`ssh` configurables, vérifiés par `lockmaster doctor`).

### 3.7 bis Service de signature (`lockmaster-signer`, ADR-0009)
- Compte Linux distinct, aucun réseau (`PrivateNetwork=yes` / `Network=none`), socket Unix 0660
  groupe `lockmaster-sign` (seul le compte de l'application en est membre), base et clé maîtresse
  lisibles par lui seul. Vérifié : un autre compte ne peut pas se connecter au socket ; le compte de
  l'application ne peut ni lire ni lister les fichiers du signataire, ni remplacer son socket.
- Paquets : la clé maîtresse du signataire (`root:root` 0400) n'est lisible ni par le compte de
  l'application ni par `lockmaster-signer` hors de son unité ; systemd la transmet au service
  (`LoadCredential=`) ; `signer serve` s'initialise lui-même au démarrage (base créée ou migrée après
  lecture de la clé, ADR-0018) : l'application ne lance aucun processus du signataire (invariant 3).
- Contrôles avant signature par type de demande (identité liée à la clé, dates, structure), limite de
  débit par clé, journal de signatures chaîné propre au signataire et exporté par l'hôte.
- Ce qui reste possible à un attaquant maître de l'application : obtenir des signatures **conformes**
  (métadonnées de son dépôt, noms autorisés) tant qu'il est présent : chacune journalisée hors de sa
  portée. Ce qui ne l'est plus : copier une clé et signer ailleurs, plus tard, sans trace.
- Exposition systemd mesurée (`systemd-analyze security --offline`) : `lockmaster-signer.service` 0,3 (SAFE),
  `lockmaster.service` 1,4 (OK).

### 3.8 Serveur de dépôt (nginx)
- Configuration de référence `deploy/nginx/lockmaster-repo.conf` : lecture seule (GET/HEAD), pas
  d'`autoindex`, `server_tokens off`, types MIME explicites, `nosniff`, HSTS, fichiers cachés
  refusés, `disable_symlinks if_not_owner from=$document_root`, tout chemin hors `/keys`, `/apt`,
  `/rpm`, `/apk`, `/snapshots` -> 404.
- Authentification par dépôt refusée par défaut (voir A17). Testé sur nginx 1.24 : dépôt privé
  sans identifiants ou avec mauvais mot de passe -> 401, fichier htpasswd absent -> 403, `$6$` accepté.
- Liens symboliques : `disable_symlinks if_not_owner` refuse un lien vers un fichier d'un autre
  propriétaire (ex. root), mais **pas** vers un fichier du compte publieur hors de la racine.
  Barrières : (1) nginx n'a de droits de lecture que via le groupe `lockmaster-repo`, `/var/lib/lockmaster`,
  `/etc/lockmaster` et le home de `lockmaster-sync` ne doivent jamais être lisibles par ce groupe ni par
  « others » (vérifié par `lockmaster doctor` et le `postinstall` de `lockmaster-repo`) ; (2) l'application ne
  crée que des liens **relatifs** dont la cible résolue reste sous la racine de la cible (test) ;
  (3) `lockmaster targets check` parcourt la cible et signale tout lien ou fichier inattendu (dérive).
- **Risque accepté (décision du porteur, 2026-12-28) : lien de `public/` vers `private/`.** `public/` et
  `private/` ont le même propriétaire (le compte qui publie), donc `disable_symlinks if_not_owner`
  laisserait nginx suivre un lien de `public/` vers un fichier de `private/` et le servir.
  - Pourquoi l'impact est négligeable : `private/` ne contient que des marqueurs vides
    (`public-repos/<repo>`) et des htpasswd. Ces htpasswd ne stockent que les empreintes `$6$` de
    secrets aléatoires de 32 octets (invariant 6), impossibles à retrouver par force brute.
  - Pourquoi la vraisemblance est faible : seul le compte qui publie peut créer ce lien. L'application
    ne crée que des liens relatifs calculés par elle, jamais vers `private/`. Un compte `lockmaster`
    compromis peut de toute façon écrire n'importe quoi dans `public/`, y compris une copie des
    htpasswd que l'application génère : le lien ne lui apporte rien de plus.
  - Parades écartées :
    - séparer les propriétaires (écrire `private/` sous `lockmaster-sync` par un rsync local) :
      coûteux, et inopérant pour une cible distante, où un seul compte rsync écrit les deux zones ;
    - `disable_symlinks on` partout sauf sous `dists/` : complique la configuration qui porte
      l'authentification, et laisse un trou sur `dists/<nom>`.
  - Détection : la vérification des cibles (après chaque bascule, périodique, `targets check`)
    signale et audite tout lien inattendu (`unexpected-entry`, `publish.target.drift`) ; il devient une
    notification en M8.
  - À revoir si `private/` doit un jour contenir autre chose que des marqueurs vides et des empreintes
    de secrets aléatoires.
- Système de fichiers : `public/` et `private/` appartiennent à l'utilisateur qui publie
  (`lockmaster` en cible locale, `lockmaster-sync` en rsync), groupe `lockmaster-repo` dont nginx est membre,
  fichiers 0640 / répertoires 0750 ; nginx n'a aucun droit d'écriture. Conteneur `repo` : volume
  monté en lecture seule, image nginx non-root, `read_only`, `cap_drop: ALL`.
- RHEL/Fedora : contexte SELinux `httpd_sys_content_t` sur `/srv/lockmaster-repo` (posé par le paquet
  `lockmaster-repo`), aucun booléen SELinux à relâcher.
- Le serveur de dépôt n'a besoin d'aucun flux sortant (sauf syslog facultatif vers l'application).

## 4. Journalisation et détection

Événements de sécurité journalisés (audit + log) : connexions réussies/échouées, verrouillages,
MFA activée/désactivée, création/révocation de jetons, changements de rôle, décisions humaines,
waivers, changements de politique, rotation de clés, publication/rollback, échec de vérification
de signature amont, détection malware. Notifications configurables sur : malware détecté,
paquet bloqué, KEV nouvellement associé à un paquet publié, échec de job planifié, clé proche
de l'expiration, base CVE obsolète (> 48 h), ClamAV obsolète (> 48 h).

## 5. Analyse globale

L'analyse de sécurité globale (`docs/11-analyse-securite.md`) complète ce document : ses exigences
SEC-01 à SEC-30 sont normatives.

## 6. Revue de sécurité continue

- Relecture de sécurité indépendante de chaque changement sensible (zones : CONVENTIONS.md §Méthode).
- CI : `pnpm audit --prod`, Biome (règles de sécurité), test « toutes les routes ont une
  permission », test « pas de `child_process.exec` / `eval` / `dangerouslySetInnerHTML` »,
  tests de propriétés des parseurs, scan de l'image (Grype sur l'image Lockmaster elle-même), SBOM.
- Avant chaque version : revue de sécurité de tout le code + checklist `docs/10-tests.md` §Sécurité.
