# 09 : Feuille de route (jalons ordonnés)

Règles :
- Un jalon = une branche, livrable seul, avec tests. Ne pas commencer M(n+1) avant que
  **tous** les critères de M(n) soient cochés.
- Chaque jalon se termine par `pnpm check && pnpm test` verts (+ `pnpm test:e2e` à partir de M3),
  une revue de sécurité, et la mise à jour de cette page (cases cochées).
- Si un critère est irréaliste, l'écrire ici avec la raison et ouvrir un ADR ; ne jamais
  le cocher sans le faire.

Distributions supportées (décision du porteur, 2026-10-25) : **Debian 12 et 13**, **Rocky Linux 9
et 10** (et RHEL/AlmaLinux 9 et 10, binairement compatibles), pour l'application, le paquet du
serveur de dépôt et les clients testés en e2e ; Alpine 3.20+ côté clients APK. Les autres
distributions (Ubuntu, Fedora) fonctionnent probablement mais ne sont ni testées ni supportées.

---

## M0 : Squelette, outillage, livraison vide

Exigences `docs/11` : SEC-14 (réseaux compose, clamd par socket), SEC-24 (better-sqlite3 compilé depuis les sources, clés Node commitées, règles CI), SEC-29 (systemd, `redact` des journaux), SEC-19 (CODEOWNERS, CI refuse `.skip`/`.only`).

But : un `lockmaster serve` qui répond, empaqueté dans les trois formats dès le premier jour, et le
serveur de dépôt (paquet `lockmaster-repo` + service nginx `repo`) installable à vide.

- [x] `package.json` (pnpm 12, ADR-0014, `"type": "module"`, `engines.node: ">=24"`, `"license": "MIT"`), `pnpm-workspace.yaml`
      avec `allowBuilds` (better-sqlite3, esbuild) et `minimumReleaseAge`
- [x] `tsconfig.json` strict (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`,
      `jsx: react-jsx`, `jsxImportSource: preact`), `biome.json`, `vitest.config.ts`
- [x] `src/config/` : `--config` > `LOCKMASTER_CONFIG` > `/etc/lockmaster/lockmaster.toml` ; smol-toml + schéma zod
      (= `deploy/lockmaster.example.toml`), surcharge `LOCKMASTER__SECTION__CLE`, durées/adresses, clés inconnues
      = erreur, lecture `*_file` avec refus si lisible par others ; `pnpm dev:init` ; tests
- [x] `src/main.ts`, `src/app.ts` (objet `Deps`), `src/http/server.ts` (Fastify, helmet + CSP +
      Permissions-Policy, request-id, erreurs sans fuite, `/healthz`, `/readyz`), CLI minimale
      (`serve`, `init` minimal : clé maîtresse + base vide, `config check`, `healthcheck`)
- [x] `scripts/check-licenses.mjs` en CI : licences de l'arbre de production conformes à CONVENTIONS.md
      §Licence ; licences tierces copiées dans les paquets (`/usr/share/doc/<paquet>/`) et l'image
- [x] Hook `onRoute` : toute route doit déclarer `perm` ou `public` ; test
- [x] Robustesse du processus (`docs/01` §4) : arrêt sur exception non gérée, arrêt propre sur
      `SIGTERM`, surveillance de la boucle d'événements, limites HTTP ; tests
- [x] `.dependency-cruiser.cjs` (règles de couches de `docs/01` §6 : `domain`/`formats` sans
      infrastructure, `http`/`web` sans accès base, application sans `src/signer/`, `web/client` isolé)
      exécuté par `pnpm check` et en CI ; `src/app.ts` construit l'objet `Deps` (injection, aucun
      singleton mutable)
- [x] Squelette `test/contracts/` (une fonction de suite par interface) et `test/fakes/` ; la CI refuse
      une implémentation d'interface sans appel à sa suite de conformité
- [x] Tests de garde : grep CI interdisant `child_process.exec(`, `eval(`, `new Function`,
      `dangerouslySetInnerHTML`, `NODE_TLS_REJECT_UNAUTHORIZED` dans `src/`, `x-html`, `hx-on`,
      `style=` et `import 'alpinejs'` dans `src/web/`, ainsi que les caractères typographiques
      interdits par CONVENTIONS.md §Style d'écriture dans les fichiers du projet
- [x] Tous les scripts pnpm de `CONVENTIONS.md` §Commandes existent (même vides pour `test:e2e`/`test:fuzz`)
- [x] `pnpm build` (esbuild -> `dist/lockmaster.mjs`, better-sqlite3 en external copié), `packaging/versions.env`, `packaging/nfpm.yaml` (.deb + .rpm, Node 24
      embarqué et vérifié par SHA-256, unité systemd durcie, utilisateur `lockmaster`, conffile)
- [x] `packaging/Containerfile` multi-étapes, non-root, compatible `docker build` et `podman build` ;
      dossiers `/run/lockmaster-sign`, `/var/lib/lockmaster-signer`, `/var/lib/lockmaster` avec les propriétaires d'ADR-0007
- [x] Unités `packaging/systemd/` (`lockmaster.service`, `lockmaster-signer.socket`, `lockmaster-signer.service`),
      `packaging/sysusers/lockmaster.conf`, `packaging/tmpfiles/lockmaster.conf` installées par les paquets ;
      `systemd-analyze verify` et `systemd-analyze security` (signataire <= 1,0, application <= 2,0) en CI
- [x] Quadlets `deploy/quadlet/` (deux comptes) validés par `quadlet -dryrun` en CI ; `deploy/compose.yaml`
      validé par `compose config`
- [x] `packaging/nfpm-repo.yaml` : paquet `lockmaster-repo` (config nginx de référence, `/srv/lockmaster-repo`,
      groupe `lockmaster-repo`, utilisateur `lockmaster-sync` + rrsync, SELinux) ; test `nginx -t` après installation
- [x] `deploy/nginx/lockmaster-repo.container.conf` régénéré par `packaging/gen-nginx-container-conf.sh`
      (la CI échoue si le fichier commité diffère) ; `deploy/gen-test-cert.sh` (certificat auto-signé
      pour le service `repo` en test et en dev)
- [x] Sécurité du dépôt GitHub : workflows CodeQL (`javascript-typescript`) et `dependency-review` sur
      les PR, actions épinglées par SHA, `permissions:` minimales ; réglages à activer et documentés
      dans `docs/guide/` : signalement privé de vulnérabilités, analyse des secrets avec protection à
      l'envoi, Dependabot (`.github/dependabot.yml`), branche principale protégée avec revue des
      `CODEOWNERS` (propriétaire : TiotBenjy) ; image publiée sur `ghcr.io/tiotbenjy/lockmaster`
- [x] `deploy/compose.yaml` (signer + lockmaster + clamav + repo), `deploy/quadlet/` ; CI GitHub Actions : check, test, build, package,
      image, test d'installation du .deb (Debian 12 et 13) et du .rpm (Rocky 9 et 10) qui vérifie `/healthz`

État au 2026-10-26 : la CI est verte (constat du porteur), avec les mêmes scripts qu'en local :
gardes, contrats, licences, `pnpm audit`, tests et fuzzing ; `test/deliverables/packages.sh` et
`repo-package.sh` sur Debian 12, Debian 13, Rocky 9 et Rocky 10 (dont `systemd-analyze verify` et
`security` : 0,3 pour le signataire, 1,4 pour l'application) ; `test/deliverables/image.sh` avec
Podman rootless et Docker ; `quadlet -dryrun`, `compose config`, régénération de la configuration
nginx. Le critère de sortie ci-dessous passe en CI, avec une réserve.

Reste ouvert avant de clore M0 :
- **Sécurité du dépôt GitHub** (case ci-dessus) : fermé le 2026-10-29. Le porteur a rendu le dépôt
  public et activé les réglages de `docs/guide/securite-github.md` ; `release.yml` a publié
  `ghcr.io/tiotbenjy/lockmaster:0.1.0` depuis le tag `v0.1.0`, image publique (liste des tags lue
  sans authentification : `0.1.0`, `0`).
- **Contexte SELinux sur Rocky** (critère de sortie) : la règle `httpd_sys_content_t` est enregistrée
  par le paquet (`semanage fcontext`, vérifié en CI), mais son application aux fichiers ne se vérifie
  pas dans un conteneur, où SELinux est désactivé. À constater sur un hôte Rocky réel, sinon à
  déclarer irréalisable en CI par un ADR.
- Les quadlets ne sont validés que par `quadlet -dryrun` (ce que demande le critère) ; leur démarrage
  réel sous deux comptes n'a pas été essayé.

**Dérogation (décision du porteur, 2026-10-26)** : M1 commence avant la clôture de M0, par exception
à la règle « ne pas commencer M(n+1) avant que tous les critères de M(n) soient cochés ». Motif : les
deux points ouverts (réglages du dépôt GitHub et première image sur ghcr.io ; contexte SELinux
constaté sur un hôte Rocky réel) relèvent de l'exploitation et ne touchent pas le code des parseurs
de M1. Ils restent à fermer avant de commencer M2 ; la case et le critère de sortie restent décochés
d'ici là.

**Seconde dérogation (décision du porteur, 2026-10-26)** : faute d'hôte Rocky disponible pour le
développement, le constat du contexte SELinux sur un hôte réel est reporté ; il ne bloque pas M2 et
sera fait au plus tard avant la version 1.0 (M10). Le critère de sortie reste décoché d'ici là. Seuls
les réglages du dépôt GitHub et la première image sur ghcr.io restent à fermer avant M2.

État au 2026-10-29 : réglages GitHub et image `0.1.0` faits, toutes les cases de M0 sont cochées et
M2 commence. Seul le critère de sortie reste décoché, pour le constat SELinux reporté en M10.

Critère de sortie, en CI, pour chacun des trois livrables :
- `.deb` (Debian 12 et 13) et `.rpm` (Rocky 9 et 10) dans un conteneur avec systemd : installation, puis
  `lockmaster init --non-interactive --admin-password-file <f>`, `systemctl start lockmaster`,
  `curl -f localhost:8080/healthz` ; et vérification que `lockmaster serve` **sans** `init` sort avec
  le code 78 et le message « exécuter lockmaster init ».
- Image sous Podman rootless **et** Docker : `lockmaster keys gen-master` via
  `run --rm --entrypoint ...` (ou génération sur l'hôte), puis
  `compose run --rm lockmaster init --non-interactive`, puis `compose up -d` et `/healthz` OK ;
  le service `repo` démarre en lecture seule et répond 404 sur `/` (config nginx chargée).
- Paquet `lockmaster-repo` installé sur Debian 12, Debian 13, Rocky 9 et Rocky 10 : `nginx -t` OK, répertoires et groupes
  créés, contexte SELinux posé sur Rocky.
- Séparation du signataire prouvée sur chaque livrable : sous le compte (ou dans le conteneur) de
  l'application, lire ou lister les fichiers du signataire échoue, un autre compte ne peut pas se
  connecter au socket, et le conteneur `signer` n'a aucune interface réseau.

## M1 : Parseurs et comparaison de versions (purs, sans I/O)

Exigences `docs/11` : SEC-22 (mémoire des décompresseurs : fenêtre zstd, limite xz), SEC-01 (décompression en flux de control/data tar, payload cpio, membres apk, réutilisée par le scan).

- [x] `formats/common` : lecteur ar, lecteur tar maison, gzip/zstd (`node:zlib`), décodeurs xz
      (portage d'xz-embedded) et bzip2 maison (ADR-0015), `limits.ts` avec compteur de ratio
- [x] `formats/deb` : parse `.deb` -> `ParsedPackage` ; parseur/sérialiseur RFC 822 Debian ;
      `compareDebVersion` + vecteurs dpkg
- [x] `formats/rpm` : lead, signature header, header ; tags nécessaires ; `headerRange` ;
      `rpmvercmp` + vecteurs rpm
- [x] `formats/apk` : découpe des membres gzip, `.PKGINFO`, vérification `datahash`, `C:` ;
      `compareApkVersion` + vecteurs apk-tools
- [x] Générateur de fixtures `test/fixtures/build.ts` + corpus malformé ; tests fast-check
      (aucune exception non typée, limites respectées) ; couverture >= 90 %

État au 2026-10-26 : critères atteints, avec deux écarts de forme. Les générateurs sont un module par
format dans `test/fixtures/builders/` (et non un seul `build.ts`), et les cas malformés sont générés
dans les tests de chaque format (le corpus sur disque `test/fixtures/corpus/` ne contient que des
fichiers produits par de vrais outils) : `docs/10` §Fixtures décrit cette organisation. Couverture de
`src/formats` : 100 % des lignes et des branches. Au-delà des critères, `pnpm test:e2e` confronte les
trois comparateurs de versions à dpkg, rpm et apk, et les trois parseurs à de vrais paquets de
Debian 12 et 13, Rocky 9 et 10, Alpine 3.20 et 3.22 (`docs/10`) ; cela a révélé trois refus à tort de
vrais RPM, corrigés ; ces tests tournent en CI (job « Tests e2e »). Revues de sécurité :
verdict OK pour `formats/common`, deb, rpm, apk et le correctif rpm. ADR-0015 (décompression et tar
sans dépendance) et ADR-0016 (conteneurs e2e sans testcontainers) acceptés par le porteur le
2026-10-26 : **M1 est clos**. Les points ouverts de M0 sont fermés le 2026-10-29, hors constat
SELinux reporté en M10 (seconde dérogation).

## M2 : Base, blobs, audit, crypto

Exigences `docs/11` : SEC-21 (points de contrôle d'audit périodiques, clé d'audit dédiée, réglages réservés), SEC-06 (certificat de révocation généré avec chaque clé), SEC-05 (une clé par dépôt).

Reporté de M0 (SEC-29), fait : la clé maîtresse du signataire est, comme celle de l'application, en
`root:root` 0400 et transmise par `LoadCredential=` (`lockmaster-signer.service`) ; le signataire
s'initialise au démarrage de son service (ADR-0018).

- [x] `db/` : connexion (pragmas), migrations embarquées, `0001_init.sql` (= `docs/05`), helper `tx`
      synchrone, repositories Kysely typés
- [x] `storage/` : blobs adressés par contenu (tmp + fsync + rename), `paths.ts` validé et testé
- [x] `crypto/` : `seal/unseal` AES-256-GCM avec AAD, scrypt, jetons, TOTP anti-rejeu, primitives
      OpenPGP (clearsign + détachée) et RSA APK
- [x] **Service de signature** `src/signer/` (ADR-0009) : protocole (préfixe de longueur, zod, 16 MiB,
      30 s), opérations `ping/status/list-keys/generate-key/rotate-key/retire-key/sign/log` et rien
      d'autre, contrôles par type de demande, identité liée à chaque clé, limites de débit, base
      `signer.db` (clés chiffrées, journal chaîné append-only), écoute par activation systemd ou socket
      créé (vérification 0660 + groupe), CLI `lockmaster signer ...` ; `src/infra/signer-client/` côté application.
      Les types de demande `rpm-repomd` et `rpm-header` sont reportés en M5 (ADR-0009, amendement du
      2026-12-19) : en M2, `sign` couvre `apt-release`, `apk-index` et `audit-checkpoint`
- [x] Tests (`test/security/SEC-07*`) : demande non conforme (mauvais `Origin`, contenu arbitraire,
      `Valid-Until` excessif, nom hors motifs) refusée **et journalisée** ; aucune opération n'exporte de
      clé privée ; le code de l'application n'importe jamais `src/signer/` (test de dépendances)
- [x] `audit/` : `record(tx, ...)` chaîné, triggers append-only, `verify`, export JSONL, checkpoints signés
- [x] CLI `lockmaster init` et `lockmaster audit verify`. Le signataire s'initialise au démarrage de
      son service (`signer serve` crée ou migre sa base, clé maîtresse `root:root` 0400 créée par
      `lockmaster init` et transmise par `LoadCredential=`, socket activé avant `lockmaster init`,
      ADR-0018). `init` initialise ensuite l'application (clé
      maîtresse, base), fait générer par le signataire **la seule clé d'audit** dédiée (SEC-21,
      certificat de révocation affiché une fois) et crée le premier admin **local**, membre du groupe
      local `admins-secours` lié au rôle `admin` global (ADR-0010) ; il échoue si le signataire est
      injoignable et se relance sans dommage. À l'init, aucun dépôt n'existe : la clé de chaque dépôt
      (SEC-05) est générée à `lockmaster repo create` (M3). L'inscription MFA de l'admin est imposée à
      sa première connexion (M6, ADR-0010 §4 et §5)

État au 2026-12-26 : toutes les cases de M2 sont cochées, **M2 est clos**. `pnpm check` et `pnpm test`
verts (3166 tests) ; revues de sécurité au verdict OK pour le journal d'audit, les points de contrôle,
l'admin de secours, `init` (clé d'audit et admin), `audit verify | export` et les points de contrôle
périodiques de `serve` ; les constats bloquants et importants sont corrigés.
- `db/` : réglages `recursive_triggers` et `trusted_schema`, repositories des comptes, groupes, réglages
  et clés ; l'audit a le sien (`src/modules/audit/sqlite-audit-log.ts`).
- `storage/` : dossiers créés synchronisés sur disque (fsync).
- Signataire et SEC-07 : clé maîtresse par `LoadCredential=` (SEC-29), aucune clé privée dans les
  réponses (détecteur témoin), dépendances réelles de `src/` contrôlées par dependency-cruiser et esbuild.
- `audit/` : chaîne par hachage imposée par la base (0002), vérification et export JSONL, clé d'audit
  dédiée, points de contrôle signés par le signataire ; `serve` refuse de démarrer sans clé d'audit
  active (code 78) et fait signer un point dès 1000 entrées ou 1 h, journalisé avec son hachage
  (ancre exportée par journald).
- `init` : attend le signataire, fait générer la clé d'audit (certificat affiché une fois, jamais perdu
  par un refus de l'admin), crée l'admin de secours ; `audit verify` annonce ce qu'il garantit
  (ancre, empreintes épinglées) et avertit sinon.

Non vérifié localement : `test/deliverables/image.sh` (le signataire démarre avant `init`) et le
conteneur d'init des quadlets (socket du signataire monté), changés en M2 ; à constater en CI.

Constats mineurs restants, sans effet sur la sécurité ou reportés :
- test de révocation douce d'une clé d'audit dans `openpgp.test.ts` ; `readOpenPgpPublicKey` accepte une
  clé sans date d'expiration sans appeler `getSigningKey` ; le chemin « clé d'audit existante » d'`init`
  ne compare pas l'état de la clé chez le signataire ; code d'erreur du signataire recopié dans le message ;
- l'invite de mot de passe absorbe les caractères d'une séquence CSI incomplète ;
- `audit verify` sort en 1 pour une option invalide comme pour une chaîne invalide (codes distincts
  utiles à un cron d'alerte) ; `--anchor` et `--trusted-fingerprint` répétés gardent la dernière valeur ;
- `toleranceMs` de la vérification fixé à 5 min alors que `max_clock_skew` du signataire peut aller à 1 h ;
- test `test/security/SEC-21-*` de la cadence (1000 entrées ou 1 h, fausse horloge) appliquée par
  `scheduleCheckpoints` ; métrique de l'âge du dernier point de contrôle (M8) ; `seq` et hachage dans
  `signer log` pour recouper l'ancre (M9) ;
- `init` annonce un admin de secours existant sans vérifier que son groupe a encore le rôle `admin`
  (à couvrir par `lockmaster doctor`, M9).

## M3 : Publication APT de bout en bout (sans scan)

Exigences `docs/11` : SEC-05 (`Origin`/`Label` uniques, `Valid-Until` 7 j), SEC-25 (hash revérifié pendant l'envoi vers les cibles).

- [x] `lockmaster repo create` : la clé du dépôt est générée par le signataire (`generate-key`,
      identité liée : nom, format, `origin_label`, motifs de noms), une par dépôt (SEC-05), certificat
      de révocation affiché une seule fois (SEC-06) ; `lockmaster init` n'en crée aucune (décision du
      porteur, 2026-12-19)
- [x] `publish/deb` : `Packages`(+gz), `Release`, `InRelease`, `Release.gpg`, by-hash, déterminisme ;
      strophes construites depuis une liste de champs autorisés (recherche insensible à la casse),
      jamais par recopie du contrôle (`docs/03` §2.1, revue du parseur deb)
- [x] Générations immuables, bascule atomique, conservation K, vérification avant bascule
- [x] Cible `local` (`publish/targets/local.ts`) : arborescence `public/` d'ADR-0003, fichiers de
      paquets immuables (refus d'écrasement), bascule par lien symbolique, `.lockmaster-target.json`,
      `target_generation`/`target_file`, ramassage, vérification HTTP via `public_url`
- [x] Marqueurs `private/public-repos/<repo>` publiés dès M3 (dépôts créés publics pour les tests
      M3-M5 ; le défaut « privé » et les htpasswd arrivent en M6)
- [x] Isolation des cibles : une cible en échec n'empêche ni les autres ni le pipeline ; job rejoué
- [x] `GET /api/v1/targets`, `POST /api/v1/targets/:name/resync`, `lockmaster targets list|check`,
      `lockmaster publish --target` ; vérification périodique (`publish.verify_interval`) et détection
      de dérive (`.lockmaster-target.json`, liens inattendus)
- [x] `deploy/nginx/lockmaster-repo.conf` validé (`nginx -t`) et servi par le conteneur `repo`
- [x] Upload API minimal (jeton créé par CLI) -> état `approved` direct **derrière un drapeau de
      test uniquement** (supprimé en M4)
- [x] e2e : app + conteneur nginx `repo` (volume partagé) ; clients `debian:12` et `debian:13`
      **interrogent nginx** : `apt update && apt install` du paquet uploadé, avec `Signed-By` ;
      republication pendant un `apt update` en boucle sans erreur ; les dépôts restent servis
      quand l'application est arrêtée

État au 2026-12-28 : toutes les cases de M3 sont cochées, **M3 est clos**. `pnpm check`, `pnpm test`
(3436 tests) et `pnpm test:e2e` (54 tests) verts ; contre-revue de sécurité de l'upload, des jobs et
des cibles au verdict OK, constats mineurs corrigés ou reportés ci-dessous.
- Parcours e2e (`test/e2e/publish/lockmaster-apt.test.ts`) : `serve` dans le processus de test, nginx
  du conteneur `repo` sur la racine de la cible locale (montage partagé), clients Debian 12 et 13 en
  `apt-get update` (mêmes mécanismes que `apt update`, sans son interface instable en script). La
  vérification HTTP de la cible y est désactivée (`verify = false`) : le `public_url` du réseau des
  conteneurs n'est pas joignable depuis l'hôte ; elle est couverte par les tests d'intégration
  (`verify-target.test.ts`, sonde factice) et par `lockmaster targets check`.
- L'e2e a révélé un défaut de la configuration nginx : deux générations publiées dans la même seconde
  donnaient le même `Last-Modified` et le même ETag, et apt recevait 304 sur `InRelease` jusqu'à la
  publication suivante. Corrigé par `etag off` et `if_modified_since off` (`deploy/nginx/`).
- Upload : `PUT /api/v1/repos/:repo/packages` en `application/octet-stream` (flux, sans multipart) ;
  quota quotidien par compte gardé en mémoire (remis à zéro au redémarrage), espace disque minimal,
  deux analyses à la fois dans le fil principal jusqu'au pool de workers de M4.

Risque accepté (décision du porteur, 2026-12-28) : `disable_symlinks if_not_owner` de nginx n'empêche
pas un lien de `public/` vers `private/` (même propriétaire). Ni la séparation des propriétaires
(rsync local sous `lockmaster-sync`) ni `disable_symlinks on` hors `dists/` ne sont retenus : impact
négligeable (marqueurs vides, empreintes de secrets aléatoires de 32 octets), lien signalé par la
vérification des cibles. Justification et condition de réexamen : `docs/02` §3.8.

Reste ouvert, sans bloquer M4 :
- Pas de limite de débit sur l'API (`@fastify/rate-limit`, M6) ; alerte sur un job de publication en
  échec répété (M8) ; une cible bloquée gèle ses dépôts faute d'`AbortSignal` dans les envois (M9).
- La resynchronisation revérifie les signatures et `Valid-Until` de la génération relue en staging,
  mais pas les hachages des index (Packages, by-hash) contre le `Release` signé (apt les refuserait) :
  à ajouter avec SEC-25 en M4.
- Tests à compléter : trace du refus d'upload (tokenId, dépôt, IP, sans contenu), revérification du
  disque au-delà de 64 Mio, `formatLimits` lu de `[limits]`, jeton révoqué en cours d'upload par la
  vraie route HTTP.

## M4 : Pipeline de sécurité

Exigences `docs/11` : **SEC-01** (ClamAV sur chaque flux interne décompressé ; test : paquet piégé par format et par compression détecté), **SEC-02** (règles d'intégrité de la flotte intégrées et non désactivables), SEC-14 (canari ClamAV périodique), SEC-15 (isolation de Grype), SEC-22 (quotas, files équitables), SEC-25.

Reporté de M0 (revue de l'image) : service `clamav` de compose et des quadlets épinglé mais pas
encore durci (`cap_drop`, `read_only`, `tmpfs`) ; à faire avec le client clamd, en vérifiant le chemin
et les droits du socket. Quadlet `repo` : nginx tourne sous l'UID hôte du compte `lockmaster`
(`keep-id:uid=101`) ; étudier un `UIDMap`/`GIDMap` qui ne projette que le groupe. Fait le 2027-01-01 :
clamd, freshclam et nginx tournent sous des subuid (`UIDMap`, seul le groupe du compte est projeté),
sans capacité, système en lecture seule, freshclam sur un réseau à lui, base officielle seule
(`OfficialDatabaseOnly yes`) ; vérifié par `test/security/SEC-14-compose-isolation.test.ts` et l'e2e
`test/e2e/scan/clamav-hardened.test.ts`. L'installation des quadlets n'écrit plus en root dans le
dossier d'un compte de service (`deploy/quadlet/README.md`).

Exigences de ce jalon, état à la clôture (2027-01-01) : SEC-01, SEC-02, SEC-14 (canari périodique sur un
paquet piégé de chaque format, `/readyz` en 503 et aucune analyse tant qu'il échoue) et SEC-15 sont
couvertes par `test/security/`. SEC-22 l'est en partie : espace disque minimal, quota journalier
d'octets par compte, file d'analyse bornée (503) et limites des décompresseurs sont faits ; les files
équitables avec le miroir relèvent de M7 et la file scrypt bornée de M6. `lockmaster doctor`, cité par
la note du client clamd, est livré en M9.

Reporté de M1 (revue de `formats/common`) : les décodeurs xz et bzip2 rendent des données avant de
vérifier le CRC et les tailles de bloc, donc le verdict clamd d'un flux ne compte que si la
décompression s'est terminée sans erreur. Les `ArrayBuffer` (dictionnaire xz jusqu'à 64 MiB, tableau
BWT de 3,6 Mo) et la mémoire native de zstd (fenêtre de 128 MiB) échappent aux `resourceLimits` des
workers : dimensionner le pool en conséquence. L'échéance d'analyse est imposée par
`worker.terminate()` depuis le fil principal, pas par l'`AbortSignal` (`limits.ts`).

Reporté de M1 (revue du parseur deb) : inventaire obligatoire du contenu (data.tar, fichiers RPM,
données APK) pendant la lecture faite pour l'antivirus, règle intégrée `sensitive-content`
(`docs/03` §2.1, `docs/04` §3) avec ses tests (« .deb sans script avec un fichier setuid ->
pending_review », « fichier dans /etc/cron.d -> pending_review ») : SEC-02 n'est pas fermée sans
elle. clamd n'est pas fail-closed par défaut au-delà de `MaxScanSize`/`MaxFileSize` (il répond `OK`) :
configurer `AlertExceedsMax yes`, traiter `Heuristics.Limits.Exceeded` et `INSTREAM size limit
exceeded` en `error`, et tester un data.tar plus grand que `MaxScanSize`. RPM : `FILECAPS`
(tag 5010, capacités comme `cap_setuid+ep`) entre dans `sensitive-content` au même titre que
`FILEMODES`, dont la longueur doit égaler celle de `BASENAMES` (revue du parseur rpm).

Reporté de M3 (vérification des formats APT) : `Essential`, `Protected` et `Important` ne sont jamais
recopiés dans `Packages`, mais dpkg lit `Essential` et `Protected` dans le contrôle du `.deb` lui-même
(suppression refusée sans option de forçage) et `apt full-upgrade` installe tout paquet `Essential`
absent, même épinglé à une priorité basse (constaté sur apt 2.6 et 3.0). La règle SEC-02 met en revue un
paquet qui les porte, et examine `Provides` (y compris versionné), `Replaces`, `Conflicts` et `Breaks`
au regard des noms possédés.

Reporté de M1 (revue du parseur apk) : quand l'inventaire lira les membres de données APK, le lecteur
tar doit accepter et **traiter** les clés pax `APK-TOOLS.checksum.SHA1` (ajoutée par abuild-tar
`--hash`) et `SCHILY.xattr.*`, aujourd'hui refusées par la liste blanche ; `SCHILY.xattr.security.capability`
entre dans `sensitive-content` comme `FILECAPS`. Les écarts de lecture d'apk (nom commençant par NUL
pris pour un bloc de fin, préfixe ustar prioritaire sur un nom long `L`, `K` ignoré, somme de contrôle
non vérifiée, types inconnus sautés) restent refusés plutôt que reproduits. La règle SEC-02 analyse
`install_if` (gardé brut dans `control`, syntaxe déjà validée).

Reporté de la revue d'ADR-0017 : validation du membre contrôle APK contre les lectures décalées
d'apk (ADR-0017, décision 3), sur tout `.apk` reçu : `ustar` seulement aux en-têtes, aucune ligne de
`.PKGINFO` ni d'APKINDEX dans les scripts, aucun octet nul dans `.PKGINFO`, `datahash` unique et en
dernière ligne (garde contre les lectures tronquées de `replaces`, `replaces_priority` et `triggers`),
le script forgé étant déjà refusé par le parseur (premier en-tête du membre contrôle strict : ni `#!`
ni en-tête ELF possible, ADR-0017, précision du 2026-12-19). L'e2e de M5 essaie les variantes `#!` et
ELF.
Validée sur les vrais paquets d'Alpine 3.20 et 3.22 sans refus à tort ; sinon, nouvel ADR (ADR-0017,
décision 7). SEC-02 n'est pas fermée sans elle. Fait le 2026-12-30 (`src/formats/apk/control-guard.ts`,
liste exacte dans `docs/03` §4.3, dont bourrage nul, clés pax d'abuild et `.PKGINFO` en premier) :
aucun refus sur 235 paquets officiels, dont 144 à scripts. Reste à prouver en M5 : une lecture décalée
qui déborde dans le membre de données (ADR-0017, précision du 2026-12-30).

- [x] Machine à états + table de vérité testée ; jobs persistants (`jobs/`) avec reprise
      (2026-12-31 : job `pipeline.run` enfilé à la réception, reprise d'un paquet resté en `validating`
      ou `scanning`, retry qui repart de la validation, idempotence, testés. 2027-01-01 : intégré, avec
      son propre exécuteur de jobs (une analyse longue ne retient pas les publications) ; revue de
      sécurité au verdict OK.)
- [x] Pool de `worker_threads` pour l'analyse des paquets (`resourceLimits`, échéance, recréation) ;
      test : bombe de décompression et paquet qui boucle -> worker terminé, paquet en `error`,
      application toujours disponible
      (2026-12-30 : pool fait et branché sur la réception, où un worker terminé refuse l'upload
      sans rien enregistrer ; tests de la boucle, de la mémoire épuisée et de la bombe avec le fil
      principal disponible. 2026-12-31 : au scan, un worker terminé mène le paquet à `error` sans
      rejouer le job, testé dans `test/integration/pipeline/run.test.ts`. 2027-01-01 : intégré.)
- [x] Client clamd `zINSTREAM` (tests réels avec EICAR dans un conteneur clamav, ADR-0016) ; fail-closed
      (2026-12-30 : EICAR détecté par le clamd de l'image épinglée chargé d'une base de test ; revue de
      sécurité au verdict OK. Restent au branchement dans le pipeline : `AlertExceedsMax yes` et limites
      de clamd >= `max_stream_bytes` dans compose et les quadlets, sonde de dépassement dans `/readyz`
      et `doctor` avant toute publication, test `test/security/SEC-01*` ; puis canari périodique et
      durcissement du service clamav, dernière tâche de M4. 2026-12-31 : branché dans le pipeline,
      chaque flux analysé, `deploy/clamav/clamd.conf` (4000M, `AlertExceedsMax yes`, socket seul),
      sonde au démarrage et chaque jour qui bloque `/readyz` et l'antivirus, SEC-01 en `test/security/`
      et e2e du pipeline avec le vrai clamd. 2027-01-01 : la sonde prouve l'alerte en récursion (1024 tar
      imbriqués) et en nombre de fichiers, tout flux plus long que la taille éprouvée est refusé
      (`CLAMAV_STREAM_TOO_LARGE`), nouvelle sonde quand la version de clamd change ; limites connues dans
      `docs/04` §2.3. Restent `doctor` (commande absente), le canari SEC-14 et le durcissement du service
      clamav. 2027-01-01 : canari et durcissement intégrés, revue de sécurité au verdict OK ; `doctor`
      relève de M9.)
- [x] SBOM CycloneDX + client grype (`execFile`, timeout, zod sur la sortie) ; base locale
      (2026-12-31 : SBOM deb/rpm/apk, client isolé et fail closed éprouvé contre Grype 0.120.1 et sa base
      officielle, SEC-15 en `test/security/`, revue de sécurité au verdict OK. Restent au branchement dans
      le pipeline : toute erreur de `scan()` mène à `error`, une seule analyse Grype à la fois, SBOM
      régénéré depuis le paquet pour le re-matching. 2027-01-01 : base mise à jour par le job `grype.db_update`,
      mis en file par `feeds.refresh` et traité par son propre exécuteur ; génération neuve validée, bascule
      atomique auditée, anti-retour ; revue de sécurité au verdict OK.)
- [x] Flux KEV et EPSS (téléchargement, validation, swap atomique) ; job `feeds.refresh`
      (2026-12-31 : client sortant unique `net/` avec garde SSRF, KEV et EPSS validés et bornés, remplacement
      en une transaction auditée, refus d'une réduction de plus de moitié, job quotidien ; un flux non relu
      depuis 7 jours vaut inconnu (fait `null`, donc revue) ; revue de sécurité au verdict OK. La mise à jour
      de la base Grype est faite à part (voir le critère du client Grype).)
- [x] Moteur de politique pur + document par défaut + tables de cas ; décisions enregistrées
      (2026-12-31 : moteur pur, règles intégrées SEC-02 dont `maintainer-scripts`, document par défaut,
      tables de cas et propriétés, SEC-02 en `test/security/`, revue de sécurité au verdict OK. Reste
      l'enregistrement des décisions, avec le pipeline. 2026-12-31 : décision, scan_run `policy` et
      transition dans la même transaction, faits du paquet calculés depuis la base, waivers actifs, règle
      `distro-eol`. 2027-01-01 : intégré ; champs de contrôle `Essential`, `Protected` et `Breaks` lus
      sans tenir compte de la casse ; revue de sécurité au verdict OK.)
- [x] File de revue (API), décisions humaines justifiées, waivers à expiration, 4 yeux (SQL + test)
      (2026-12-31 : service et routes `/review`, `/packages/:id/decisions`, `/waivers` ; 4 yeux
      applicatifs et SQL testés, y compris par le jeton du déposant ; malware et format non levables ;
      waivers datés au plus un an, révocables, audités ; SLA journalisé chaque heure ; revue de sécurité au
      verdict OK. 2027-01-01 : le pipeline écrit les résumés `maintainerScripts` et `triggered` (au plus
      1000 vulnérabilités listées par règle, résumé illisible signalé), le moteur lit les waivers actifs.
      Relèvent d'autres jalons : la notification SLA (M8) et la page de revue (M6).)
- [x] Re-matching quotidien ; notifications « nouvelle CVE bloquante sur paquet publié »
      (2027-01-01 : job `cve.rematch` après la mise à jour des bases, même si un flux échoue, un passage par
      base Grype dans le cycle quotidien et au plus trois par cycle ; SBOM reconstruit depuis la base, politique réévaluée ; aggravation = couple
      règle-vulnérabilité `review` ou `block` non couvert par l'évaluation acceptée (verdict au moins aussi
      sévère, certitude par vulnérabilité, table `policy_match`, migration 0008) ; notification par audit
      `pkg.rematch_escalated`, journal et `GET /api/v1/rematch/escalations`, échecs visibles par
      `GET /api/v1/rematch/failures` ; option `on_rematch: retire` par dépôt branchée sur le retrait réel
      (S11), motif établi exigé, `distro-eol` jamais motif de retrait, au plus 10 retraits automatiques par
      24 heures ; trois revues de sécurité, dernier verdict OK. Les notifications e-mail et webhook
      viennent en M8, les 4 yeux sur `on_rematch` en M6, la nouvelle analyse ClamAV des paquets publiés
      n'est pas faite.)
- [x] Suppression du drapeau de test de M3 ; e2e : EICAR rejeté, paquet vulnérable en revue puis approuvé par un second utilisateur
      (2027-01-01 : `approveWithoutScanForTests` supprimé et interdit par `scripts/check-forbidden.mjs`,
      faux analyseurs refusés hors des fichiers de `serve` ; migration 0007 : un paquet n'est inséré qu'en
      `received` ; e2e avec le vrai clamd et le vrai Grype : EICAR rejeté et jamais publié, paquet
      vulnérable en revue puis approuvé par un second utilisateur et servi ; revue de sécurité au verdict OK.)

## M5 : RPM et APK

Exigences `docs/11` : SEC-03 (clés hors bande, `gpgkey=file://`, empreinte affichée ; e2e : un serveur de dépôt qui sert une autre clé ne fait rien installer), SEC-02 (épinglage client : apt preferences, dnf `includepkgs`, apk dépôt étiqueté ; e2e : `openssl` 99.0 interne non installé par `apt upgrade`), SEC-25 (analyse de l'artefact re-signé).

Reporté de M2 (décision du porteur, 2026-12-19) : les types de demande `rpm-repomd` et `rpm-header`
du signataire (ADR-0009, amendement du 2026-12-19), avec leurs contrôles et leurs tests SEC-07
(demande non conforme refusée et journalisée). Ils servent les deux premières cases ci-dessous et
sont validés par `rpm -K` et `dnf` (`gpgcheck=1`, `repo_gpgcheck=1`).

**Prérequis bloquant de l'ouverture de l'envoi rpm et apk : le retrait par un opérateur** (`DELETE /packages/:id`,
`docs/06`). Un canal qui atteint un budget (`docs/04` §3.1) n'accepte plus de paquet qui l'alourdit, et seul le
re-matching retire aujourd'hui un paquet d'un canal : sans cette route, un canal plein n'a pas d'issue.

Re-signature (`docs/04` §2.5), à faire à l'ouverture de l'upload rpm :
- un même fichier envoyé de nouveau est reconnu, qu'il soit l'original ou l'artefact re-signé.

À placer dans un jalon : `POST /packages/:id/rescan` (`docs/06`), seule sortie prévue de l'état `error`.

Reporté de M1 (revue du parseur rpm) : le parseur exige l'UTF-8 strict dans toutes les chaînes de
l'en-tête (fail-closed) ; vérifier sur un corpus de vrais paquets Rocky 9 et 10 qu'aucun n'est refusé.

Reporté de M1 (revue du parseur apk) : l'APKINDEX se construit depuis une liste de clés autorisées,
jamais par recopie de `control` ; `S:` vient de la taille réelle du fichier, et `size` de `.PKGINFO`
(taille installée) va dans `I:`. `signatures.keyName` ne sert jamais à construire un chemin. Déjà
vérifié en M1 (`test/e2e/formats/packages.test.ts`) : sur de vrais `.apk` d'Alpine 3.20 et 3.22,
`indexChecksum`, nom, version, architecture et taille égalent ceux d'`apk index`. Les paquets
officiels sont signés en `.SIGN.RSA.` (SHA-1) ; ils ne sont pas re-signés (ADR-0017), seul l'APKINDEX
l'est, en RSA256.

À l'admission et à la promotion d'un paquet apk (revue de la publication APK, branche du pipeline) :
- **budget de résolution par canal** : la somme des produits `depend` x `provides` ralentit chaque commande apk de
  tous les clients du canal (`docs/03` §4.3). Le paquet qui ferait dépasser le budget est refusé, en le nommant. La
  publication ne fait qu'avertir (`publish.index.slow_for_clients`), elle ne refuse jamais ;
- **`provides` contrôlés contre les motifs du dépôt** : un `provides` versionné hors espace de noms qui ne suit pas
  `allowedNames` est refusé à l'admission. Sinon le paquet, une fois approuvé, fait échouer toutes les publications
  du canal (`PUBLISH_NAME_NOT_ALLOWED`), puisque le signataire refuserait l'index entier ;
- **nombre de paquets sans dossier par canal**, à borner avant d'ouvrir l'upload apk : leurs lignes s'additionnent dans
  la base du client et finissent par la tronquer (`docs/03` §4.3). Se comptent tous les noms de paquets du canal
  pour lesquels apk n'écrit aucune ligne `F:`, et pas seulement ceux qui se suivent : le client choisit ce qu'il
  installe. Ce sont ceux dont aucune entrée ne satisfait `writesDirectoryLine`
  (`src/formats/apk/directoryless-replaces.ts`), donc aussi ceux qui n'ont que `.cache/`, `./usr/` ou `usr/./x/`, et
  ceux dont `size` est nul ou absent (apk n'extrait rien, même avec des dossiers). Valeur retenue : 16. Les mesures
  donnent 22 au plus avec les plus longues valeurs admises, le calcul 21 avec des fichiers en erreur ; 16 laisse
  environ 800 octets aux autres dépôts du client. La borne ne couvre pas un client configuré sur plusieurs dépôts qui
  l'atteignent chacun.

Piste non retenue pour l'instant : une étiquette apk courte pour les dépôts au nom long (début du nom, `_`, empreinte du
nom), qui ramènerait la ligne `s:` de 67 à 27 octets et relèverait ces seuils. L'étiquette reste le nom du dépôt.

- [ ] `publish/rpm` : primary/filelists/other (+ zst optionnel), repomd, `.asc` ; e2e `dnf install`
      sur Rocky 9 et Rocky 10 avec `gpgcheck=1` et `repo_gpgcheck=1`
- [ ] Signature des RPM (mode `resign`) validée par `rpm -K` ; mode `preserve`
- [ ] `publish/apk` : APKINDEX signé RSA256, paquets publiés sans re-signature (ADR-0017) ; e2e `apk add`
      sur Alpine 3.20+, dont un paquet à clé d'origine inconnue du client et un paquet dont le membre
      contrôle ne correspond pas à `C:` (refusé), et un paquet dont le membre n°1 réécrit décale la lecture
      vers un tar caché dans un script (refusé à l'upload), une lecture tronquée de `.PKGINFO` (apk échoue),
      un script forgé couvrant le membre contrôle sans membre de données (apk l'exécute-t-il avant de
      vérifier `C:` ?), une entrée `.PKGINFO` forgée qui déborde dans le membre de données vers un tar
      caché décalé (apk installe-t-il ses entrées ? ADR-0017, précision du 2026-12-30 : nouvel ADR si
      oui) ; `sign_mode = 'preserve'` imposé pour un dépôt `apk`
- [ ] Page de configuration client (API) pour les 3 formats

## M6 : Authentification, autorisation, UI

Exigences `docs/11` : SEC-08 (jetons), SEC-09 (OIDC `(iss, sub)`), SEC-10 (MFA), SEC-11 (résolveurs de ressource, listes filtrées), SEC-12 (config htmx, `no-store`), SEC-18 (4 yeux sur les réglages de sécurité).

Reporté de la revue de sécurité de M0 : le hook `onRequest` de `src/http/authorize.ts` refuse
aujourd'hui toute route non publique ; il doit déléguer au contrôle d'accès. `http.request_timeout`
(15 min) s'applique à toutes les routes : avant la première route POST publique (connexion), un
délai court pour les requêtes ordinaires, un délai propre aux uploads dans leur flux, et une limite
de connexions par IP (sinon un client lent occupe les 1024 connexions).

Reporté de M2 (revue de l'admin de secours) : l'administration des groupes interdit de retirer le rôle
`admin` global à un groupe `break_glass`, et de créer un groupe `break_glass` ailleurs que dans
`lockmaster init` (`src/modules/auth/bootstrap.ts`). init refuse déjà de promouvoir un compte existant
(`BREAK_GLASS_ACCOUNT_EXISTS`) et de rendre le rôle à un groupe de secours peuplé
(`BREAK_GLASS_ROLE_MISSING`) : l'ajout d'un compte existant au groupe de secours passe par
l'administration avec 4 yeux (SEC-18).

Reporté de M2 (revue de l'audit) : un appelant qui passe à l'audit un texte fourni par un attaquant
(identifiant d'une connexion en échec, nom de fichier envoyé) le neutralise avant l'enregistrement
(empreinte, ou remplacement des caractères refusés). Sinon `validateAuditEvent` le refuse
(`AUDIT_EVENT_INVALID` ou `AUDIT_DETAILS_INVALID`) et annule, dans la même transaction, le compteur de
verrouillage et la trace de l'échec. Test : une connexion en échec avec un identifiant contenant U+2028,
`lkm_` ou un nom de secret incrémente le compteur et laisse une entrée d'audit.

- [ ] Sessions cookie `__Host-`, CSRF, connexion locale, verrouillage, limite par IP, MFA TOTP + codes
      de récupération, réinitialisation de mot de passe (SMTP)
- [ ] RBAC 5 rôles + portée par dépôt, attribués **uniquement par groupes** (ADR-0010) : groupes
      locaux, groupes d'annuaire, `group_role` ; droits effectifs = union ; jetons d'API à portée ;
      test généré routes x rôles x origine du rôle (groupe local / groupe d'annuaire)
- [ ] Interface `DirectoryConnector` + suite de conformité `test/contracts/directory-connector.contract.ts`,
      passée par les deux implémentations et par le faux :
      - OIDC (code + PKCE), groupes lus dans un claim, identité `(iss, sub)`, MFA de l'IdP acceptée
        sur preuve (`amr`/`acr`, `auth_time`) sinon TOTP de l'application (ADR-0010 §5) ;
      - LDAPS Active Directory (`ldapts`) : bind de l'utilisateur, compte de service en lecture seule,
        groupes imbriqués (règle `1.2.840.113556.1.4.1941`), `objectGUID`, CA épinglée, plusieurs
        contrôleurs de domaine, comptes AD désactivés refusés
- [ ] Synchronisation périodique des appartenances, cache daté (`account_directory_group`),
      `max_staleness` (72 h par défaut), alerte si l'annuaire est injoignable
- [ ] Continuité (ADR-0010 §3, e2e avec un conteneur Samba AD) : annuaire coupé -> comptes locaux
      connectés, comptes d'annuaire refusés, jetons valides jusqu'à `max_staleness` puis refusés ;
      retrait d'un groupe dans l'annuaire propagé à la synchronisation suivante ; désactivation locale
      prioritaire ; `disable_local_login` sans effet sur `admins-secours` ; alerte et bandeau à chaque
      connexion de secours
- [ ] UI TSX + htmx + composants Alpine (ADR-0011) : toutes les pages de `docs/07`, selon
      `docs/12-systeme-de-design.md` (jetons, polices Inter et JetBrains Mono de `static/fonts/`,
      icônes Phosphor générées, composants et états) ; `pnpm build` produit `static/app.js` sans
      `eval`/`new Function`
- [ ] Tests UI : contrastes des jetons (`test/web/design-tokens.test.ts`), empreintes des polices
      (`test/web/fonts.test.ts`), tests unitaires de chaque composant Alpine, CSP vérifiée sur chaque
      page ; Playwright à 375, 768 et 1280 px, clair et sombre, `@axe-core/playwright` sans violation
      A/AA, zéro violation CSP, parcours clavier (connexion + MFA, upload, revue 4 yeux, confirmation
      destructive)
- [ ] Dépôts privés par défaut ; identifiants clients par dépôt : génération de
      `private/htpasswd/<repo>.htpasswd` (`$6$`), identifiant de vérification automatique
      (`purpose = 'verify'`) utilisé par la vérification HTTP ; e2e : dépôt privé refusé sans identifiants (401),
      accepté avec ; fichier htpasswd supprimé -> accès refusé (fail closed)

## M7 : Amont, import, miroir

Exigences `docs/11` : SEC-13 (garde SSRF avec résolution épinglée), SEC-17 (monotonicité et identité des index amont), SEC-22 (FTS échappé).

- [ ] Sources amont : téléchargement d'index (APT InRelease, RPM repomd + .asc, APKINDEX signé),
      vérification de signature avec trousseau explicite, cache ETag, garde SSRF
- [ ] Indexation `upstream_package` + FTS ; recherche
- [ ] Résolution de dépendances (alternatives, Provides virtuels, versions, boucles) par format ;
      RPM : une release absente dans une dépendance correspond à toutes les releases (`rpmds`), une
      comparaison distincte de `compareRpmEvr` (ordre entre paquets) est nécessaire (revue M1)
- [ ] Import (hash vérifié contre l'index) -> pipeline standard ; miroir planifié filtré
- [ ] RPM en mode `preserve` : vérifier la signature d'origine (`docs/03` §3.4), puis lever le refus de tout paquet d'un
      tel dépôt (`assertSignable`, `PKG_NOT_SIGNABLE`)
- [ ] e2e : import de `nginx` + dépendances depuis un dépôt amont de test (fixture signée servie
      par un conteneur), puis `apt install nginx` depuis Lockmaster

## M8 : Promotion, snapshots, rétention, observabilité, notifications

Exigences `docs/11` : SEC-28 (statistiques syslog), SEC-30 (snapshots re-signés, retrait des paquets devenus dangereux), SEC-18.

Reporté de M2 (revue de l'audit) : le service de purge de l'audit s'arrête exactement au numéro d'un
point de contrôle existant (la base, par `audit_event_purge`, n'impose que la purge des plus anciennes
entrées couvertes par le dernier point de contrôle), et vérifie la signature de ce point de contrôle
avant toute suppression (`docs/05` §Notes). Tests : une purge demandée entre deux points de contrôle
s'arrête au précédent ; un point de contrôle à la signature invalide bloque la purge sans rien supprimer.
L'export CSV de l'audit neutralise les débuts de formule (`=`, `+`, `-`, `@`, tabulation, retour chariot
en tête de cellule) ; l'URL d'un webhook est un secret (elle porte souvent son jeton) et n'entre pas dans
l'audit, qui ne garde que l'identifiant du canal de notification.

Reporté de M5 (revue du renouvellement de `Valid-Until`) : le renouvellement à mi-validité republie le contenu
courant du canal. Après un rollback, il remettrait en service ce que le rollback a écarté : un canal revenu
en arrière est renouvelé depuis la génération choisie (re-signée), ou pas du tout, jamais depuis son contenu
courant. Test : rollback, mi-validité, contrôle ; les paquets écartés restent absents de l'index servi.

- [ ] Canaux, promotion (unitaire et par lot), approbation 4 yeux
- [ ] Snapshots nommés, rollback audité
- [ ] Rétention : versions par canal, blobs orphelins, audit (avec checkpoint), générations
- [ ] Statistiques de téléchargement : écoute syslog UDP (`src/modules/stats/`), sources autorisées, parsing
      du format `lockmaster_json`, agrégation ; `/metrics` (dont `lockmaster_target_*`) ; alertes d'exemple
- [ ] UI : panneau « cibles de publication » de la page Santé (génération active par canal, retard,
      dernière vérification, dérive, bouton « resynchroniser ») ; notification sur dérive ou échec
- [ ] Notifications e-mail + webhooks sortants signés ; SLA de revue
- [ ] Exemples CI `examples/ci/`

## M9 : Exploitation

Exigences `docs/11` : SEC-06 (rotation d'urgence + runbook + exercice e2e), SEC-16 (sauvegardes chiffrées et authentifiées, versionnement de la clé maîtresse), SEC-23 (bundles air-gap signés et épinglés), SEC-27 (migrations de schéma, rotation des clés importées). SEC-26 (S3) est reporté après la v1.

Reporté de M2 (revue du signataire) : le signataire refuse tout point de contrôle d'audit qui recule
(ADR-0009, amendement du 2026-12-19, suite). Écrire la procédure de reprise après un saut de `seq` signé
par une application compromise (les points suivants sont refusés : déni de service persistant, qu'aucune
opération du socket ne lève), et fixer le comportement de `backup/restore` face à une chaîne restaurée
qui diverge à des `seq` déjà signés (points refusés tant que la chaîne n'a pas dépassé le dernier `seq`
signé).

Reporté de M5 (revue de la re-signature, `docs/04` §2.5), à régler avec la rotation des clés de signature :
- re-signer un paquet déjà publié le remet en attente, et la base lui refuse alors l'entrée dans un second canal : une
  promotion demandée pendant ce temps échoue ;
- un échec définitif de cette nouvelle re-signature met en `error` un paquet déjà publié (par exemple si l'analyseur
  a été mis à jour depuis son approbation) : il faut décider de son sort, l'ancien artefact restant valable ;
- un malware trouvé pendant cette nouvelle re-signature fait passer le paquet à `rejected` (`malware`) sans le retirer
  de son canal ni republier : il reste servi, et `retirePackage` refuse ensuite (`PKG_STATE_CONFLICT`). Le job
  (`src/modules/pipeline/resign.ts`) devra passer par `retirePackage` pour un paquet présent dans un canal, de même
  quand une CVE aggravée le renvoie en revue (`#sendBackToReview`) ;
- une purge physique d'un paquet se heurte au trigger `decision is append-only`.

- [ ] `lockmaster backup/restore` (+ `--verify`), sauvegarde pré-migration automatique
- [ ] `lockmaster feeds export/import` et bundles de paquets (air-gap)
- [ ] Cible `rsync` (`publish/targets/rsync.ts`) : `lockmaster targets keygen/trust/check`, rrsync côté
      serveur ; e2e avec un conteneur sshd+rrsync+nginx, **preuve que la bascule des liens est
      atomique** (client en boucle pendant la publication) ; détection de dérive y compris dans
      `private/` (marqueur public ou htpasswd modifié -> alerte + republication)
- [ ] `lockmaster doctor` complet (dont : au moins un compte de secours actif avec MFA dans `admins-secours`,
      état des connecteurs d'annuaire) ; rotation de la clé maîtresse ; rotation des clés de signature
      avec période de transition testée en e2e
- [ ] Documentation utilisateur (`docs/guide/`) : installation .deb/.rpm/conteneur, premiers pas, CI

## M10 : Durcissement et version 1.0

Exigences `docs/11` : revue de **toutes** les exigences SEC-01 à SEC-30 (chacune fermée par son test), décision SEC-07 appliquée, SEC-24 (attestations SLSA, reproductibilité).

Reporté de M0 (seconde dérogation) : installer `lockmaster-repo` sur des hôtes Rocky 9 et 10 réels,
SELinux en mode `Enforcing`, et constater `httpd_sys_content_t` sur `/srv/lockmaster-repo`
(`ls -Zd`) ; puis cocher le critère de sortie de M0.

Reporté de M5 (arrêt des workers d'analyse) : passer à Node 24.24.1 ou plus dès sa sortie (correctif
nodejs/node#67507), avec les sommes signées de l'éditeur. Une fois cette version exigée partout (`engines` de
`package.json`, `packaging/versions.env`, CI), et `test/integration/pipeline/sandbox/stop-worker.test.ts` vert
sans elle, supprimer la protection `src/modules/pipeline/sandbox/zlib-gate.ts`.

- [ ] Fuzzing long sur tous les parseurs (30 min chacun) sans échec
- [ ] Revue de sécurité de tout le code sans constat bloquant ; checklist `docs/10-tests.md`
- [ ] Tests de charge : 100 000 paquets dans un dépôt, publication < 60 s, `apt update` < 2 s
- [ ] Livrables signés (cosign pour l'image, signature des .deb/.rpm), SBOM, notes de version
- [ ] Publication des paquets Lockmaster dans une instance Lockmaster (dogfooding)

---

## Couverture fonctionnelle (suivi)

| Fonction | Jalon | Pièges évités (`docs/00`) |
|---|---|---|
| Hébergement DEB/RPM/APK (nginx séparé) | M3, M5, M9 (cibles distantes) | S2 : rien n'est servi hors génération publiée ; G4 : aucune clé sur le serveur de dépôt |
| ClamAV bloquant | M4 | S4 : fail-closed |
| Grype + politique block/review/warn/allow, EPSS, KEV | M4 | S5, S6 : fail-closed, règles `review` par défaut |
| Signature Release / repomd | M3, M5 | G3 : vérifiée avant bascule |
| Signature APKINDEX et paquets RPM/APK | M5 | G1, G2 |
| RBAC 5 rôles | M6 | A2, A3 : rôle relu en base, portée par dépôt |
| Audit + export | M2, M6 | A7 : chaîné, append-only, vérifiable |
| Import amont + dépendances transitives | M7 | G5, G6 : signature et hash obligatoires |
| Miroir planifié | M7 | |
| API pour la CI | M3 (jetons), M6 | A4 : jetons d'API à portée et expiration |
| Statistiques de téléchargement | M8 | journaux nginx JSON reçus en syslog (facultatif) |
| Supervision santé, `/metrics` | M0, M8 | |
| Revue et promotion | M4, M8 | S1, S7, S8 : 4 yeux, plus de `force` |
| Snapshots, rétention | M8 | rétention cohérente avec les métadonnées publiées |
| Notifications e-mail / Slack / Teams | M8 | |
| MFA TOTP | M6 | A6 : anti-rejeu, limite de débit |
| OIDC et LDAPS Active Directory | M6 (OIDC et LDAPS Active Directory natifs, groupes locaux de secours) | A4 ; ADR-0010 : une panne de l'annuaire ne bloque pas l'exploitation |
| Air-gap | M9 | |

## Après la v1

- Cible de publication `s3` (`publish/targets/s3.ts`, SEC-26) : ordre d'écriture, politique de bucket
  refusant `private/`, e2e avec MinIO derrière nginx ; doit passer `publish-target.contract.ts`.
- `KeyStore` PKCS#11 (HSM) pour le signataire, si le besoin est confirmé.
