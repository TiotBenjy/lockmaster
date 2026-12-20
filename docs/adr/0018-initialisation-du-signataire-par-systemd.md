# ADR-0018 : Le signataire s'initialise au démarrage de son service, sa clé maîtresse est créée par `lockmaster init`

- Statut : proposé
- Date : 2026-12-19, révisé le 2026-12-20 (abandon d'`ExecStartPre=`, défaut de systemd 252-el9)
- Remplace la conséquence d'ADR-0009 « `lockmaster init` initialise aussi le signataire (sous son
  compte) » ; complète ADR-0012 (clé maîtresse transmise par `LoadCredential=`) pour le signataire

## Contexte

ADR-0009 prévoyait que `lockmaster init`, lancé en root sur une installation par paquets, initialise
aussi le signataire « sous son compte » : clé maîtresse du signataire et base `signer.db`. Or
l'application ne peut ni importer `src/signer/` (règle de couches, ADR-0009) ni lancer un autre
binaire que `grype` et `rsync` (invariant 3). Relancer `lockmaster signer init` sous l'UID de
`lockmaster-signer` depuis `lockmaster init` est donc impossible sans exception.

Par ailleurs, ADR-0012 a placé la clé maîtresse de l'application en `root:root` 0400, transmise au
service par `LoadCredential=` ; il annonçait le même traitement pour la clé du signataire en M2
(`docs/09`, report de SEC-29). Jusqu'ici, `signer init` créait cette clé lui-même, sous son compte :
elle restait lisible par tout processus du compte `lockmaster-signer`, hors de son unité.

La première version de cet ADR faisait lancer `signer init` par l'unité du signataire
(`ExecStartPre=`). Le test d'installation l'a rendu inapplicable : sous Rocky 9 (systemd 252-79.el9),
le dossier des credentials passe de `0550` avec ACL pendant `ExecStartPre` à `0500` (masque d'ACL
vide) pour `ExecStart` ; `signer serve` ne peut plus lire la clé et sort en 78 (`PATH_UNRESOLVABLE`,
EACCES). Reproduit en conteneur Podman avec une unité minimale (`LoadCredential=`, `User=`,
`ExecStartPre=` et `ExecStart=`), avec ou sans `PrivateUsers=yes` ; sans `ExecStartPre=`, la lecture
réussit. Absent sous Rocky 10 (systemd 257) et Debian 12 (systemd 252 de Debian).

## Décision

Paquets .deb et .rpm :
1. `lockmaster init` (root) crée la clé maîtresse du signataire `/etc/lockmaster-signer/master.key`
   en `root:root` 0400, sans jamais la remplacer. L'application crée cette clé mais **ne la lit
   jamais** (elle déchiffre toutes les clés de signature) : d'une clé existante, elle ne contrôle que
   les métadonnées (`lstat`) : fichier ordinaire, propriétaire root, aucun droit pour le groupe ni
   « others », taille de 44 ou 45 octets (32 octets en base64). Lien symbolique, dossier parent non
   sûr (lien, propriétaire autre que root, modifiable par le groupe ou « others ») ou droits trop
   larges sont refusés ; l'erreur indique la remise en conformité (`chown root:root`, `chmod 0400`)
   pour une clé de l'ancien format. Le chemin est fixe dans le code de l'application (elle ne lit pas
   `signer.toml`) ; aucune option de la CLI ne le change (les tests l'injectent). Si `master.key.cred`
   existe (clé chiffrée par le drop-in d'exemple, clé en clair supprimée), aucune clé en clair n'est
   recréée.
2. `lockmaster-signer.service` reçoit la clé par
   `LoadCredential=master.key:/etc/lockmaster-signer/master.key`, avec
   `Environment=LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE=%d/master.key`. L'unité n'a pas
   d'`ExecStartPre=`.
3. `lockmaster signer serve` s'initialise lui-même à chaque démarrage, dans la même unité et de façon
   idempotente : il lit et valide d'abord la clé transmise par systemd, puis crée le dossier de
   données (0700) et `signer.db` s'ils manquent, marque et migre la base. Il ne crée jamais de clé.
   Clé absente, illisible ou invalide : sortie 78 avec un message qui renvoie à `sudo lockmaster init`
   (clé absente), sans aucune base créée.
4. Ordre d'installation : `systemctl enable --now lockmaster-signer.socket`, puis `lockmaster init`,
   puis `systemctl enable --now lockmaster`. L'activation par socket démarre le service à la première
   connexion ; `lockmaster init` parle ensuite au signataire par le socket (clé d'audit).
5. `lockmaster signer init` reste une commande (dev, conteneurs) : mêmes règles (jamais de base sans
   clé lisible), et il crée la clé si elle manque et que son dossier le permet. Lancé à la main sur une
   installation par paquets, il le dit clairement (code 78) : clé absente et impossible à créer ->
   « lancer sudo lockmaster init » ; clé présente mais illisible (root:root 0400) -> la clé n'est
   lisible que par systemd, la base est initialisée au démarrage de l'unité.
6. Boucle de redémarrage bornée : `Restart=on-failure`, `RestartSec=5s`,
   `RestartPreventExitStatus=78`, et dans `[Unit]` `StartLimitIntervalSec=60s` avec
   `StartLimitBurst=5`, de sorte qu'un échec d'une autre nature laisse l'unité en échec au lieu de la
   relancer indéfiniment.
7. Chiffrement : drop-in d'exemple
   `/usr/share/doc/lockmaster/examples/signer-master-key-credential.conf` (`LoadCredential=` vidé puis
   `LoadCredentialEncrypted=`), signalé par `lockmaster init`, comme pour l'application (ADR-0012).

Conteneurs (compose, quadlets) : rien ne change. La clé est un secret monté, lisible par l'UID du
conteneur du signataire ; `signer serve` initialise la base au démarrage, et `signer init` reste
disponible (`compose run --rm signer signer init`, `docs/08` §3, `deploy/quadlet/README.md`).

## Justification

- Aucune exception à l'invariant 3 : l'application ne lance aucun processus et n'importe pas
  `src/signer/`. C'est systemd (root) qui lance le signataire sous son compte.
- La clé du signataire n'est plus lisible par le compte `lockmaster-signer` hors de son unité, ce que
  SEC-29 demandait déjà pour celle de l'application, et l'application ne la charge jamais en mémoire.
- Un seul processus par démarrage : pas de dépendance au traitement des credentials entre deux
  commandes de la même unité, qui varie selon la version de systemd.
- Une mise à jour du paquet qui ajoute une migration de `signer.db` s'applique au redémarrage du
  service, sans étape manuelle.

## Alternatives écartées

- **`ExecStartPre=lockmaster signer init`** (première version de cet ADR) : cassée par le défaut de
  systemd 252-el9 décrit plus haut.
- **Unité `oneshot` dédiée** (`lockmaster-signer-init.service`, avec son propre `LoadCredential=`) :
  une unité de plus à durcir et à ordonner, pour ce que `serve` fait en quelques lignes.
- **Exception à l'invariant 3** : `lockmaster init` relancerait le bundle (`lockmaster signer init`)
  sous l'UID de `lockmaster-signer` (`execFile` avec `uid`/`gid`). Ouvre une seconde voie d'exécution
  de binaire en root, pour un gain que systemd apporte déjà.
- **Lanceur shell** (script de paquet appelant `runuser -u lockmaster-signer -- lockmaster signer
  init`) : déplace la même exception dans un script, hors des tests et de la revue du code TypeScript.
- **Clé du signataire créée par `signer init` sous son compte** (situation précédente) : la clé reste
  lisible par tout processus du compte `lockmaster-signer`.

## Conséquences

- `lockmaster init` doit être lancé **après** l'activation du socket du signataire ; `postinstall`,
  `docs/08` §1 et `test/deliverables/packages.sh` suivent cet ordre.
- Une clé du signataire absente fait échouer l'unité avant `ExecStart` (`LoadCredential=` d'un fichier
  absent : code 243, fail closed). Tant que `lockmaster init` n'a pas été lancé, une connexion au
  socket fait échouer le service.
- Clé invalide : `signer serve` sort en 78 dans `ExecStart`. Constaté dans `packages.sh` (Debian 12,
  Rocky 9 et 10, 2026-12-20) : `NRestarts` reste à 0 (`RestartPreventExitStatus=78` s'applique bien à
  un 78 d'`ExecStart`) et aucune base n'est créée. La connexion restée dans la file du socket relance
  pourtant le service (activation par socket, et non `Restart=`) : 5 démarrages en une seconde environ,
  puis `StartLimitBurst` arrête la boucle ; le service finit `failed` et le socket
  `failed (service-start-limit-hit)`, encore dans cet état 15 s plus tard. Une fois la clé corrigée :
  `systemctl reset-failed lockmaster-signer.socket lockmaster-signer.service` puis
  `systemctl restart lockmaster-signer.socket` (`docs/08` §1).
- `PrivateUsers=yes` ne gêne pas la lecture du credential : root reste projeté sur root dans l'espace
  de noms du service, et systemd pose le fichier en `root:root` 0400 avec une ACL de lecture pour le
  compte du service (vu `-r--r-----+ 0 0`). `readSecretFile` l'accepte sans être relâché.
- Mise à jour d'une installation dont la clé du signataire a l'ancien format (`lockmaster-signer`
  0400, ou `root:lockmaster-signer` 0440) : `lockmaster init` la refuse et indique les commandes à
  lancer (`docs/08` §1).
- En conteneur Podman rootless sur un hôte SELinux en mode `Enforcing` (Fedora), `PrivateUsers=yes`
  avec `ProtectKernelTunables=yes` échoue à monter `/proc/kcore` (226/NAMESPACE). Limite de
  l'environnement de test : `packages.sh` lance son seul conteneur systemd avec
  `--security-opt label=disable` ; l'unité livrée garde son durcissement.
- À constater sur un hôte Rocky 9 réel (le conteneur ne monte pas de système de fichiers propre par
  unité), avec le constat SELinux reporté en M10.
- `lockmaster doctor` (M9) signalera une clé du signataire en clair sans drop-in de chiffrement.
- Documents mis à jour : `docs/02` (§3.3, §3.7 bis), `docs/06`, `docs/08` (§1, §4 bis), `docs/11`
  (SEC-29), ADR-0012, `deploy/signer.example.toml`. Le renvoi depuis ADR-0009 est ajouté à
  l'intégration. Tests : `test/unit/packaging/systemd-units.test.ts`,
  `test/unit/cli/signer-master-key.test.ts`, `test/security/SEC-29-signer-master-key.test.ts`,
  `test/security/SEC-07-init-root.test.ts`, `test/integration/signer/signer-init.test.ts`,
  `test/integration/signer/signer.test.ts`, `test/deliverables/packages.sh`.
