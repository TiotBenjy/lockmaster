# ADR-0018 : Le signataire est initialisé par son unité systemd, sa clé maîtresse par `lockmaster init`

- Statut : proposé
- Date : 2026-12-19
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

## Décision

Paquets .deb et .rpm :
1. `lockmaster init` (root) crée la clé maîtresse du signataire `/etc/lockmaster-signer/master.key`
   en `root:root` 0400, sans jamais la remplacer : clé existante conservée si c'est un fichier
   ordinaire de root, lisible par root seul (ni groupe ni « others ») ; lien symbolique, dossier
   parent non sûr (lien, propriétaire autre que root, modifiable par le groupe ou « others ») ou
   droits trop larges refusés. Le chemin est fixe dans le code de l'application (elle ne lit pas
   `signer.toml`) ; l'option `--signer-master-key` ne sert qu'aux tests. Si `master.key.cred` existe
   (clé chiffrée par le drop-in d'exemple, clé en clair supprimée), aucune clé en clair n'est recréée.
2. `lockmaster-signer.service` reçoit la clé par
   `LoadCredential=master.key:/etc/lockmaster-signer/master.key`, avec
   `Environment=LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE=%d/master.key`.
3. La même unité lance `ExecStartPre=/usr/bin/lockmaster signer init --config /etc/lockmaster-signer/signer.toml`
   à chaque démarrage : idempotent, il vérifie la clé transmise par systemd, crée ou migre
   `signer.db`. Le signataire est donc initialisé par son unité, sous son compte et dans son bac à
   sable systemd, et non par `lockmaster init`.
4. Ordre d'installation : `systemctl enable --now lockmaster-signer.socket`, puis `lockmaster init`,
   puis `systemctl enable --now lockmaster`. L'activation par socket démarre le service (donc
   `signer init`) à la première connexion ; `lockmaster init` parlera ensuite au signataire par le
   socket (clés de dépôt et d'audit, autre branche de M2).
5. `lockmaster signer init` lancé à la main sans clé lisible le dit clairement (code 78) : clé absente
   et impossible à créer -> « lancer sudo lockmaster init » ; clé présente mais illisible (root:root
   0400) -> la clé n'est lisible que par systemd, `signer init` s'exécute au démarrage de l'unité.
6. Chiffrement : drop-in d'exemple
   `/usr/share/doc/lockmaster/examples/signer-master-key-credential.conf` (`LoadCredential=` vidé puis
   `LoadCredentialEncrypted=`), signalé par `lockmaster init`, comme pour l'application (ADR-0012).

Conteneurs (compose, quadlets) : rien ne change. La clé est un secret monté, lisible par l'UID du
conteneur du signataire, et `signer init` se lance par `compose run --rm signer signer init` ou
`podman run ... signer init` (`docs/08` §3, `deploy/quadlet/README.md`).

## Justification

- Aucune exception à l'invariant 3 : l'application ne lance aucun processus et n'importe pas
  `src/signer/`. C'est systemd (root) qui lance `signer init` sous le bon compte.
- La clé du signataire n'est plus lisible par le compte `lockmaster-signer` hors de son unité, ce que
  SEC-29 demandait déjà pour celle de l'application.
- `signer init` tourne avec exactement le bac à sable de `signer serve` (`ProtectSystem=strict`,
  `PrivateUsers=yes`, aucun réseau) et voit la clé au même chemin.
- Une mise à jour du paquet qui ajoute une migration de `signer.db` s'applique au redémarrage du
  service, sans étape manuelle.

## Alternatives écartées

- **Exception à l'invariant 3** : `lockmaster init` relancerait le bundle (`lockmaster signer init`)
  sous l'UID de `lockmaster-signer` (`execFile` avec `uid`/`gid`). Ouvre une seconde voie d'exécution
  de binaire en root, pour un gain que systemd apporte déjà.
- **Lanceur shell** (`/usr/bin/lockmaster` ou script de paquet appelant `runuser -u lockmaster-signer
  -- lockmaster signer init`) : déplace la même exception dans un script, hors des tests et de la
  revue du code TypeScript, et dépend de `runuser`/`su` selon la distribution.
- **Clé du signataire créée par `signer init` sous son compte** (situation précédente) : la clé reste
  lisible par tout processus du compte `lockmaster-signer`.

## Conséquences

- `lockmaster init` doit être lancé **après** l'activation du socket du signataire ; `postinstall`,
  `docs/08` §1 et `test/deliverables/packages.sh` suivent cet ordre.
- Une clé du signataire absente fait échouer l'unité avant `ExecStartPre` (`LoadCredential=` d'un
  fichier absent : code 243, fail closed). Tant que `lockmaster init` n'a pas été lancé, une connexion
  au socket fait échouer le service.
- Un échec de `signer init` en `ExecStartPre` (base invalide, migration refusée) empêche `signer serve`
  de démarrer : fail closed, cause dans `journalctl -u lockmaster-signer`. Avec `Restart=on-failure`
  et `RestartSec=5s`, un échec au démarrage (constaté avec le code 226 en conteneur) est relancé
  toutes les 5 s sans atteindre `StartLimitBurst` ; que `RestartPreventExitStatus=78` arrête la boucle
  pour un 78 de `ExecStartPre` n'est pas vérifié. Sans danger (rien n'est signé), mais bruyant.
- `PrivateUsers=yes` ne gêne pas la lecture du credential : root reste projeté sur root dans l'espace
  de noms du service, et systemd pose le fichier en `root:root` 0400 avec une ACL de lecture pour le
  compte du service (vu `-r--r-----+ 0 0`). `readSecretFile` l'accepte sans être relâché (constaté sur
  Debian 12 : `signer init` en `ExecStartPre`, puis `ping` servi).
- Point ouvert, constaté en conteneur Podman rootless (2026-12-19) : sous Rocky 9 (systemd
  252-79.el9), le dossier des credentials passe de `0550+ACL` en `ExecStartPre` à `0500` (masque
  d'ACL vide) pour `ExecStart` ; `signer serve` ne peut plus lire la clé et sort en 78
  (`PATH_UNRESOLVABLE`, EACCES). Reproduit avec une unité minimale (`LoadCredential=`, `User=`,
  `ExecStartPre=` et `ExecStart=`), avec ou sans `PrivateUsers=yes` ; absent sous Rocky 10
  (systemd 257) et Debian 12 (systemd 252). À vérifier sur un hôte Rocky 9 réel (le conteneur ne
  monte pas de système de fichiers propre par unité) ; si le défaut s'y confirme, il faut sortir
  `signer init` de l'unité du signataire (unité `oneshot` dédiée avec son propre `LoadCredential=`,
  ou initialisation par `signer serve` lui-même), par un amendement de cet ADR.
- En conteneur Podman rootless sur un hôte SELinux en mode `Enforcing` (Fedora), l'unité ne démarre
  pas du tout : `PrivateUsers=yes` avec `ProtectKernelTunables=yes` échoue à monter `/proc/kcore`
  (226/NAMESPACE) ; le même conteneur avec `--security-opt label=disable` démarre. Limite de
  l'environnement de test, pas de l'unité : `packages.sh` n'est pas modifié pour la contourner.
- `lockmaster doctor` (M9) signalera une clé du signataire en clair sans drop-in de chiffrement.
- Documents mis à jour : `docs/02` (§3.3, §3.7 bis), `docs/08` (§1, §4 bis), `docs/11` (SEC-29),
  `deploy/signer.example.toml`. Le renvoi depuis ADR-0009 est ajouté à l'intégration. Tests :
  `test/unit/packaging/systemd-units.test.ts`, `test/unit/cli/signer-master-key.test.ts`,
  `test/security/SEC-29-signer-master-key.test.ts`, `test/integration/signer/signer-init.test.ts`,
  `test/deliverables/packages.sh`.
