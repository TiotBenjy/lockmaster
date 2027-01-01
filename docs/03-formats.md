# 03 : Formats APT, RPM, APK : lecture, métadonnées, signature

Tout est implémenté en TypeScript dans `src/formats/`. Aucun outil système n'est invoqué.
Les chemins publiés ci-dessous sont relatifs à `public/` sur une cible de publication et servis
par nginx sous le `public_url` de la cible (ADR-0003, ADR-0008) : `https://repo.example.com`
dans les exemples. Les clés publiques sont toutes publiées sous `/keys/`.
Chaque parseur prend un flux ou un `Buffer` **non fiable** et applique les limites de
`src/formats/common/limits.ts` (voir `docs/02-securite.md` §Parsing).

Spécifications de référence (à consulter, ne pas deviner) :

- Debian : <https://wiki.debian.org/DebianRepository/Format>, `deb(5)`, `deb-control(5)`,
  `deb-version(7)`, Debian Policy §5 (champs de contrôle).
- RPM : <https://rpm-software-management.github.io/rpm/manual/format.html> (format v4),
  `rpmvercmp` (`rpmio/rpmvercmp.c`), createrepo_c pour le schéma `repodata`
  (namespaces `http://linux.duke.edu/metadata/common`, `.../rpm`, `.../filelists`, `.../other`, `.../repo`).
- Alpine : `apk-v2(5)` (format v2 : 2 ou 3 flux gzip concaténés), `apk-package(5)`
  pour les champs `.PKGINFO`, `apk-repositories(5)`, `abuild-sign`.
- Lecture utile : implémentations natives de Gitea (`modules/packages/{debian,rpm,alpine}`,
  `services/packages/{debian,rpm,alpine}`, licence MIT) : **comprendre**, ne pas copier sans
  attribution. Forgejo contient le même code mais est sous GPL-3.0+ depuis la v9 : ne pas
  s'en inspirer ligne à ligne.

---

## 1. Concepts communs

Type défini dans `src/domain/package.ts`, produit par chaque implémentation de `PackageFormat`
(`src/formats/package-format.ts` : `parse`, `innerStreams` pour l'antivirus, `compareVersions`) :

```ts
type PackageFormatName = 'deb' | 'rpm' | 'apk';
type VersionOperator = 'lt' | 'le' | 'eq' | 'ge' | 'gt';  // normalisé depuis << <= = >= >>, LT..., < ...
interface Relation { name: string; operator?: VersionOperator; version?: string; qualifier?: string }
type RelationGroup = Relation[];  // alternatives : une seule suffit

interface ParsedPackage {
  format: PackageFormatName;
  name: string;          // validé par regex de format
  version: string;       // version complète telle qu'écrite, validée par la grammaire du format
  arch: string;          // amd64 | arm64 | all | x86_64 | aarch64 | noarch | x86_64(apk) ...
  size: number;
  digests: { sha256: string; sha512: string; sha1: string; md5: string }; // md5/sha1 : compat. métadonnées
  control: Record<string, string>; // champs bruts nécessaires à la régénération des métadonnées
  depends: RelationGroup[];        // Pre-Depends puis Depends en Debian
  provides: Relation[]; conflicts: Relation[]; // conflicts = Conflicts + Breaks en Debian
  replaces: Relation[];  // Replaces (deb), Obsoletes (rpm), replaces (apk) : signal SEC-02
  files?: string[];      // RPM : liste des fichiers (filelists) ; deb/apk : non requis
  index?: PackageIndex;  // RPM : données propres à l'index du dépôt (§3.3), src/domain/package-index.types.ts
  sourceName?: string; sourceVersion?: string; // pour le matching CVE (paquet source)
  maintainerScripts: string[]; // noms des scripts présents (preinst, %post, .pre-install...)
}
```

Un **dépôt** (`repository`) a un format, un nom (`debian-bookworm`, `rocky-9`, `alpine-3.20`),
une distribution cible (utilisée pour le SBOM : `debian-12`, `rocky-9`, `alpine-3.20`) et des
**canaux** (ex. `testing`, `stable`). Chaque canal est publié séparément.

Comparaison de versions : trois implémentations pures, testées contre des tables de vecteurs :
`compareDebVersion` (algorithme `deb-version(7)`, `~` < vide < tout), `rpmvercmp` + epoch/release,
`compareApkVersion` (suffixes `_alpha` < `_beta` < `_pre` < `_rc` < (rien) < `_cvs` < `_svn` < `_git` < `_hg` < `_p`, puis `-rN`).
Les vecteurs de test viennent des suites officielles (dpkg `t/`, rpm `tests/rpmvercmp.at`,
apk-tools `test/version.data`) : copier les fichiers de données de test avec leur licence.

---

## 2. Debian / APT

### 2.1 Lecture d'un `.deb`

1. Archive `ar` : magie `!<arch>\n`, entrées 60 octets d'en-tête. Ordre attendu :
   `debian-binary` (contenu `2.0\n`), `control.tar[.gz|.xz|.zst]`, `data.tar[.gz|.xz|.zst|.bz2]`.
   Rejeter toute autre entrée sauf `_gpg*` (signatures debsig, ignorées).
2. `control.tar.*` : décompresser **en flux borné** (<= 10 MiB décompressé), lire `./control`
   (obligatoire), noter la présence de `preinst`, `postinst`, `prerm`, `postrm`, `config`,
   `triggers`. Rejeter liens symboliques/durs et chemins absolus dans `control.tar`.
3. `data.tar.*` : jamais extrait et inutile pour publier, mais décompressé en flux pour l'antivirus
   (SEC-01). Pendant cette même lecture, l'inventaire des entrées est **obligatoire** (pas une
   option) : fichiers setuid/setgid, périphériques, fichiers world-writable, capacités et autres
   attributs étendus (hors `user.*` : ACL, label SELinux), propriétaire ou groupe modifiable autre que
   root (hors `/home`, `/srv`, `/tmp`, `/var`), chemins sensibles (ou dossiers qui en contiennent)
   modifiables par le groupe ou par tous, bit collant ou non, dossiers partagés (`/`, `/bin`, `/etc`,
   `/lib`, `/usr`, `/usr/bin`, `/usr/lib`, `/usr/lib64`, `/usr/sbin`, `/usr/share`, `/var`) livrés sans
   lecture ni traversée pour tous (un des bits 0555 manque), et chemins qui s'exécutent ou se lisent en
   root sans script mainteneur. La liste de ces chemins est dans `src/formats/common/sensitive-paths.ts`
   : tâches planifiées et exécution à la connexion (`/etc/cron*`, `/etc/periodic/`, `/etc/profile*`,
   `/etc/update-motd.d/`, `/etc/logrotate*`), comptes et élévation (`/etc/passwd`, `/etc/shadow`,
   `/etc/sudoers*`, `/etc/doas*`, `/etc/pam.d/`), éditeur de liens, noyau, systemd, udev et D-Bus
   (`/etc/ld.so.preload`, `tmpfiles.d`, `sysusers.d`, `sysctl*`, `binfmt.d`, `/lib/modules`, unités),
   démarrage (`/boot/`, `/etc/kernel/`, initramfs, `/etc/grub.d/`, `/etc/default/`), gestionnaires de
   paquets (`/etc/apt/`, `/var/lib/dpkg/`, `/usr/lib/rpm/`, `/lib/apk/`, `/usr/sbin/policy-rc.d`),
   confiance TLS (`/etc/ssl/`, `/etc/pki/`) et `/usr/local/`. Ce sont des faits de la règle intégrée
   `sensitive-content` (SEC-02, `docs/04`).
   Effet du mode d'un dossier partagé, constaté le 2027-01-01 : rpm et dnf appliquent celui de `/` (un paquet
   sans script rend l'hôte illisible hors de root, `test/e2e/formats/rpm-root-mode.test.ts`) et refusent les
   autres, en conflit avec `filesystem` ; apk applique les autres (`test/e2e/formats/apk-directory-modes.test.ts`)
   et garde celui de `/` ; dpkg
   garde le mode d'un dossier existant. Aucun paquet officiel n'est signalé : 42 603 RPM (corpus de §3.1 et
   paquets de débogage), 4 500 APK et 4 000 deb tirés au hasard.
   Même inventaire pour les fichiers d'un RPM et le membre données d'un APK. Réalisation : M4
   (décision de la revue de sécurité du parseur deb, 2026-10-26). Le flux interne qui décrit les
   fichiers installés porte l'inventaire (`InnerStream.inventory`), disponible seulement une fois le
   flux lu en entier sans erreur :
   - `data.tar` (deb, APK) : en-têtes tar lus en flux (`src/formats/common/tar-stream.ts`), mêmes règles
     que pour `control.tar`, plus les clés pax des fichiers installés : `SCHILY.xattr.*` et
     `LIBARCHIVE.xattr.*` (seul le nom est gardé ; `security.capability` marque une capacité) et
     `APK-TOOLS.checksum.*` (abuild-tar `--hash`). Après la fin d'archive, seuls des zéros. Fin d'archive
     exigée pour un `.deb`, facultative pour un APK (le membre gzip borne le flux). Refusés : un nom qui
     commence par un octet nul (apk-tools y voit un bloc de fin et lit les données comme un en-tête
     caché), un propriétaire dans un en-tête pax global, un lien dur dont la cible n'est pas un fichier
     ordinaire déjà installé par le paquet (dpkg et apk appliquent le mode du lien à l'inode partagé :
     le lien cumule ses bits et ceux de la cible). Le propriétaire est root seulement si l'en-tête
     ustar et le pax le disent tous les deux (nom et identifiant) ;
   - RPM : en-tête, pas le payload, car rpm installe avec le mode, la cible et les capacités de l'en-tête
     (`lib/fsm.c`). `FILEMODES` (bits `S_IFMT` compris), `FILELINKTOS` (1036), `FILEUSERNAME` (1039),
     `FILEGROUPNAME` (1040) et `FILECAPS` (5010, texte libcap, absent si aucun fichier n'a de capacité)
     comptent chacun un élément par fichier de `BASENAMES`, sinon refus ; type de fichier inconnu (socket)
     refusé. Les `%ghost` sont inventoriés. Les liens sont relevés avant les autres entrées (en-tête
     forgé non trié).
   - Limites : `maxInstalledFiles` entrées et autant d'en-têtes étendus (500 000), chemin de 4096 octets
     au plus, 192 Mio gardés pour résoudre les liens (256 octets par entrée plus son chemin ; rien pour
     un RPM, qui n'a pas de lien dur). Un en-tête dont uid ou gid n'est pas en octal (base 256 d'un uid
     au-delà de 2097151) est refusé.
   - Python : les `.pth` d'un dossier de modules, `sitecustomize.py` et `usercustomize.py` (exécutés au
     démarrage de tout interpréteur, dont unattended-upgrade et dnf en root) et les greffons dnf sont des
     chemins sensibles, par motif (`sensitive-paths.ts`), comme tout module qui passerait devant le vrai
     dans `sys.path` : `.py`, `.pyc`, `.so` ou sous-dossier dans `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`
     (dossier du script lancé), et toute entrée de `/usr/lib*/python3*/` hors de `site-packages` et
     `dist-packages` (bibliothèque standard, `lib-dynload`).
4. Parser `control` (format RFC 822 Debian : champs, continuation par espace, ` .` = ligne vide).
   Champs requis : `Package`, `Version`, `Architecture`, `Maintainer`, `Description`.
   Regex `Package` : `^[a-z0-9][a-z0-9+.-]+$`. `Architecture` dans la liste du dépôt ou `all`.
5. Champs réservés refusés dans `control` (quelle que soit la casse) : ceux que l'archive écrit
   elle-même dans `Packages` (`Filename`, `Size`, `MD5sum`, `SHA1`, `SHA256`, `SHA512`,
   `Description-md5`) et ceux de la base de statut de dpkg (`Status`, `Config-Version`, `Conffiles`).
   `Packages` se construit à partir d'une liste de champs autorisés, jamais par recopie du contrôle,
   et toute recherche de champ y est insensible à la casse (M3).

### 2.2 Arborescence publiée (par canal)

```
/apt/<repo>/                               <- URL donnée aux clients (serveur de dépôt)
  dists/<suite>/ -> lien vers _gen/<suite>/<N>/  (bascule atomique, ADR-0003)
  dists/<suite>/InRelease                  (suite = nom du canal, ex. stable ; Codename = codename distro)
  dists/<suite>/Release
  dists/<suite>/Release.gpg
  dists/<suite>/<component>/binary-<arch>/Packages{,.gz}
  dists/<suite>/<component>/binary-<arch>/by-hash/SHA512/<hash>
  pool/<component>/<prefix>/<source>/<name>_<version-sans-epoch>_<arch>.deb   fichier immuable
/keys/lockmaster-<repo>-archive-keyring.gpg     (clé publique du dépôt, binaire, pour Signed-By)
/keys/lockmaster-<repo>-archive-keyring.asc     (armure)
```

Un trousseau par dépôt, jamais un trousseau commun : un client dont `Signed-By` pointerait vers un
fichier contenant toutes les clés accepterait pour un dépôt la signature de la clé d'un autre (SEC-05).

`Packages` non compressé est toujours listé dans `Release`, même si seul `Packages.gz` est lu : apt
ignore sans message un index dont la forme non compressée n'est pas listée (vérifié sur apt 2.6 et
3.0). by-hash : apt ne demande que l'algorithme le plus fort listé dans `Release` (ici SHA512) ; chaque
génération contient aussi les index des générations précédentes conservées, pour qu'un client qui a lu
l'ancien `InRelease` trouve encore ses index après la bascule. Pas de `binary-<arch>/Release` (aucun
usage côté apt).

`<prefix>` = première lettre du paquet source, ou `libX` pour les `lib*`. `binary-all` :
les paquets `Architecture: all` sont listés dans **chaque** `binary-<arch>` (comportement attendu
par apt) et `Release` déclare `Architectures: amd64 arm64` sans `all` sauf configuration.

### 2.3 Fichier `Packages`

Une strophe par paquet : les champs de `control` d'une liste autorisée, dans un ordre fixe (apt ignore
l'ordre des champs), sans `Essential`, `Protected` ni `Important`,
plus `Filename`, `Size`, `MD5sum`, `SHA1`, `SHA256`, `SHA512`. Strophes séparées par une ligne
vide, triées par (nom, version). Génération déterministe (même entrée -> mêmes octets).

### 2.4 `Release` / `InRelease`

Champs : `Origin`, `Label` (= `repository.origin_label`, uniques par dépôt, `Label` inclut le canal ;
ils servent à l'épinglage client, SEC-02/SEC-05), `Suite`, `Codename`, `Version`?, `Date` (RFC 2822 UTC),
`Valid-Until` (Date + `valid_until_days`, défaut **7 j**, renouvelé par republication
planifiée à mi-validité, `docs/06` §3),
`Architectures`, `Components`, `Description`, `Acquire-By-Hash: yes`,
`Signed-By: <empreinte>` (optionnel, non écrit : sans effet quand la source a son propre `Signed-By`),
puis `SHA256:` et `SHA512:` (MD5Sum et SHA1 ne sont pas jugés sûrs par apt) listant
chaque fichier d'index avec taille et chemin relatif. `InRelease` = signature OpenPGP **en clair**
(cleartext) de `Release` ; `Release.gpg` = signature détachée armurée. Le moteur de publication
**vérifie** les deux signatures avec la clé publique avant de basculer la génération.

### 2.5 Configuration client (affichée par l'UI)

Principes communs aux trois formats (SEC-02, SEC-03, SEC-05) :
- **La clé publique est installée hors bande** (gestion de configuration, image de base), jamais
  téléchargée depuis le serveur de dépôt sur une machine de production. L'UI affiche l'**empreinte**
  et une commande de vérification ; `/keys/` sur nginx ne sert qu'à l'amorçage manuel, avec avertissement.
- **Une clé par dépôt** : la clé d'un dépôt ne valide que ce dépôt.
- **Épinglage** : un dépôt interne ne peut pas remplacer un paquet de la distribution sur le client,
  même s'il publie une version plus haute.

```
# /etc/apt/sources.list.d/lockmaster-debian-bookworm.sources  (format deb822)
Types: deb
URIs: https://repo.example.com/apt/debian-bookworm
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/lockmaster-debian-bookworm-archive-keyring.asc   # déposé par la gestion de configuration
# Empreinte attendue : affichée par l'UI ; vérifier avec
#   gpg --show-keys --with-fingerprint /usr/share/keyrings/lockmaster-debian-bookworm-archive-keyring.asc

# /etc/apt/preferences.d/lockmaster-debian-bookworm.pref   (épinglage, SEC-02)
Package: *
Pin: release o=<Origin du dépôt>,l=<Origin du dépôt> *
Pin-Priority: 100

Package: <motifs repository.allowed_names, séparés par des espaces>
Pin: release o=<Origin du dépôt>,l=<Origin du dépôt> *
Pin-Priority: 500
```

Ne jamais configurer `Check-Valid-Until=no` ni `trusted=yes`.

Détails vérifiés sur apt 2.6 (Debian 12) et 3.0 (Debian 13) :
- **L'extension `.pref` est obligatoire.** apt ignore les fichiers de `preferences.d` qui ont une autre
  extension. `lockmaster-debian-12.5` en aurait une (`.5`), et le dépôt resterait à la priorité 500 pour tous
  ses paquets.
- **L'épinglage porte sur l'Origin et sur le Label** (`<Origin> <canal>`, §2.4). L'Origin seule toucherait
  aussi une distribution de même Origin : avec `o=Debian` à 100, les paquets de Debian y tombent aussi, et un
  paquet du dépôt de version plus haute devient candidat. L'étoile du Label couvre tous les canaux : si le
  serveur sert le `Release` signé d'un autre canal, les priorités restent 100 et 500. L'Origin d'une
  distribution connue est en outre refusée à la création du dépôt (`REPO_ORIGIN_RESERVED`).
- La clé est rendue en armure (`.asc`) : c'est du texte, que `Signed-By` accepte d'après l'extension.
- Les motifs de `allowed_names` n'ont que `*` de spécial : les autres caractères spéciaux d'apt et de dnf
  (`?`, `[`, `/regex/`, la virgule) sont refusés à la création du dépôt. apt ne compare un motif qu'au nom
  du paquet ; dnf le compare aussi à la version et à l'architecture (§3.5).

**Motifs absents, qui couvrent tout (`*`), ou que dnf lirait trop largement (§3.5)** : aucune configuration
apt ou dnf n'est rendue (erreur `CLIENT_SETUP_NOT_PINNED`). Un `includepkgs=` vide signifie « tous les
paquets » pour dnf, et un champ `Package` vide fait échouer la lecture des préférences apt. Un dépôt apk
reste épinglé par son étiquette.

Avec authentification de dépôt (nginx `auth_basic`, ADR-0008) : `/etc/apt/auth.conf.d/lockmaster-<repo>.conf`
(`machine https://repo.example.com/apt/<repo>/`, `login ...`, `password ...`, mode 0600). Le protocole est
écrit, car sans lui apt n'envoie pas les identifiants en http. La barre finale compte aussi : apt compare des
débuts de chemin, et `/apt/a` enverrait les identifiants à `/apt/ab`. dnf : `username=`/`password=` dans le
`.repo`, en mode 0600 ; apk : identifiants dans l'URL du dépôt (`https://user:secret@...`), fichier en 0600.

---

## 3. RPM / DNF

### 3.1 Lecture d'un `.rpm`

1. **Lead** 96 octets (magie `ED AB EE DB`, version 3.0). Ignorer le contenu, valider la magie.
2. **Signature header** (magie `8E AD E8 01`, nindex, hsize, index[16 o x n], store), aligné
   sur 8 octets. Tags utiles : `SIZE`(1000), `MD5`(1004), `SHA1HEADER`(269), `SHA256HEADER`(273),
   `RSAHEADER`(268), `PGP`(1002), `DSAHEADER`(267), et le tag de signatures multiples
   introduit par rpm 6 (numéro à vérifier dans `include/rpm/rpmtag.h` avant implémentation).
   **Tout numéro de tag cité ici doit être revérifié contre les sources rpm** : ne pas coder
   de mémoire.
3. **Header** principal : même structure. Tags : `NAME`(1000), `VERSION`(1001), `RELEASE`(1002),
   `EPOCH`(1003), `SUMMARY`, `DESCRIPTION`, `BUILDTIME`, `SIZE`, `LICENSE`, `GROUP`, `URL`,
   `ARCH`(1022), `SOURCERPM`(1044), `PROVIDENAME/FLAGS/VERSION`, `REQUIRENAME/...`,
   `CONFLICTNAME/...`, `OBSOLETENAME/...`, `RECOMMENDNAME...`, `BASENAMES`, `DIRNAMES`, `DIRINDEXES`,
   `FILEMODES`, `FILEFLAGS`, `PAYLOADCOMPRESSOR`, scriptlets `PREIN/POSTIN/PREUN/POSTUN/...`.
   Bornes : nindex <= 65 536, hsize <= 64 MiB, chaque offset/longueur vérifié dans `store`,
   types de tags vérifiés, chaînes terminées par NUL dans les bornes.
4. Le **payload** (cpio compressé) n'est décompressé que pour l'antivirus (SEC-01), jamais extrait.
   `SHA256HEADER` est **obligatoire** et doit correspondre à l'en-tête lu ; `SHA1HEADER`, `SIZE` /
   `LONGSIZE` et `PAYLOADDIGEST` (avec `PAYLOADDIGESTALGO` = 8, SHA-256) sont vérifiés s'ils sont
   présents, comme les autres empreintes du payload : `PAYLOADDIGESTALT` (5097), SHA-512 et SHA3-256 de rpm 6
   (5121 à 5124). Celles du payload décompressé (ALT) ne sont comparées qu'à la fin du flux `payload.cpio` :
   en mode `resign`, la signature ne doit être demandée qu'après la lecture complète de ses flux (ADR-0009).
   Le payload décompressé doit commencer par une magie cpio lue par rpm (`070701`, `070702`, `07070X`) : rpm
   compare les empreintes ALT au payload stocké, donc un payload compressé deux fois donnerait un second paquet
   valable pour le même en-tête signé, et l'antivirus recevrait un bloc compressé (ADR-0009).
   Le payload stocké doit être consommé jusqu'au dernier octet : des octets après la fin du flux compressé seraient
   signés sans avoir été vus par l'antivirus.
   Compresseur absent = gzip (comme `rpmte.c`) ; `lzma` refusé (ADR-0015) ; payload autre que cpio refusé ;
   paquet source (lead de type 1) refusé.
5. Calculer `headerStart`/`headerEnd` (octets) : requis par `<rpm:header-range>` dans `primary.xml`
   (`ParsedPackage.headerRange`).
6. Contrôles de structure repris de `lib/header.c` (rpm 4.19.1) : région et trailer couvrant tout
   l'en-tête, entrées croissantes sans chevauchement, types, alignements, nombres, chaînes terminées
   avant le trailer, tags connus au type **exact** (rpm tolère un autre type chaîne, mais lit alors une
   traduction choisie selon la locale du client : nom, version ou scriptlet différents d'un hôte à
   l'autre), doublons refusés ; `HEADERI18NTABLE` à plusieurs locales admise si la première est `C`, et seuls
   `SUMMARY`, `DESCRIPTION` et `GROUP` ont alors plusieurs textes, au plus un par locale : seul le premier
   est lu, comme par createrepo_c sous la locale `C`, mais tous obéissent aux mêmes bornes et caractères
   interdits (`rpm -qi` affiche celui de la locale du client) ; locales uniques, de forme
   `[A-Za-z0-9_.@-]+` ; U+FEFF en tête de valeur gardé, donc refusé dans
   l'identité ; texte republié sans C0, DEL, C1, U+FFFE ni U+FFFF (XML 1.0) ; dossiers absolus et
   canoniques, noms de fichiers sans `/`, `.` ni `..`, non vides sauf pour `/` lui-même (dossier `/`, nom
   vide), admis une seule fois et de type dossier ; numéros de tags dans
   `src/formats/rpm/tags.ts` avec leur source. Scriptlets signalés (SEC-02) par leur corps ou leur
   seul interpréteur (`%post -p`) : `%pretrans`, `%pre`, `%post`, `%preun`, `%postun`, `%posttrans`,
   `%preuntrans`, `%postuntrans`, `%verifyscript`, déclencheurs (`%triggers`, `%filetriggers`,
   `%transfiletriggers`).
7. Corpus réel, relevé le 2027-01-01 : en-têtes (lead, signature et en-tête principal, lus par plage
   d'octets grâce au `header-range` de `primary.xml`) de **tous** les paquets x86_64, i686 et noarch de
   BaseOS, AppStream, CRB et extras, plus 4000 paquets tirés au hasard dans EPEL pour chaque version. Le
   payload n'a pas été téléchargé : son empreinte et sa décompression ne sont pas couvertes par ce relevé.
   Refus **avant** l'admission du dossier `/` et des textes traduits ; rejoué depuis avec les limites de
   §3.3, il ne reste que le paquet trop grand :

   | Dépôt | Paquets | UTF-8 invalide | Table de traductions | Nom de fichier | Trop grand |
   |---|---|---|---|---|---|
   | Rocky 9 | 12 542 | 0 | 42 | 1 | 1 |
   | Rocky 10 | 8 924 | 0 | 34 | 1 | 0 |
   | EPEL 9 (échantillon) | 4 000 | 0 | 6 | 0 | 0 |
   | EPEL 10 (échantillon) | 4 000 | 0 | 6 | 0 | 0 |

   L'UTF-8 strict ne refuse aucun paquet, tous tags chaîne confondus (changelogs compris) : il reste tel
   quel. Les autres refus :
   - **table de traductions** (`HEADERI18NTABLE` à plusieurs locales) : refus à tort, corrigé depuis
     (point 6). `ant*`, `autofs`, `ibus-table-chinese*`, `php-pecl-zip`, `usb_modeswitch*`, `libEMF*`...
     portent une traduction de `SUMMARY` (1004) ou de `DESCRIPTION` (1005) ; `GROUP` (1016) n'en a jamais.
     La première locale est `C` dans les 88 cas. L'identité, les relations et les scriptlets restent au type
     exact, donc identiques quelle que soit la locale du client ;
   - **nom de fichier vide** : refus à tort de `filesystem`, qui possède `/`, corrigé depuis (point 6). `/`
     entre dans l'inventaire de sécurité comme tout dossier : modifiable par d'autres que root ou d'un
     autre propriétaire, il envoie le paquet en revue. Il est écrit dans `filelists.xml` (`type="dir"`) et
     pas dans `primary.xml`, comme par createrepo_c ;
   - **paquet de plus de 2 Gio** (`FORMAT_LIMIT_EXCEEDED`) : `dotnet-sdk-6.0-source-built-artifacts`,
     refus voulu (`maxPackageBytes`, réglable par `http.max_upload_bytes`).

   `test/e2e/formats/rpm-corpus.test.ts` garde un échantillon stable d'une trentaine de paquets à risque
   par version, tous acceptés.

### 3.2 Arborescence publiée

```
/rpm/<repo>/<canal>/<basearch>/
  repodata -> ../../_gen/<canal>/<N>/<basearch>/repodata              lien basculé (ADR-0003)
  Packages/<n>/<name>-<version>-<release>.<arch>.rpm                  fichier immuable
/rpm/<repo>/_gen/<canal>/<N>/<basearch>/repodata/
  repomd.xml, repomd.xml.asc                                          signature détachée armurée
  <sha256>-primary.xml.gz, <sha256>-filelists.xml.gz, <sha256>-other.xml.gz
/keys/RPM-GPG-KEY-lockmaster-<repo>
```

- `<n>` est la première lettre du nom, en minuscule. Chemins calculés et validés par
  `src/infra/storage/paths.ts` ; l'epoch n'y figure pas, comme dans un nom de fichier RPM : deux versions qui ne
  diffèrent que par elle sont refusées (`PUBLISH_PATH_COLLISION`).
- Un paquet `noarch` est listé et publié sous chaque `<basearch>`, car `location` reste relatif à ce dossier. Un
  paquet `i686` n'est pas listé sous `x86_64`.
- Chaque génération contient aussi les `primary`, `filelists` et `other` des générations précédentes conservées :
  un client qui a lu l'ancien `repomd.xml` juste avant la bascule trouve encore les fichiers qu'il annonce.
- Gzip seulement : le signataire n'admet que les trois fichiers `.xml.gz`, et un second format doublerait les
  index sans besoin constaté (voir les durées du §3.3).
- Rien dans `repomd.xml` ne dit son dépôt, son canal ni son architecture. La clé lie l'index au dépôt ; un
  serveur compromis peut en revanche servir l'index d'un autre canal du même dépôt, ou un ancien.

### 3.3 Métadonnées

- `primary.xml` : `<package type="rpm">` avec `name`, `arch`, `version epoch= ver= rel=`,
  `checksum type="sha256" pkgid="YES"`, `summary`, `description`, `packager`, `url`,
  `time file= build=`, `size package= installed= archive=`, `location href=`, `format` avec
  `rpm:license`, `rpm:vendor`, `rpm:group`, `rpm:buildhost`, `rpm:sourcerpm`, `rpm:header-range`,
  `rpm:provides/requires/conflicts/obsoletes` (entrées `name flags epoch ver rel pre`), et les
  fichiers « primaires ». Ceux-ci suivent `cr_is_primary` (createrepo_c, `src/misc.h`) : chemin qui
  commence par `/etc/`, égal à `/usr/lib/sendmail`, ou qui contient `bin/` n'importe où (donc aussi
  `/opt/x/bin/y` et `/usr/share/cabin/y`).
- `filelists.xml` : tous les fichiers, dans l'ordre de l'en-tête (`<file type="dir|ghost">` ; un dossier
  `%ghost` est un `dir`).
- `other.xml` : les 10 changelogs les plus récents, du plus ancien au plus récent ; des entrées de même
  date sont avancées d'une seconde, de proche en proche, comme createrepo_c.
- Générateurs : `src/formats/rpm/repodata.ts`, purs, qui rendent le texte par morceaux de 64 Kio environ (ni
  le document ni un paquet n'est une seule chaîne), paquets triés par (nom, version, architecture, sha256). Les données viennent de
  `ParsedPackage.index`, lu à l'analyse et gardé dans `package_version.metadata` (`{ control, index }`,
  relu par `src/infra/db/repos/package-metadata.ts`) ; dossiers et fantômes y sont des positions dans la
  colonne `files`, qui garde seule les chemins. Un paquet enregistré sans `index` doit être réanalysé.
- Un changelog est informatif : trop long, il est coupé à `maxFieldBytes` ; un caractère interdit en XML,
  U+007F ou un contrôle C1 en est retiré. Le paquet n'est pas refusé pour autant.
- Bornes (`src/formats/common/limits.ts`), vérifiées à l'analyse (`FORMAT_LIMIT_EXCEEDED`) et à la relecture
  en base pour celles d'une valeur : une seule valeur démesurée rend tout `primary.xml` illisible pour
  libxml2, donc tout le canal indisponible. Un paquet accepté doit toujours pouvoir être décrit
  (`test/integration/db/rpm-at-limits.test.ts`) et lu par dnf (`test/e2e/formats/rpm-limits.test.ts`).

  | Borne | Valeur | Maximum du corpus (§3.1) |
  |---|---|---|
  | Nom du fichier publié, `SOURCERPM` (`rpmMaxFileNameBytes`) | 255 octets | 92 et 77 |
  | Version d'une relation (`rpmMaxRelationVersionBytes`) | 1024 octets | 144 |
  | Nom d'une relation (`maxFieldBytes`) | 64 Kio | 618 |
  | Relations, les huit listes ensemble (`rpmMaxRelations`) | 100 000 | 13 788 |
  | Noms et versions de relations, écrits dans le XML (`rpmMaxRelationsXmlBytes`) | 8 Mio | 518 080 octets |
  | Chemin installé (`rpmMaxPathBytes`) | 4096 octets | 279 |
  | Chemins d'un paquet, écrits dans le XML (`rpmMaxPathsXmlBytes`) | 24 Mio | 12 027 690 octets |
  | Fichiers (`maxInstalledFiles`) | 500 000 | 89 038 |
  | Résumé, description, licence, groupe, URL, vendeur, mainteneur, hôte (`maxFieldBytes`) | 64 Kio | 3097 |
  | Auteur et texte d'un changelog, coupés (`maxFieldBytes`) | 64 Kio | 46 656 |

  Les deux totaux comptent les octets **après** échappement (`&` en prend cinq) : un paquet de 234 Ko, au
  long dossier en `&` partagé par 16 000 fichiers, donnait sinon 326 Mo de `primary.xml`. Au pire, un paquet
  accepté ajoute environ 51 Mo à `primary.xml` et 35 Mo à `filelists.xml`. Le corpus de ce tableau ajoute à
  §3.1 les 13 137 paquets `debuginfo` et `debugsource` de Rocky 9 et 10, tous acceptés.
- Ces bornes valent pour un paquet, et s'additionnent dans un canal. Durée de `dnf makecache`, mesurée le
  2027-01-01 (paquets de 200 fichiers et 30 dépendances, sauf la première ligne) :

  | `primary` + `filelists` décompressés | Rocky 9 (dnf 4.14) | Rocky 10 (dnf 4.20) |
  |---|---|---|
  | 86 Mo, un seul paquet aux limites | 5,6 s | 7,1 s |
  | 86 Mo, 5 000 paquets | 1,7 s | 0,6 s |
  | 172 Mo, 10 000 paquets | 3,9 s | 1,2 s |
  | 348 Mo, 20 000 paquets | 12,5 s | 1,9 s |
  | 698 Mo, 40 000 paquets | 41,1 s | 3,9 s |

  Le client paie ce temps à chaque index nouveau, pas à chaque commande. Au-delà de 256 Mio pour une
  architecture, la publication journalise `publish.index.slow_for_clients` et publie quand même : refuser
  bloquerait tout le canal, correctifs compris. Une limite relève de l'admission.
- Filtres de `requires` repris de createrepo_c (`src/parsehdr.c`) : `rpmlib(...)`, fichier primaire
  du paquet lui-même, dépendance que le paquet fournit à l'identique, répétition.
- Écarts voulus avec createrepo_c :
  - `time file` vaut la date de construction : la date de modification du fichier n'a pas de sens pour un
    blob et rendrait la sortie non déterministe ;
  - toutes les entrées `libc.so.6(...)` sont gardées. createrepo_c ne garde que le symbole de version le plus
    haut et perd ceux qui n'ont pas de numéro, comme `libc.so.6(GLIBC_ABI_DT_RELR)(64bit)` ;
  - `pre="1"` suit createrepo_c 1.1 (Rocky 10), `%pretrans` et `%posttrans` compris ; la version 0.20
    (Rocky 9) les ignore ;
  - l'ordre des paquets et la mise en page.
- Comparaison : `test/e2e/formats/rpm-repodata.test.ts` (paquets officiels et construits par rpmbuild,
  contenu XML relu, puis `dnf repoquery` et `dnf install` sur nos fichiers). Le 2027-01-01, comparaison aussi
  aux métadonnées officielles de BaseOS et AppStream, Rocky 9 et 10 (17 347 paquets, tous ceux que le
  parseur accepte) : `filelists.xml` et `other.xml` identiques, `primary.xml` identique aux écarts
  ci-dessus près. L'empreinte y était reprise de l'index officiel, le payload n'ayant pas été téléchargé.
- `repomd.xml` : `<revision>` (timestamp), une `<data type="primary|filelists|other">` par fichier
  avec `checksum` (compressé), `open-checksum`, `location`, `timestamp`, `size`, `open-size`.
  Une seule forme est écrite et signée (`src/formats/rpm/repomd.ts`), celle de createrepo_c : `primary`,
  `filelists`, `other` dans cet ordre, `location` = `repodata/<sha256 compressé>-<type>.xml.gz`. Le signataire
  refuse tout autre document et une `revision` éloignée de son horloge (ADR-0009, précision du 2027-01-01).
- Échappement XML strict (attributs et texte), suppression des caractères de contrôle invalides
  en XML 1.0 (sinon dnf refuse le fichier).

### 3.4 Signatures

- **Métadonnées** : `repomd.xml.asc` (OpenPGP détachée, armurée), demande `rpm-repomd` du signataire.
  Clients : `repo_gpgcheck=1`.
- **Paquets** : dnf vérifie par défaut la signature de chaque RPM (`gpgcheck=1`). Deux modes,
  par dépôt :
  - `preserve` (défaut pour l'import amont) : conserver la signature d'origine et publier la clé
    amont dans les instructions client. Rien n'est encore codé (import amont : M7). À vérifier avant d'accepter
    un tel paquet, en plus des contrôles de la réception :
    - une signature d'en-tête (`RSAHEADER`, `DSAHEADER`, `OPENPGP` de rpm 6) valide sur l'en-tête principal, faite
      par une clé du trousseau configuré pour la source (invariant 8), ni révoquée ni expirée, en SHA-256 ou
      plus. `SIGPGP` et `SIGGPG` seuls ne suffisent pas ; un paquet non signé est refusé ;
    - `PAYLOADDIGEST` présent : sans lui, la signature d'en-tête ne couvre pas le payload ;
    - l'en-tête de signature n'est pas signé : ses autres tags (signatures de fichiers IMA et fs-verity, réserve)
      sont publiés tels quels sans preuve d'origine.
    La clé à publier est celle de ce trousseau, celle qui a vérifié le paquet, jamais une clé trouvée dans le
    paquet ou téléchargée du serveur de dépôt (SEC-03). Un client qui l'importe accepte tout paquet signé par elle,
    de n'importe quel dépôt (ADR-0009, risques résiduels) ;
  - `resign` (défaut pour l'upload interne) : ajouter/remplacer la signature d'en-tête
    (`RSAHEADER`/`OPENPGP`, signature v4 sur les octets du header) avec la clé du dépôt.
    La demande `rpm-header` du signataire rend le paquet de signature binaire à y placer. Il couvre l'en-tête
    principal entier, magie de 8 octets comprise, comme `SHA256HEADER`. L'en-tête doit porter `PAYLOADDIGEST` en
    SHA-256 et faire au plus 11,25 Mio ; son nom et ses `Obsoletes` (1 000 au plus) doivent être conformes
    aux motifs de la clé (ADR-0009, précision du 2027-01-01). `RSAHEADER` est réservé aux
    signatures RSA (format_v4.md de rpm) ; le tag d'une signature Ed25519 reste à vérifier.
    Le paquet re-signé est un **nouveau blob** (nouveau sha256) ; l'original est conservé et lié.
    Compatibilité : clés **RSA 4096** par défaut (RHEL 9/10 n'acceptent pas toutes les courbes).
    Ordre imposé à l'appelant (`src/formats/rpm/resign.ts`) :
    1. `inspectRpm` lit tout le paquet et vérifie ses empreintes, dans un worker d'analyse, car il décompresse du
       contenu non fiable. Le worker rend des données simples (`rpmInspectionReport`) ; seul le pool, après
       validation du message, en refait une inspection (`inspectedRpmFromAnalysisWorker`, réservée au pool par une
       règle de couches). Cette fonction recalcule dans le fil principal la position de l'en-tête dans l'original et
       compare ses octets à ceux du message. Sans inspection, rien ne permet de remplacer la signature ;
    2. comparer `parsed` au paquet approuvé : sha256 du blob, nom, version et architecture ;
    3. faire signer l'en-tête rendu par l'inspection ;
    4. construire le paquet : `replaceRpmSignature` rend le début du nouveau fichier et la position d'où copier la
       suite de l'original, sans charger le payload ;
    5. `verifyResignedRpm` relit les deux fichiers, prouve qu'ils ne diffèrent que par ce début, et fait vérifier la
       signature avec la clé publique du dépôt sur l'en-tête relu dans l'artefact ;
    6. analyser l'artefact final par ClamAV (SEC-25) ;
    7. le stocker sous le sha256 rendu par l'étape 5.
    Ce qu'un worker d'analyse compromis peut encore obtenir : il ne choisit pas l'en-tête signé, qui est celui du blob
    approuvé et que le signataire relit en entier, mais il peut déclarer vérifié un payload qui ne l'a pas été
    (empreintes fausses, bombe de décompression, octets en trop, archive illisible). Une signature serait alors posée
    sur ce paquet, y compris si `PAYLOADDIGESTALT` rend son en-tête valable pour un second payload (voir plus haut).
    Il peut aussi fausser le `MD5` et la taille décompressée écrits dans l'en-tête de signature, que rien ne signe,
    et les champs de `parsed` que l'étape 2 ne compare pas : l'appelant n'en tire ni décision ni métadonnée. L'analyse ClamAV de l'étape 6 reste due.
    La re-signature aura sa propre échéance, fonction de la taille du paquet, avec une marge : la décompression
    bzip2 est projetée à 85 s pour 1 Gio décompressé, au-delà des 30 s de la réception, et une machine chargée a mis
    jusqu'à 19,5 s pour 128 Mio, soit environ 156 s pour 1 Gio au même rythme. Un échec ou un dépassement
    laisse le paquet non publié.
    Le lead et l'en-tête de signature sont entièrement réécrits : rien de l'ancien n'est repris, puisque rien ne le
    signe. Tags écrits : `RSAHEADER`, `SHA1HEADER`, `SHA256HEADER`, `SIZE`, `MD5`, `PAYLOADSIZE` (1007, taille du
    payload décompressé), ou `LONGSIZE` et `LONGARCHIVESIZE` (271) si une taille dépasse 32 bits. Sont donc
    retirés les signatures `DSAHEADER`, `PGP`, `GPG` et `OPENPGP`, la réserve `RESERVEDSPACE` (1008, place pour
    signer un fichier sans le réécrire), et les signatures de fichiers IMA (274, 275) et fs-verity (276, 277) :
    des paquets de Rocky 10 en portent. Un hôte qui imposerait les signatures IMA de la distribution ne les
    trouverait plus dans un paquet re-signé (effet non testé) ; `preserve` les garde.
    Vérifié en e2e sur Rocky 9 et 10 par `rpmkeys -K` et `dnf install` avec `gpgcheck=1`, sur des paquets de
    rpmbuild et de la distribution (`test/e2e/publish/resign-rpm.test.ts`). Pas encore branché au pipeline.
    La publication refuse, en nommant le paquet (`PUBLISH_PACKAGE_NOT_RESIGNED`), un artefact qui n'a pas été
    re-signé par ce dépôt : il doit avoir un `derived_from`, et l'émetteur annoncé par sa signature doit être une clé
    non retirée du dépôt. `derived_from` seul ne suffit pas, car un artefact est commun à tous les dépôts. Retirer
    une clé exige donc d'avoir re-signé avant les paquets qu'elle a signés. En `preserve`, le paquet est publié tel
    quel.

### 3.5 Configuration client

```ini
# /etc/yum.repos.d/lockmaster-rocky-9.repo
[lockmaster-rocky-9_stable]
name=lockmaster rocky-9 stable
baseurl=https://repo.example.com/rpm/rocky-9/stable/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lockmaster-rocky-9     # déposé hors bande (SEC-03) ; importé par rpm --import
includepkgs=<motifs repository.allowed_names>                # épinglage : ce dépôt ne fournit que ses paquets (SEC-02)
excludepkgs=<noms raccourcis, voir ci-dessous>
# username= / password= si le dépôt exige une authentification
```

**Motifs et dnf** (`src/domain/name-pinning.ts`, vérifié sur dnf 4.14 et 4.20) : dnf compare `includepkgs` au
nom, mais aussi à `nom.arch` et `nom-version-release.arch`. `*.*` ou `*.x86_64` montrent donc tous les
paquets, `openssl.x86_64` montre openssl, et `acme-*` montre le paquet `acme` si le dépôt n'a aucun
`acme-...`. Deux règles ferment ces lectures :
- un motif est un nom exact ou un début de nom suivi d'une seule étoile finale, sans `.<arch>` ni début
  d'architecture avant l'étoile. `acme-*-dev` est refusé (`CLIENT_SETUP_NOT_PINNED`), `acme.n*` aussi : dnf
  essaie l'architecture avant le nom, et un paquet `acme` en `noarch` lui ferait cacher `acme.net` ;
- `excludepkgs` retire du dépôt les noms plus courts que dnf accepterait : `acme` pour `acme-*`, `openssl`
  pour `openssl-3*`, sauf s'ils sont eux-mêmes admis. Il l'emporte sur `includepkgs` et ne vaut que pour ce
  dépôt.

Une exclusion porte elle aussi sur `nom-version` : avec les motifs `acme` et `acme-17-*`, exclure `acme-17`
cacherait acme en version 17, donc peut-être un correctif. La configuration est alors refusée
(`CLIENT_SETUP_NOT_PINNED`), et le message nomme le motif à ajouter (`acme-17`) pour lever le refus.

L'e2e vérifie sur dnf 4 qu'aucun nom hors motifs n'est visible. dnf5 (5.2.18) n'est vérifié que
partiellement, hors e2e.

**Limites qu'aucun filtre du client ne ferme** :
- `includepkgs` ne regarde que l'identité du paquet. Un paquet au nom admis peut déclarer `Obsoletes` ou
  `Provides` sur un nom de la distribution, et donc remplacer ce paquet ou satisfaire une dépendance à sa
  place. Le contrôle est côté serveur : règles d'intégrité de la flotte (SEC-02) ;
- un `modules.yaml` référencé par `repomd.xml` peut masquer des paquets de la distribution par filtrage
  modulaire. Le signataire devra refuser un `repomd.xml` qui liste autre chose que `primary`, `filelists` et
  `other`.

Un motif au début court ou générique (`lib*`, `python3-*`) est rendu avec l'avertissement
`BROAD_NAME_PATTERN` : le dépôt peut alors remplacer les paquets de la distribution qui y correspondent.

L'identifiant de section sépare dépôt et canal par `_`, interdit dans les deux noms : avec un tiret, le canal
`b-stable` du dépôt `a` et le canal `stable` du dépôt `a-b` auraient la même section.

**Risque résiduel : `rpm --import` ajoute la clé au trousseau global de rpm.** `gpgcheck=1` vérifie un paquet
avec ce trousseau, sans tenir compte du dépôt d'où il vient (lu dans dnf 4.14 et 4.20, `_sig_check_pkg` et
`checkSig` ; non éprouvé en e2e). Une clé de dépôt valide donc aussi un paquet servi par un autre dépôt du
client. Ce qui lie une clé à son dépôt est la signature de `repomd.xml` (`repo_gpgcheck=1`), à garder active
pour tous les dépôts du client.

Ne jamais mettre une URL `https://` dans `gpgkey=` : dnf importe la clé indiquée là lorsqu'il
rencontre un paquet signé par une clé inconnue (confirmation demandée, sautée avec `-y`), ce qui
permettrait à un serveur de dépôt compromis d'imposer sa clé.

---

## 4. Alpine / APK (format v2)

### 4.1 Lecture d'un `.apk`

Un `.apk` v2 est une concaténation de membres gzip : [signature] + contrôle + données
(`src/formats/apk/`, lecture d'apk-tools 2.14 `src/package.c`). apk lit l'ensemble comme un seul
flux tar ; les frontières de membres ne servent qu'aux empreintes. Ici chaque membre doit contenir
exactement sa partie, pour que notre lecture et celle d'apk coïncident.
1. Les membres de signature et de contrôle sont lus un à un (`common/gzip-member.ts` : en-tête RFC
   1952 analysé, deflate par `node:zlib`, longueur compressée exacte, CRC32 et ISIZE vérifiés),
   chacun au plus `maxControlBytes` (10 MiB) décompressé. Les données ne sont jamais décompressées
   par `parse` : seulement hachées.
2. Membre signature (facultatif) : premier membre dont **toutes** les entrées sont des fichiers
   `.SIGN.(RSA512|RSA256|RSA|DSA).<clé>` (au plus 64 Kio chacun, nom de clé `[A-Za-z0-9][A-Za-z0-9._@+-]*`).
   La signature porte sur le **membre contrôle compressé**. Algorithme et nom de clé sont exposés
   (`ParsedPackage.signatures`) ; la vérification cryptographique relève du pipeline (M4/M5).
3. Membre contrôle : tar sans blocs de fin, uniquement des fichiers ordinaires aux noms exacts
   `.PKGINFO` (obligatoire) et `.pre-install`, `.post-install`, `.pre-deinstall`,
   `.post-deinstall`, `.pre-upgrade`, `.post-upgrade`, `.trigger` (ordre d'`apk_script_types`),
   sans doublon. Tout autre nom (`./.PKGINFO`, `.INSTALL`, `.SIGN.*`, fichier de données) est refusé.
4. `.PKGINFO` : UTF-8, lignes `clé = valeur`, commentaires `#` ; refusés : ligne sans « = », clé
   simple répétée (apk garderait la dernière), caractère de contrôle. Seules `depend`, `provides`,
   `replaces`, `install_if`, `triggers` se répètent. Obligatoires : `pkgname`, `pkgver` (version APK
   valide), `arch` (`[a-z0-9_]+`), `datahash` (64 hexadécimaux). Nombres (`size`, `builddate`...)
   décimaux. Dépendances `[!]nom[@étiquette][op version]`, `op` parmi `< <= = >= > ~` (`~` ->
   `fuzzy`) ; `!` -> `conflicts` ; `provides` sans opérateur autre que `=`, `replaces` sans `!` mais
   éventuellement versionné (`gobject-introspection<1.80.0` dans glib d'Alpine 3.20).
   `install_if` est validé et gardé brut (signal SEC-02). Sans `origin`, la source est le paquet.
5. `datahash` = SHA-256 de **tout ce qui suit le membre contrôle** (un ou plusieurs membres de
   données), comparé en flux. Un paquet sans `datahash` (ancien format où la signature couvre aussi
   les données) est refusé.
6. Identifiant `C:` de l'APKINDEX = `Q1` + base64(SHA-1 du membre contrôle compressé)
   (`ParsedPackage.indexChecksum`), indépendant du membre signature.
7. Flux internes pour l'antivirus (SEC-01) : `control.tar` puis `data.tar` décompressés ; des octets
   après le dernier membre gzip font échouer l'analyse (fail closed).

### 4.2 Arborescence publiée

```
/apk/<repo>/<canal>/<arch>/APKINDEX.tar.gz       lien vers _gen/<N>/APKINDEX.tar.gz (bascule atomique, après les .apk)
/apk/<repo>/<canal>/<arch>/<pkgname>-<pkgver>.apk   fichier immuable
/keys/<keyname>.rsa.pub
```

### 4.3 `APKINDEX.tar.gz`

- Contenu : `DESCRIPTION` (texte libre) + `APKINDEX` (blocs `C: P: V: A: S: I: T: U: L: o: m: t: c: D: p: i: k:`
  séparés par une ligne vide).
- Construction : flux gzip n°1 = tar **sans bloc de fin** contenant
  `.SIGN.RSA256.<keyname>.rsa.pub` (signature RSA PKCS#1 v1.5 SHA-256 du flux gzip n°2) ;
  flux gzip n°2 = tar contenant `DESCRIPTION` et `APKINDEX`. Concaténer.
  Produire aussi `.SIGN.RSA.` (SHA-1) **seulement** si un client ancien l'exige (option, désactivée).
- Le flux n°2 est un **tar canonique** (`src/formats/common/tar-canonical.ts`), le seul que le signataire
  accepte (ADR-0009, précision du 2026-11-23). apk lit les deux flux comme un seul tar, et le flux n°1
  n'est pas signé. Le tar canonique a donc des champs d'en-tête fixes, un bourrage nul, aucun en-tête
  étendu, et le mot `ustar` n'y figure qu'aux en-têtes. Les noms `P:` et les `p:` versionnés hors espace
  de noms doivent suivre les motifs de la clé ; les `r:` aussi, sans garantie propre (apk ne les lit pas
  dans un index de dépôt).
- Paquets : **non re-signés** (ADR-0017). apk vérifie la signature d'un `.apk` installé depuis un fichier
  (`apk add ./x.apk`, `apk verify`) ; depuis un dépôt, il compare seulement le membre contrôle au `C:` de
  l'index signé (lecture d'apk-tools 2.14, à confirmer en e2e). Les paquets sont donc publiés avec les
  octets analysés, leur signature d'origine comprise, et `sign_mode` vaut toujours `preserve` pour un
  dépôt `apk`.
- `C:` ne couvre ni le membre de signature ni celui des données : une réécriture du fichier publié peut
  décaler la lecture d'apk dans le membre contrôle. La validation (`docs/04` §2.2) refuse donc tout
  `.apk` dont le membre contrôle pourrait être relu autrement après un décalage (ADR-0017,
  décision 3). Liste fixée en M4 (`src/formats/apk/control-guard.ts`, appelée par le parseur, donc
  pour tout `.apk` lu) :
  - chaque en-tête du membre contrôle, en-têtes pax compris, a la forme stricte : noms exacts, nombres
    octaux, `uname` et `gname` en `[a-z0-9_-]`, lien, préfixe et bourrage nuls, une seule magie ;
  - le bourrage qui suit chaque fichier est nul, et un en-tête pax n'a que les clés d'abuild (`atime`,
    `ctime`, `mtime` décimaux, `path` égal à un nom de contrôle, `size`) : tout octet du membre est dans un
    en-tête, dans le contenu contrôlé d'un fichier, ou nul ;
  - `.PKGINFO` est la première entrée (ordre d'abuild) ;
  - `ustar` n'apparaît qu'à la place de la magie de ces en-têtes ;
  - aucun script ne contient une ligne `clé = ` (`^[a-z][a-z0-9_]* = `) ou `X:` (`^[A-Za-z]:`) ;
  - `.PKGINFO` n'a ni octet nul, ni `$`, ni accent grave, et `datahash = <64 hex>` y figure une seule fois,
    en dernière ligne, suivi de son seul saut de ligne.
  Le premier en-tête, là où commencerait un script forgé exécuté par `execve`, ne contient en outre
  aucun `#!` (ni donc d'en-tête ELF, exclu par la forme stricte ; ADR-0017, précision du 2026-12-19).
  Aucun refus par ces contrôles sur 235 paquets officiels d'Alpine 3.20 et 3.22 (dont 144 avec
  scripts), relevés le 2026-12-30 ; l'e2e des formats en garde treize par version. Une lecture décalée
  qui déborde dans le membre de données reste à éprouver en M5 (ADR-0017, précision du 2026-12-30).
- L'e2e de M5 sur Alpine 3.20+ (apk-tools 2.x) vérifie qu'un paquet dont la clé d'origine est inconnue
  du client s'installe depuis le dépôt, qu'un paquet dont le membre contrôle ne correspond pas à `C:`
  est refusé, qu'un paquet piégé par un tar caché dans un script est refusé à l'upload, et si apk exécute
  un script forgé avant d'avoir vérifié `C:` (ADR-0017, décision 7). apk-tools 3
  (format v3/ADB) : hors périmètre v1, documenter.

### 4.4 Configuration client

```sh
# Le nom du fichier doit être EXACTEMENT <keyname>.rsa.pub (celui de .SIGN.RSA256.<keyname>.rsa.pub),
# sinon apk répond « UNTRUSTED signature ».
# Clé déposée hors bande (SEC-03) dans /etc/apk/keys/<keyname>.rsa.pub : empreinte affichée par l'UI, à
# comparer avec (SHA-256 de la clé publique en SPKI DER, outils de busybox) :
grep -v '^-----' /etc/apk/keys/<keyname>.rsa.pub | base64 -d | sha256sum
# Dépôt ÉTIQUETÉ (SEC-02) : ses paquets ne sont installés que s'ils sont demandés avec @<repo>.
echo "@<repo> https://repo.example.com/apk/<repo>/stable" > /etc/apk/repositories.d/lockmaster-<repo>.list
apk update && apk add monpaquet@<repo>
```

Le dépôt a son propre fichier sous `/etc/apk/repositories.d/` : il se remplace en entier, sans ligne en
double dans `/etc/apk/repositories`. apk n'y lit que les fichiers `.list` (vérifié sur apk-tools 2.14.4 et
2.14.12).

---

## 5. Clés de signature

- **Une clé par dépôt par défaut** (SEC-05) : OpenPGP RSA 4096 avec sous-clé de signature,
  expiration 2 ans, pour APT/RPM ; RSA 4096 (PKCS#8) pour APK. Le
  cloisonnement empêche de substituer les métadonnées signées d'un dépôt ou d'un canal à un autre et
  limite l'impact d'une compromission. Une clé **distincte** (`purpose = 'audit'`) signe les points de
  contrôle d'audit ; elle n'est jamais publiée aux clients.
- **Noms des fichiers de clé publique** (`src/domain/repository-keys.ts`, source unique), identiques sous
  `/keys/` et sur les clients : `lockmaster-<repo>-archive-keyring.{gpg,asc}` (APT),
  `RPM-GPG-KEY-lockmaster-<repo>` (RPM), `lockmaster-<repo>-<AAAAMMJJ>-<empreinte>.rsa.pub` (APK). Pour APK,
  la date est celle de création de la clé en UTC et l'empreinte ses 8 premiers caractères : la date seule
  donnerait le même nom à deux clés créées le même jour. `<repo>` y est coupé à 48 caractères, car l'entrée
  `.SIGN.RSA256.<nom>` de l'APKINDEX doit tenir dans les 99 caractères d'un nom du tar canonique.
- **Forme de la sous-clé** : la signature croisée (sous-paquet 32, la sous-clé signe la clé primaire) est
  écrite en zone **non hachée** de la signature de liaison, comme le fait GnuPG. OpenPGP.js la met en zone
  hachée, qui dépasse alors 255 octets ; rpm 4.16 (Rocky 9) garde cette taille sur un octet
  (`rpmio/digest.h`, `pgpDigParams_s.hashlen`), calcule un mauvais condensat (`pgpVerifySignature`) et refuse
  toute la clé : `key 1 import failed`. Limite vérifiée : 255 octets acceptés, 256 refusés, en-tête de
  signature de 6 octets compris. `src/infra/crypto/openpgp-subkey-binding.ts` refait donc la liaison après
  `generateKey` et contrôle la clé publique relue avant de la rendre.
  Sécurité : la signature croisée n'est plus couverte par la liaison, mais elle se vérifie seule (faite par
  la sous-clé sur les deux clés). La retirer ou l'altérer fait refuser la sous-clé par gpgv, sqv et
  OpenPGP.js ; cela ne permet pas de rattacher une autre sous-clé. rpm 4.16 ne vérifie pas la signature
  croisée, où qu'elle soit écrite. Clients vérifiés : `test/e2e/publish/openpgp-key-clients.test.ts`.
  Une clé créée avant cette correction reste valable pour apt, mais ne s'importe pas sur Rocky 9 : la
  remplacer par rotation si son dépôt sert des clients RPM. `repo create` refuse de l'adopter pour un
  dépôt rpm (`REPO_KEY_UNIMPORTABLE`). La limite de 255 octets est aussi imposée, par précaution, aux
  autocertifications des identités, que rpm 4.16 lit sans les vérifier.
- Un **certificat de révocation** OpenPGP est généré avec chaque clé et affiché une seule fois pour
  être conservé hors ligne ; il n'est jamais stocké en base (SEC-06).
- Stockage : **dans le service de signature uniquement** (`lockmaster-signer`, ADR-0009), clé privée chiffrée
  AES-256-GCM avec la clé maîtresse du signataire ; jamais écrite en clair sur disque, jamais
  transmise par le socket. L'application n'en connaît que la partie publique.
- **Rotation** : `lockmaster keys rotate` demande au signataire de créer la nouvelle clé (4 yeux, SEC-18), publie **les deux** clés publiques
  (keyring APT avec 2 clés, `gpgkey=` avec 2 URL, 2 fichiers `.rsa.pub`) pendant la période de
  transition, signe avec la nouvelle, puis retire l'ancienne après confirmation explicite.
- Import d'une clé existante : `lockmaster keys import --openpgp key.asc`. Une clé qui a été stockée sans
  phrase de passe ou montée sur un serveur exposé (piège G4) est considérée comme exposée : on la
  remplace par rotation au lieu de l'importer (SEC-27).
  Pour un dépôt RPM, l'import (M9) devra contrôler la limite de 255 octets sur chaque liaison et chaque
  autocertification. `requirePortableSubkey` ne convient pas tel quel : il exige une seule sous-clé, alors
  qu'une clé importée peut avoir plusieurs sous-clés ou plusieurs liaisons. Une clé hors limite est refusée
  ou, si sa liaison est refaite, l'opérateur en est averti : jamais de réécriture silencieuse.
- Rotation d'urgence (paquet malveillant signé, clé compromise) : `lockmaster keys emergency-rotate`
  (SEC-06, runbook M9).
- Extension future : clés dans un HSM (PKCS#11) / KMS, derrière l'interface `KeyStore` **du signataire**.
