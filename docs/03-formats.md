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
   modifiables par le groupe ou par tous, bit collant ou non, et chemins qui s'exécutent ou se lisent en
   root sans script mainteneur. La liste de ces chemins est dans `src/formats/common/sensitive-paths.ts`
   : tâches planifiées et exécution à la connexion (`/etc/cron*`, `/etc/periodic/`, `/etc/profile*`,
   `/etc/update-motd.d/`, `/etc/logrotate*`), comptes et élévation (`/etc/passwd`, `/etc/shadow`,
   `/etc/sudoers*`, `/etc/doas*`, `/etc/pam.d/`), éditeur de liens, noyau, systemd, udev et D-Bus
   (`/etc/ld.so.preload`, `tmpfiles.d`, `sysusers.d`, `sysctl*`, `binfmt.d`, `/lib/modules`, unités),
   démarrage (`/boot/`, `/etc/kernel/`, initramfs, `/etc/grub.d/`, `/etc/default/`), gestionnaires de
   paquets (`/etc/apt/`, `/var/lib/dpkg/`, `/usr/lib/rpm/`, `/lib/apk/`, `/usr/sbin/policy-rc.d`),
   confiance TLS (`/etc/ssl/`, `/etc/pki/`) et `/usr/local/`. Ce sont des faits de la règle intégrée
   `sensitive-content` (SEC-02, `docs/04`).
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
   Compresseur absent = gzip (comme `rpmte.c`) ; `lzma` refusé (ADR-0015) ; payload autre que cpio refusé ;
   paquet source (lead de type 1) refusé.
5. Calculer `headerStart`/`headerEnd` (octets) : requis par `<rpm:header-range>` dans `primary.xml`
   (`ParsedPackage.headerRange`).
6. Contrôles de structure repris de `lib/header.c` (rpm 4.19.1) : région et trailer couvrant tout
   l'en-tête, entrées croissantes sans chevauchement, types, alignements, nombres, chaînes terminées
   avant le trailer, tags connus au type **exact** (rpm tolère un autre type chaîne, mais lit alors une
   traduction choisie selon la locale du client : nom, version ou scriptlet différents d'un hôte à
   l'autre), table `HEADERI18NTABLE` à une seule locale et chaînes traduites à un seul élément,
   doublons refusés ; texte republié sans C0, DEL, C1, U+FFFE ni U+FFFF (XML 1.0) ; dossiers
   absolus et canoniques, noms de fichiers sans `/`, `.` ni `..` ; numéros de tags dans
   `src/formats/rpm/tags.ts` avec leur source. Scriptlets signalés (SEC-02) par leur corps ou leur
   seul interpréteur (`%post -p`) : `%pretrans`, `%pre`, `%post`, `%preun`, `%postun`, `%posttrans`,
   `%preuntrans`, `%postuntrans`, `%verifyscript`, déclencheurs (`%triggers`, `%filetriggers`,
   `%transfiletriggers`).

### 3.2 Arborescence publiée

```
/rpm/<repo>/<canal>/<basearch>/
  repodata/repomd.xml
  repodata/repomd.xml.asc               (signature détachée armurée)
  repodata/<sha256>-primary.xml.gz
  repodata/<sha256>-filelists.xml.gz
  repodata/<sha256>-other.xml.gz
  Packages/<n>/<name>-<version>-<release>.<arch>.rpm  fichier immuable
  repodata/ -> lien vers _gen/<N>/ (bascule atomique)
/keys/RPM-GPG-KEY-lockmaster-<repo>
```

`noarch` est inclus dans chaque `<basearch>`. Option : `primary.xml.zst` (dnf5) en plus de gzip.

### 3.3 Métadonnées

- `primary.xml` : `<package type="rpm">` avec `name`, `arch`, `version epoch= ver= rel=`,
  `checksum type="sha256" pkgid="YES"`, `summary`, `description`, `packager`, `url`,
  `time file= build=`, `size package= installed= archive=`, `location href=`, `format` avec
  `rpm:license`, `rpm:vendor`, `rpm:group`, `rpm:buildhost`, `rpm:sourcerpm`, `rpm:header-range`,
  `rpm:provides/requires/conflicts/obsoletes` (entrées `name flags epoch ver rel pre`), et les
  fichiers « primaires » (`/etc/*`, `*bin/*`, `/usr/lib/sendmail`) comme createrepo.
- `filelists.xml` : tous les fichiers (`<file type="dir|ghost">`).
- `other.xml` : changelogs (limiter aux N derniers, défaut 10).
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
    amont dans les instructions client ;
  - `resign` (défaut pour l'upload interne) : ajouter/remplacer la signature d'en-tête
    (`RSAHEADER`/`OPENPGP`, signature v4 sur les octets du header) avec la clé du dépôt.
    La demande `rpm-header` du signataire rend le paquet de signature binaire à y placer. Il couvre l'en-tête
    principal entier, magie de 8 octets comprise, comme `SHA256HEADER`. L'en-tête doit porter `PAYLOADDIGEST` en
    SHA-256 et faire au plus 11,25 Mio ; son nom et ses `Obsoletes` (1 000 au plus) doivent être conformes
    aux motifs de la clé (ADR-0009, précision du 2027-01-01). `RSAHEADER` est réservé aux
    signatures RSA (format_v4.md de rpm) ; le tag d'une signature Ed25519 reste à vérifier.
    Le paquet re-signé est un **nouveau blob** (nouveau sha256) ; l'original est conservé et lié.
    Compatibilité : clés **RSA 4096** par défaut (RHEL 9/10 n'acceptent pas toutes les courbes).
    Ce mode doit être validé en e2e par `rpm -K` et `dnf install` sur Rocky 9 et Rocky 10.
    Déjà vérifié sur les deux : un paquet portant la signature du signataire passe `rpmkeys -K` avec sa clé
    importée (`test/e2e/publish/signer-rpm.test.ts`).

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
/apk/<repo>/_gen/<canal>/<N>/<arch>/APKINDEX.tar.gz   une génération par canal, toutes architectures
/apk/<repo>/<canal>/<arch>/APKINDEX.tar.gz            lien vers ../../_gen/<canal>/<N>/<arch>/APKINDEX.tar.gz
/apk/<repo>/<canal>/<arch>/<pkgname>-<pkgver>.apk     fichier immuable
/apk/<repo>/<canal>/noarch/<pkgname>-<pkgver>.apk     paquet noarch, un seul fichier pour toutes les architectures
/keys/<keyname>.rsa.pub
```

- Une génération couvre tout le canal (ADR-0003, précision du 2027-01-01) ; ses liens, un par architecture du
  dépôt, basculent l'un après l'autre, après l'envoi des `.apk`. Chaque lien désigne un fichier : nginx le
  suit avec sa configuration livrée (`disable_symlinks if_not_owner`, e2e).
- **Paquets `noarch`** : apk cherche le fichier dans le dossier que nomme le champ `A:` de l'index (constaté sur
  apk-tools 2.14.4 et 2.14.12). Lockmaster garde `A:noarch`, liste le paquet dans l'index de chaque
  architecture et publie un seul fichier sous `noarch/`. Alpine réécrit au contraire `A:`
  (`apk index --rewrite-arch`) et copie le fichier dans chaque architecture.
- Chemins calculés et validés par `src/infra/storage/paths.ts` (`apkPackagePath`, `apkIndexPath`).

### 4.3 `APKINDEX.tar.gz`

- Contenu : `DESCRIPTION` (`Lockmaster <repo>`) + `APKINDEX`, blocs suivis d'une ligne vide, champs dans l'ordre
  d'`apk index` : `C: P: V: A: S: I: T: U: L: o: m: t: c: k: D: p: i:`. Un bloc est construit depuis une liste de
  clés autorisées de `.PKGINFO` (`src/formats/apk/index-builder.ts`), jamais par recopie ; `apk index` n'écrit ni
  `r:` ni les déclencheurs, Lockmaster non plus. `S:` est la taille du fichier, `I:` le `size` de `.PKGINFO`.
  Paquets triés par nom puis version : mêmes paquets, mêmes octets.
- Limites d'apk, mesurées sur 2.14.4 et 2.14.12 :
  - les lignes d'un bloc autres que `D:`, `p:` et `i:` tiennent dans 2048 octets, sinon l'installation du paquet
    échoue (« Metadata for package ... is too long ») ;
  - une ligne de plus de 128 Kio rend **tout l'index** illisible (« No buffer space available ») ;
  - au chargement de l'index, chaque commande apk coûte, pour chaque paquet, le produit du nombre de ses `D:` par
    celui de ses `p:` (4000 x 4000 : 2,5 s), même si le paquet n'est jamais installé ;
  - une dépendance absente de 300 octets fait planter `apk add` (« Segmentation fault »), pas de 256.
- `replaces` n'est pas dans l'index, mais apk le recopie dans `/lib/apk/db/installed` par un tampon de 5120 octets,
  partagé avec les lignes `q:` (`replaces_priority`), `s:` (étiquette du dépôt), `f:` (fichiers en erreur), le premier
  `F:` (dossier) et son `M:`. Au-delà, `apk add` rend 0 mais enregistre une base tronquée : le client ne connaît
  plus ses autres paquets. Ce fait est établi par la mesure sur les images épinglées d'Alpine 3.20 (2.14.4) et 3.22
  (2.14.12) : 5120 octets passent, 5121 tronquent ; 2048 octets de `replaces` tronquent avec un premier dossier de
  4000 octets. Les sources l'expliquent (`apk_db_write_fdb` et `apk_db_write_config`, `src/database.c`), lues dans
  une copie qui se déclare de ces versions sans que son origine ait pu être vérifiée. Deux bornes, relevées face aux
  paquets officiels x86_64 le 2027-01-01 :
  - `replaces` : 768 octets, espaces compris. Maximum dans le `.PKGINFO` des 50 559 paquets de 3.20 et 3.22 (main et
    community) : 324 ;
  - chemin d'un dossier déclaré : 1024 octets, à l'inspection (`src/formats/apk/directory-path.ts`). Maximum dans
    25 902 des 26 388 paquets de 3.22, tous ceux d'au plus 20 Mo : 176. apk accepte 4080 octets : avec un tel chemin,
    `replaces` à 768 octets et une étiquette de 64 caractères, deux paquets sans dossier placés avant suffisaient à
    tronquer la base. Un fichier au chemin long dont le dossier n'a pas d'entrée n'est pas concerné : apk refuse de
    l'installer et n'écrit pas ce dossier, même s'il existe déjà chez le client.
- Les autres lignes ont leur propre tampon (un nom de fichier) ou aucun (`triggers`).
- Ce tampon n'est vidé qu'au premier `F:` : les lignes des paquets sans dossier s'additionnent de l'un à l'autre, puis
  à celles du paquet à dossier qui suit dans l'ordre des noms.
  N'écrivent pas de `F:` (mesuré) : un paquet vide, une entrée dont le nom commence par un point (`.dummy`,
  `.cache/`, `./usr/`), un dossier dont le nom contient `/./`, un fichier dont le dossier n'a pas d'entrée, un
  fichier de type nul. En écrivent : un dossier explicite, un fichier ou un lien à la racine.
  - Sans dossier explicite, `replaces` est borné à 64 octets, à l'inspection, qui lit les données
    (`src/formats/apk/directoryless-replaces.ts`). Un refus complet écarterait des paquets officiels : 100 des 4963
    paquets à `replaces` n'ont aucun dossier, dont 51 qu'apk extrait (`size` non nul) ; maximum 44 octets.
  - Limite connue, non couverte à la lecture d'un paquet seul : `q:`, `s:` et `f:` s'additionnent aussi. Nombre de
    paquets sans dossier qui précèdent, dépôt au nom de 64 caractères, quand le paquet suivant est aux deux bornes
    (768 et 1024 octets, avec priorité) : avec `replaces` à 64 octets et une priorité, 22 passent et 23 tronquent ; avec
    la seule étiquette (`s:`, écrite même à `size` nul, où apk n'extrait rien), 48 passent et 49 tronquent. Au pire
    calculé, avec `f:` et les droits les plus longs, 21 passent. Devant un paquet ordinaire, les seuils sont plus
    hauts (35 et 76). Le nombre de paquets sans dossier d'un canal est donc à borner à l'admission (`docs/09` §M5).
- Un paquet est donc refusé dès sa lecture au-delà de 512 `depend`, 2048 `provides`, 64 `install_if`, 262 144 pour
  le produit `depend` x `provides`, 768 octets de `replaces`, ou si une relation de ces quatre champs dépasse 255
  octets, version comprise. Maximums relevés le 2027-01-01 dans les index officiels (main et community, 24 171
  paquets en 3.20 et 26 388 en 3.22) : 396 `depend`, 1152 `provides`, 7 `install_if`, 156 816 pour le produit, 212
  octets pour une relation. Le pire paquet admis coûte environ 0,04 s à chaque commande apk.
- Ce coût s'additionne d'un paquet à l'autre du canal. Au-delà de 4 194 304 pour un index (environ 0,6 s ; 731 437
  pour le plus gros index officiel), la publication le signale (`publish.index.slow_for_clients`) sans échouer : un
  refus bloquerait le canal, correctifs compris.
- Champ qui ne peut pas être écrit (trop long, séparateur de ligne U+2028 ou U+2029, mot `ustar`) : un texte
  informatif (`T: U: L: o: m: c:`) est omis, le paquet reste publié et l'omission est journalisée
  (`publish.index.fields_omitted`) ; apk s'en passe. L'identité et les relations ne sont jamais omises : le
  paquet est refusé dès sa lecture (upload, import), et la publication échoue en le nommant s'il est quand même
  en base.
- Sont aussi refusés dès la lecture, car le signataire ou la cible refuserait ensuite tout le canal : un nom de
  paquet ou un `provides` versionné hors espace de noms de plus de 128 caractères, un nom de fichier
  `<nom>-<version>.apk` de plus de 255 octets. Tout paquet accepté dont les noms suivent les motifs du dépôt est
  donc publiable (propriété vérifiée par `test/unit/publish/apk-publishable.test.ts`).
- Rien dans un APKINDEX ne dit son canal ni sa génération : la vérification d'une génération relue contrôle la
  signature, le nom de clé, les architectures et l'absence de tout autre fichier, pas le canal.
- Construction : flux gzip n°1 = tar **sans bloc de fin** contenant
  `.SIGN.RSA256.<keyname>.rsa.pub` (signature RSA PKCS#1 v1.5 SHA-256 du flux gzip n°2) ;
  ce flux, non signé, est écrit sans compression et relu octet pour octet ;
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
  l'index signé (confirmé par `test/e2e/publish/apk-client.test.ts` sur Alpine 3.20 et 3.22). Les paquets sont donc publiés avec les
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

- Scripts d'un paquet au nom long : apk garde les scripts d'un paquet installé dans `/lib/apk/db/scripts.tar`, sous un
  nom coupé à 99 caractères. Quand `<nom>-<version>` est trop long, il ne reconnaît plus le script et ne l'exécute
  pas, sans erreur (mesuré sur 2.14.4 et 2.14.12) : `.post-deinstall` au-delà de 53 caractères, `.pre-deinstall`
  au-delà de 54, `.trigger` au-delà de 60 quand un autre paquet le déclenche plus tard. Les scripts d'installation
  et de mise à jour, lus dans le `.apk`, s'exécutent toujours. Lockmaster ne refuse pas un tel paquet.

### 4.4 Configuration client

```sh
# Le nom du fichier doit être EXACTEMENT <keyname>.rsa.pub (celui de .SIGN.RSA256.<keyname>.rsa.pub),
# sinon apk répond « UNTRUSTED signature ».
# Clé déposée hors bande (SEC-03) dans /etc/apk/keys/<keyname>.rsa.pub : empreinte affichée par l'UI, à
# comparer avec (SHA-256 de la clé publique en SPKI DER, outils de busybox) :
grep -v '^-----' /etc/apk/keys/<keyname>.rsa.pub | base64 -d | sha256sum
# Dépôt ÉTIQUETÉ (SEC-02) : ses paquets ne sont installés que s'ils sont demandés avec @<repo>.
echo "@<repo> https://repo.example.com/apk/<repo>/stable" > /etc/apk/repositories.d/lockmaster-<repo>.list
apk --cache-max-age 0 update && apk add monpaquet@<repo>
```

`--cache-max-age 0` est nécessaire pour voir tout de suite un correctif ou un retrait. Règle d'apk-tools
(`apk_cache_download`, `src/database.c`) : un index en cache depuis au plus `cache_max_age` est repris sans
aucune requête au serveur, soit 4 heures par défaut (`4*60*60`, même fichier).
- `apk add` et `apk upgrade` suivent cette règle dans toutes les versions lues (2.14.4, 2.14.9, 2.14.10 et
  2.14.12 à 2.14.15).
- `apk update` seul y échappe en 2.14.4 (`.forced_force = APK_FORCE_REFRESH`, `src/app_update.c`), plus à partir
  de 2.14.9 : il pose `cache_max_age = 0` (`src/apk.c`), relu ensuite comme « valeur par défaut ». L'option
  `--cache-max-age 0` donne -1, qui désactive bien le cache.
- Une mise à jour planifiée enchaîne donc `apk --cache-max-age 0 update` et `apk upgrade`. Avec `upgrade`,
  l'option seule ne suffit pas en 2.14.4, où 0 vaut aussi « par défaut ».
- Aucun en-tête HTTP du serveur ne change ce délai, puisqu'aucune requête ne part.

Relevé sur 2.14.4 et 2.14.12 en comptant les requêtes reçues par nginx ; `test/e2e/publish/apk-client.test.ts`
vérifie qu'un correctif et un retrait sont vus aussitôt avec la commande de la configuration client.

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
