# ADR-0017 : Le signataire ne signe plus les paquets APK ; le membre contrôle est contrôlé à l'upload

- Statut : accepté (décision du porteur, 2026-12-19)
- Date : 2026-12-19
- Modifie ADR-0009 (type de demande `apk-package` retiré du tableau des contrôles et de sa précision
  APK) et `docs/03` §4.3 (mode `resign` des paquets APK)

## Contexte

ADR-0009 prévoyait deux signatures RSA APK : `apk-index` (flux n°2 d'`APKINDEX.tar.gz`) et
`apk-package` (membre contrôle d'un `.apk`, mode `resign`). En mode `resign`, la publication
reconstruisait un membre contrôle canonique, et le signataire refusait de le signer s'il contenait
ce qu'une lecture décalée d'apk pourrait relire autrement (ADR-0009, précision APK).

Lecture d'apk-tools 2.14 (ADR-0009, à confirmer par l'e2e de M5) :
- **Depuis un dépôt, apk ne vérifie pas la signature d'un `.apk`.** Il compare seulement le membre
  contrôle (membre gzip n°2) à l'empreinte `C:` de l'index signé (`apk_db_unpack_pkg`,
  `APK_SIGN_VERIFY_IDENTITY`).
- **`C:` ne couvre ni le membre de signature (n°1) ni le membre de données (n°3).** apk lit les trois
  membres comme un seul flux tar et ne vérifie que la magie `ustar` de chaque en-tête. Quiconque peut
  réécrire le fichier publié (serveur de dépôt ou compte rsync compromis, ADR-0008) peut placer dans
  le membre n°1 une entrée qui déborde, et décaler la lecture d'apk dans le membre n°2 sans changer
  `C:`. Il peut ainsi lui faire lire un en-tête caché dans un script ou un bourrage, avec un script
  d'installation exécuté en root, une tranche de `.PKGINFO` tronquée (`replaces = busybox-extras`
  lu `replaces = busybox`), ou un script forgé dont le contenu est une tranche du membre contrôle
  (en-têtes tar, lignes de `.PKGINFO` et scripts), exécutée par le shell.
- Depuis un dépôt, apk prend `pkgname` et `provides` dans l'index signé. Dans `.PKGINFO`, il ne lit à
  l'installation que `replaces`, `replaces_priority`, `triggers` et `datahash`.

Signer le paquet ne protège pas de cette attaque, puisque apk ne vérifie pas cette signature depuis
un dépôt. Ce qui protégeait, c'était le contenu du membre contrôle publié : en `resign`, un membre
reconstruit par Lockmaster et filtré par le signataire. La signature n'était qu'un moyen d'imposer
ce filtre, et ce moyen était fragile : il reposait sur le détail du code de lecture d'apk-tools, et
une garde a déjà été contournée pendant la revue (commentaire rempli d'octets nuls, corrigé par
`48763ba`). De plus, pour `apk add ./x.apk`, seul cas où la signature du paquet est vérifiée, elle ne
garantissait pas le nom relu après un décalage.

## Décision

1. **Retrait de `apk-package`.** Le type de demande `sign` / `apk-package` est retiré du protocole du
   signataire, de son journal (`SIGNATURE_KINDS`) et du client (`signApkPackage`). Une demande
   `apk-package` est refusée comme un type inconnu (`SIGNER_REQUEST_INVALID`) et journalisée avec le
   type `unknown`, sans signature, même avec une clé APK valide du dépôt. Le lecteur du membre
   contrôle présenté à la signature (`readApkControlMember`) disparaît de
   `src/formats/apk/signing-input.ts`.
2. **Seul l'APKINDEX est signé** par la clé RSA du dépôt (`apk-index`, inchangé). Les paquets APK sont
   publiés avec les octets analysés par le pipeline (SEC-25), sans re-signature.
3. **Contrôle du membre contrôle à l'upload (M4).** Les gardes du signataire deviennent des contrôles
   de validation du pipeline (`docs/04` §2.2), appliqués à **tout** `.apk` reçu (upload, import amont,
   miroir), avant les analyses. Un échec est un refus de format (`rejected`), fail closed, qu'aucune
   décision humaine ne lève. Dans le membre contrôle tel qu'il sera publié :
   - la magie `ustar` n'apparaît qu'à la place prévue de chaque en-tête ;
   - aucun fichier de contrôle autre que `.PKGINFO` ne contient une ligne lisible comme une clé de
     `.PKGINFO` (`clé = valeur`) ou comme une ligne d'APKINDEX (`X:valeur`) ;
   - `.PKGINFO` ne contient aucun octet nul ;
   - aucune lecture tronquée de `.PKGINFO` ne peut changer `replaces`, `replaces_priority` ou
     `triggers` sans faire échouer apk. Celle d'ADR-0009 (769 octets non nuls après la ligne) supposait
     un `.PKGINFO` écrit par Lockmaster avec un bourrage final : appliquée aux paquets abuild, où
     `datahash` est la dernière ligne, elle refuserait la plupart des vrais paquets. Forme retenue,
     à confirmer en e2e : `datahash` présent une seule fois, en dernière ligne, suivi seulement de son
     saut de ligne (disposition d'abuild). Une tranche relue commence toujours au début de `.PKGINFO` ;
     tronquée avant `datahash`, elle perd l'empreinte des données, et apk compare alors contrôle et
     données ensemble à `C:`, ce qui échoue ; tronquée dans `datahash`, l'empreinte est fausse ;
   - aucun en-tête du membre contrôle ni aucune valeur de `.PKGINFO` ne peut s'exécuter si une tranche
     du membre est relue comme un script : en-têtes stricts (`linkname` vide, `uname` et `gname` limités
     à `[a-z0-9_-]`, aucun saut de ligne), et aucune substitution de commande dans les valeurs de
     `.PKGINFO` (`$`, accent grave). La liste exacte est fixée en M4 : interdire aussi `;`, `|` ou `>`
     refuserait les lignes `maintainer = Nom <e-mail>` des paquets officiels.
   Ces contrôles sont des fonctions pures de `src/formats/apk/` et ont leurs tests de propriété. M4
   les valide sur les vrais paquets d'Alpine 3.20 et 3.22 déjà utilisés en e2e (`docs/10`) : aucun
   refus à tort d'un paquet officiel.
4. **`sign_mode` vaut toujours `preserve` pour un dépôt `apk`.** La création d'un dépôt `apk` pose
   `preserve`, et la migration de M5 qui introduit la publication APK ajoute la contrainte
   `CHECK (format <> 'apk' OR sign_mode = 'preserve')`. Le défaut `resign` reste celui des dépôts `deb` et
   `rpm`.
5. **Sens inverse fermé.** La clé RSA du dépôt est dans `/etc/apk/keys` des clients. Une signature
   `apk-index` ne doit donc jamais pouvoir servir de signature de membre contrôle pour
   `apk add ./x.apk`. Trois propriétés du contenu accepté pour `apk-index` le garantissent
   aujourd'hui, et toute évolution du lecteur doit les conserver :
   - `DESCRIPTION` ne contient aucun saut de ligne ;
   - toutes les lignes d'`APKINDEX` sont de la forme `X:valeur` ;
   - après un décalage, la première ligne relue contient les octets nuls 500 à 511 d'un en-tête tar.

   Aucune clé de `.PKGINFO` (`pkgname`, `datahash`) n'est donc lisible dans un index signé. Un test
   refuse une `DESCRIPTION` sur plusieurs lignes.
6. **Installation depuis le dépôt seulement.** Les instructions client (`docs/03` §4.4) restent
   l'installation depuis le dépôt étiqueté, jamais depuis un fichier téléchargé.
7. **Preuve en e2e (M5, Alpine 3.20+).** Trois cas sont attendus :
   - un paquet non re-signé (clé d'origine absente de `/etc/apk/keys`) s'installe depuis un dépôt dont
     l'index est signé ;
   - un paquet dont le membre contrôle ne correspond pas à `C:` est refusé ;
   - sans la garde, apk suit le décalage vers un tar caché dans un script ; avec la garde, ce paquet est
     refusé dès l'upload ;
   - une lecture tronquée de `.PKGINFO` (membre n°1 forgé, avec et sans membre de données) fait échouer
     apk ;
   - un script forgé couvrant le membre contrôle, membre de données supprimé : l'e2e établit si apk
     exécute un script avant d'avoir vérifié `C:`. Si oui, la reconstruction à la publication (voie 2)
     devient probablement nécessaire.

   Si l'e2e contredit la lecture d'apk-tools, ou si M4 ne trouve pas de garde contre les lectures
   tronquées compatible avec les vrais paquets, un nouvel ADR choisit entre deux voies : rétablir une
   reconstruction du membre contrôle à la publication (nouveau `C:`, octets publiés différents des
   octets analysés, SEC-25), ou rétablir une signature des paquets.

## Justification

- La sécurité d'une installation depuis le dépôt repose sur l'index signé, sur `C:` et sur le
  contenu du membre contrôle publié. Le signataire protège l'index ; le pipeline doit protéger le
  contenu, car `C:` ne fige pas la façon dont apk le relit.
- Contrôler à l'upload couvre aussi les paquets importés en `preserve`, que la re-signature ne
  touchait pas : avec la conception précédente, un paquet amont piégé de cette façon était publié tel
  quel.
- Les octets publiés restent ceux qui ont été analysés par ClamAV et Grype (SEC-25), sans
  reconstruction à vérifier.
- Une signature de paquet qui ne garantit pas le nom relu par `apk add ./x.apk` donne une confiance
  que le format ne permet pas d'établir.
- Le retrait réduit la surface du signataire (objectif inférieur à 2 000 lignes, ADR-0009).

## Alternatives écartées

- **Garder `apk-package` et ses gardes dans le signataire** : la signature est inutile depuis un dépôt,
  les gardes ne couvrent pas les paquets en `preserve`, et elles dépendent d'un membre reconstruit.
- **Reconstruire un membre contrôle canonique à la publication** (voie 2 de la revue) : les gardes
  s'appliquent à un contenu maîtrisé, bourrage compris, mais les octets publiés diffèrent des octets
  analysés (SEC-25), et chaque paquet amont reçoit un nouveau `C:`. C'est la solution de repli si la
  garde contre les lectures tronquées n'a pas de forme compatible avec les vrais paquets (décision 7).
- **Re-signer côté application** : interdit, aucune clé privée hors du signataire (invariant 6).
- **Clé RSA distincte pour les paquets** : ne règle pas la lecture décalée, et la signature reste
  inutile depuis un dépôt.
- **Format APK v3 (ADB), signé de bout en bout** : hors périmètre v1 (`docs/03` §4.3), Alpine 3.20+
  utilise encore apk-tools 2.x.

## Conséquences

- **Signataire et client** : `src/domain/signer-protocol.ts`, `src/signer/checks.ts`,
  `src/signer/journal.ts`, `src/signer-client/client.ts`, `src/formats/apk/signing-input.ts`
  (`readControlFiles` redevient privé dans `layout.ts`). La migration fusionnée `0001_signer.sql`
  garde `apk-package` dans un commentaire de la colonne `kind` (aucune contrainte) : elle n'est pas
  modifiée.
- **Pipeline (M4)** : nouveaux contrôles de validation APK (décision 3), avec leurs tests, dont ceux
  qui portaient sur le signataire : script contenant un tar caché, ligne de `.PKGINFO` ou d'APKINDEX
  dans un script, octet nul dans `.PKGINFO`, `datahash` absent, répété ou suivi d'une autre ligne,
  champ d'en-tête hors forme, substitution de commande dans une valeur. SEC-02 n'est pas fermée sans
  eux. Ce dernier cas (script forgé) existait déjà avec l'ancienne reconstruction, qui recopiait
  `pkgdesc` telle quelle.
- **Risque résiduel** : en plus des noms non contrôlés d'ADR-0009 (`install_if`, provides à espace de
  noms ou sans version), `C:` est un SHA-1. Un uploader qui produit deux membres contrôle en
  collision, de connivence avec un serveur de dépôt compromis, peut faire servir l'autre version.
  C'est inhérent à apk v2 et indépendant de cette décision.
- **Tests** : une demande `apk-package` est refusée et journalisée (`test/security/SEC-07*`,
  `test/unit/signer/protocol.test.ts`) ; une `DESCRIPTION` sur plusieurs lignes est refusée
  (`test/unit/formats/apk/signing-input.test.ts`) ; l'aide de fixture `signablePkginfoText`
  disparaît.
- **Documents mis à jour** : ADR-0009 (statut, tableau, précision APK), `docs/00` (G2), `docs/03`
  §4.3, `docs/04` §2.2, `docs/05` (`sign_mode`, commentaire de `signature_log.kind`), `docs/09` (M4
  et M5), `docs/11` (SEC-01, SEC-02, SEC-25).

## Précision (2026-12-19) : script forgé, premier en-tête strict

Lecture d'apk-tools 2.14 (`2.14-stable`, à confirmer par l'e2e de M5) :
- Un script ne s'exécute qu'après la vérification du membre contrôle contre `C:`
  (`apk_db_run_pending_script` exige `control_verified`). Dans l'attaque, ce membre est inchangé : la
  vérification réussit et le script forgé s'exécute.
- `apk_db_run_script` (src/database.c) le lance par `execve`, sans repli sur un shell. Un fichier qui
  commence par `#!`, un binaire ELF ou toute magie enregistrée dans binfmt_misc suffit donc.
- L'en-tête forgé doit être à cheval sur la fin du membre de signature, sinon ce membre serait pris pour
  le contrôle et `C:` échouerait. Le script commence alors dans le premier bloc de 512 octets du membre
  contrôle : entre les octets 1 et 250 si la magie `ustar` (5 octets comparés par apk) reste dans le
  membre de signature, jusqu'à 507 si ce premier bloc fournit lui-même la magie.

Le parseur APK (`src/formats/apk/layout.ts`, `requireStrictFirstHeader`) refuse donc tout `.apk` dont le
premier en-tête du membre contrôle a un octet libre, octets ignorés par notre lecteur tar compris :
- nom exact d'un fichier de contrôle (type `0`), ou nom d'en-tête pax de GNU tar (`./PaxHeaders/<fichier>`,
  `./PaxHeaders.<n>/<fichier>`, type `x`), suivi de nuls ;
- mode, uid, gid, taille, mtime, somme de contrôle, devmajor et devminor en chiffres octaux, espaces et
  nuls ;
- magie POSIX ou GNU exacte, et aucun autre `ustar` dans le bloc (un `uname` comme `aaaaaustar` fournirait
  une seconde magie, donc un en-tête décalé lisible par apk dans ce bloc) ; `uname` et `gname` en
  `[a-z0-9_-]` suivis de nuls ;
- lien, préfixe et bourrage entièrement nuls ; aucun `#!` dans le bloc.

Aucun `#!`, aucun en-tête ELF ni aucune magie binaire ne peut alors commencer le script forgé. Un vrai
script commence au moins à l'octet 512 et n'est pas touché. Ce contrôle couvre les en-têtes stricts de la
décision 3. L'interdiction de la substitution de commande dans les valeurs de `.PKGINFO` n'est nécessaire
que si l'e2e montre un repli sur un shell. L'e2e de M5 essaie aussi la variante ELF, pas seulement `#!`.

## Précision (2026-12-30) : liste de la décision 3, lecture qui déborde dans les données

La revue de sécurité de la garde (M4) a montré que les contrôles de lignes ne portaient que sur le contenu
des fichiers de contrôle. Le bourrage qui suit chaque fichier et les données des en-têtes pax (`comment`,
`uname`... acceptent un texte libre, sauts de ligne compris) restaient libres : un uploader complice y
plaçait `datahash = <autre empreinte>`, qu'une entrée `.PKGINFO` forgée par un réécrivain du fichier publié
relisait après la vraie ligne. La liste retenue (`docs/03` §4.3, `src/formats/apk/control-guard.ts`)
impose donc que tout octet du membre contrôle soit dans un en-tête strict, dans le contenu contrôlé d'un
fichier, dans un en-tête pax limité aux clés d'abuild (`atime`, `ctime`, `mtime` décimaux, `path` et
`size`), ou nul. `.PKGINFO` doit aussi être la première entrée, comme chez abuild : une entrée `.SIGN.*`
forgée ne peut plus sauter que lui, et apk échoue faute de `datahash`. Aucun refus sur 235 paquets
officiels d'Alpine 3.20 et 3.22.

**Risque ouvert, à prouver par l'e2e de M5.** D'après la lecture d'apk-tools 2.14, non vérifiée dans les
sources : la frontière entre membre contrôle et membre de données déclenche la vérification de `C:` quelle
que soit la position du lecteur tar. Une entrée forgée (à cheval sur la fin du membre de signature) qui
déborde dans le membre de données ferait alors relire à apk, sur une grille décalée, des lignes de
`.PKGINFO` (`replaces`, `triggers`) et un tar caché dans le contenu d'un fichier de données, sans qu'échouent
`C:` ni `datahash`. Les entrées cachées échapperaient à l'inventaire et à la revue. Conditions : un uploader
complice et la réécriture du fichier publié (serveur de dépôt, miroir). Refuser tout `ustar` dans les
données refuserait busybox et libarchive ; la voie 2 (reconstruction du membre contrôle) ne ferme pas ce
cas. L'e2e de M5 ajoute donc ce cas à la décision 7 ; s'il se confirme, un nouvel ADR choisit la réponse
(par exemple un inventaire qui lit chaque `ustar` du membre de données comme le ferait apk).
