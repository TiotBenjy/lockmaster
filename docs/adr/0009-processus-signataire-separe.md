# ADR-0009 : Processus signataire séparé (`lockmaster-signer`)

- Statut : accepté (décision du porteur, 2026-10-24), résout SEC-07 de `docs/11`
- Amende : ADR-0001 (deux processus : l'application et le signataire), ADR-0007 (livraison)
- Amendé par : ADR-0017 (type de demande `apk-package` retiré, les paquets APK ne sont pas signés) ;
  amendement du 2026-12-19 (demandes `rpm-repomd` et `rpm-header` reportées en M5) ; ADR-0018
  (initialisation du signataire)

## Contexte

Les clés de signature (une par dépôt, SEC-05) permettent de faire installer du code en root sur
toute la flotte. Dans la conception initiale, elles étaient déchiffrées dans le processus Node qui
reçoit les paquets du réseau et analyse leur contenu non fiable. Une faille dans cette analyse
(exécution de code) aurait permis de **copier** les clés et de signer ensuite n'importe quoi, hors
de toute surveillance.

## Décision

Un second programme, **`lockmaster-signer`**, détient seul les clés privées et effectue toutes les
signatures. Il est livré dans le même artefact que l'application (`lockmaster signer serve`) mais tourne :

- sous un **compte Linux distinct** (`lockmaster-signer`), qui seul peut lire ses fichiers et sa clé maîtresse ;
- **sans réseau** (`PrivateNetwork=yes` / `Network=none`) ;
- en n'exposant qu'un **socket Unix** (`/run/lockmaster-sign/sign.sock`, mode 0660, groupe `lockmaster-sign`
  dont seul le compte de l'application est membre).

L'application ne possède plus aucune clé privée : elle envoie au signataire ce qu'il faut signer.

### Ce que le signataire vérifie avant de signer

Il ne lit **pas** la base de l'application (partager ce volume entre comptes casserait la séparation,
et l'application écrit cette base de toute façon). Il vérifie ce qu'on lui demande de signer :

| Type de demande | Clé utilisée | Contrôles |
|---|---|---|
| `apt-release` (renvoie `InRelease` + `Release.gpg`) | OpenPGP du dépôt | analyse RFC 822 stricte ; `Origin`/`Label` = identité liée à la clé ; `Date` ~maintenant (±5 min) ; `Valid-Until` <= Date + 30 j ; uniquement des lignes de sommes de contrôle bien formées |
| `rpm-repomd` (renvoie `repomd.xml.asc`) | OpenPGP du dépôt | XML bien formé, élément racine `repomd`, `revision` ~maintenant, uniquement des entrées `data` |
| `rpm-header` (signature d'en-tête de paquet, mode `resign`) | OpenPGP du dépôt | en-tête RPM analysé avec les mêmes limites que `docs/03` ; `NAME` conforme aux motifs de noms liés à la clé |
| `apk-index` (renvoie la signature RSA de l'APKINDEX) | RSA APK du dépôt | flux gzip contenant un tar avec exactement `DESCRIPTION` et `APKINDEX` ; `P:` de chaque bloc conforme aux motifs liés à la clé (précision ci-dessous) |
| `apk-package` | aucune | retiré par ADR-0017 : refusé comme un type inconnu et journalisé |
| `audit-checkpoint` | clé d'audit | structure `{seq, hash, at}` uniquement |

- **Identité liée à chaque clé** : nom du dépôt, format, `origin_label`, motifs de noms autorisés.
  Elle est fixée à la création ou à la rotation de la clé, côté signataire, et ne peut être modifiée
  que par sa CLI locale (pas par le socket).
- **Limites de débit** par clé (ex. 120 signatures/minute, configurable) ; dépassement -> refus,
  alerte.
- **Journal de signatures** propre au signataire : chaque signature (horodatage, clé, type, sha256
  du contenu signé, identité de la demande) est ajoutée à un journal chaîné par hachage dans sa base,
  écrit dans journald et, si configuré, exporté hors hôte (syslog). L'application ne peut ni le
  modifier ni l'effacer. Elle peut le lire (`log` sur le socket) pour l'afficher et le rapprocher de
  ses générations : une signature sans génération correspondante déclenche une alerte.

### Opérations du socket (et rien d'autre)

`ping`, `status`, `list-keys` (parties publiques), `generate-key` (pour un dépôt, avec son identité),
`rotate-key`, `retire-key`, `sign`, `log`. **Jamais** d'export de clé privée ni de modification de
l'identité d'une clé par le socket. Le certificat de révocation OpenPGP est rendu une seule fois par
`generate-key` et `rotate-key`, puis jamais stocké ni journalisé (SEC-06, amendement ci-dessous).
L'import d'une clé existante et la rotation d'urgence passent par la CLI locale du signataire
(`lockmaster signer ...`, exécutée sous le compte `lockmaster-signer`).

Protocole : messages JSON délimités par leur longueur (préfixe 4 octets), 16 MiB maximum, validés
par zod des deux côtés, une requête par connexion, délai maximal 30 s.

### Déploiements

| Mode | Séparation obtenue | Mise en œuvre |
|---|---|---|
| **.deb / .rpm (systemd)** | par compte Linux | `lockmaster.service` (`User=lockmaster`), `lockmaster-signer.service` (`User=lockmaster-signer`, `PrivateNetwork=yes`), `lockmaster-signer.socket` (activation par socket, `SocketUser=lockmaster-signer`, `SocketGroup=lockmaster-sign`, `SocketMode=0660`) |
| **Podman rootless, deux comptes (quadlets)** : recommandé en conteneur | par compte Linux + conteneur | comptes `lockmaster` et `lockmaster-signer`, chacun avec son Podman rootless ; dossier hôte `/run/lockmaster-sign` (tmpfiles, `2750 lockmaster-signer:lockmaster-sign`) monté dans les deux ; `UserNS=keep-id` ; côté application `--group-add keep-groups` (runtime crun) ; même `SecurityLabelLevel` SELinux |
| **compose (Docker ou Podman, un seul compte)** | par conteneur | service `signer` sans réseau, seul à monter le volume des clés et la clé maîtresse du signataire ; volume `sign-sock` partagé. Protège contre une faille dans l'application, **pas** contre une évasion de conteneur : réservé aux environnements où les deux comptes ne sont pas possibles |

Fichiers de référence : `packaging/systemd/`, `deploy/quadlet/`, `deploy/compose.yaml` (décrit dans
`docs/08`).

## Justification

- La clé ne peut plus être **copiée** depuis l'application : une compromission de l'application
  permet au pire de demander des signatures conformes aux contrôles ci-dessus, pendant la durée de
  l'intrusion, et chacune est journalisée hors de portée de l'attaquant.
- Le signataire est petit (objectif < 2 000 lignes hors bibliothèques de format partagées et code pur
  de `src/domain/`, amendement ci-dessous), sans réseau ni HTTP, ce qui réduit fortement sa surface
  d'attaque.
- Même artefact, même image : pas de chaîne de livraison supplémentaire.

## Alternatives écartées

- **Signature dans l'application avec isolation de l'analyse dans des `worker_threads`** : un
  `worker_thread` partage le processus ; une faille ailleurs dans l'application donne toujours la clé.
- **HSM / KMS** : meilleure garantie (clé non extractible) mais matériel ou service externe ; reste
  possible plus tard derrière l'interface `Signer` du signataire (PKCS#11).
- **Signataire qui relit la base de l'application** : casse la séparation des comptes pour un gain faible.

## Conséquences

- Deux clés maîtresses : celle du signataire (`/etc/lockmaster-signer/master.key` ou credential systemd)
  chiffre les clés de signature ; celle de l'application chiffre ses autres secrets (OIDC, SMTP, TOTP).
- La table `signing_key` de l'application ne contient plus que les parties publiques ; les clés privées
  et le journal de signatures sont dans la base du signataire (`/var/lib/lockmaster-signer/signer.db`).
- `lockmaster init` initialise aussi le signataire (sous son compte) ; `lockmaster doctor` vérifie la séparation
  (l'application ne peut pas lire `/var/lib/lockmaster-signer`, le socket a les bons droits).
- Test e2e obligatoire : sous le compte de l'application, toute lecture des fichiers du signataire
  échoue ; une demande de signature non conforme (mauvais `Origin`, contenu arbitraire) est refusée
  et journalisée.

## Amendement (décision du porteur, 2026-11-23)

- **Certificat de révocation** : rendu une seule fois par `generate-key` et `rotate-key` (l'application
  l'affiche, par exemple à `lockmaster init`, sans le stocker ni le journaliser), conformément à
  `docs/03` §5 (« affiché une seule fois »). Le conserver pour un export ultérieur par la CLI
  contredirait « jamais stocké » (SEC-06) : il n'y a donc pas de commande d'export.
- **Régénération d'une lignée** : retirer la clé d'un dépôt puis en générer une nouvelle, avec une autre
  identité, reste possible par le socket. Chaque étape est journalisée hors de portée de l'application,
  et la flotte ne reconnaît pas la nouvelle empreinte (clés installées hors bande, SEC-03) : l'effet
  possible d'une application compromise est un déni de service, déjà possible par le seul retrait.
- **Taille** : objectif porté de 1 500 à 2 000 lignes pour `src/signer/`, la demande `sign` et ses six
  contrôles par type ne tenant pas dans l'objectif initial. Le code pur partagé avec l'application
  (`src/domain/signing-key.ts`, `src/domain/canonical-json.ts`, protocole) n'est pas compté.

## Précision (2026-11-23) : contrôles des demandes APK

Lecture d'apk-tools 2.14 (branche `2.14-stable`, à confirmer par l'e2e de M5) :
- **Pas de signature de paquet à l'installation** : depuis un dépôt, apk ne vérifie pas la signature
  du `.apk`. Il compare seulement son membre contrôle à l'empreinte `C:` de l'index signé
  (`apk_db_unpack_pkg` : `APK_SIGN_VERIFY_IDENTITY`). Un index signé suffit donc à faire installer un
  paquet.
- **Flux tar continu** : apk lit tous les membres gzip comme un seul flux tar (`gzi_read`). Il saute
  une seconde entrée `.SIGN.*` selon sa taille déclarée, exige la magie `ustar` (5 octets) à chaque
  en-tête, mais ne vérifie pas la somme de contrôle (`apk_tar_parse`). Le membre de signature n'est pas
  signé : une application compromise peut y placer une entrée qui déborde et décaler la lecture d'apk
  dans le membre signé, jusqu'à un en-tête caché dans un bourrage, un champ non lu ou un script.

Conséquences pour le signataire :
- **Tar canonique** : il n'accepte qu'un tar canonique (`src/formats/common/tar-canonical.ts`), égal octet
  à octet à celui qu'il reconstruit à partir des entrées lues : champs d'en-tête fixes, bourrage nul,
  aucun en-tête étendu. La magie `ustar` n'y figure qu'à la place prévue de chaque en-tête : une lecture
  décalée tombe sur un bloc sans magie (erreur d'apk) ou sur un bloc nul (fin d'archive). Un contenu qui
  contient le mot `ustar` (une description « mustard », par exemple) est donc refusé. La publication
  (M5) produit ces tar canoniques.
- **Noms revendiqués** : dans l'APKINDEX, le nom du paquet (`P:`) et ses `provides` versionnés hors
  espace de noms (`p:openssl=99`, mais pas `so:` ni `cmd:`) doivent être conformes aux motifs liés à la
  clé (`SIGNER_CHECK_NAME`). Les `r:` aussi, sans garantie propre : apk ne lit pas `r:` dans un index de
  dépôt et prend les `replaces` dans le `.PKGINFO` du paquet à l'installation, que le signataire ne voit
  pas (ADR-0017).
- **Membre de contrôle relu par une lecture décalée** : un en-tête placé dans le membre de signature
  (non signé, non couvert par `C:`) peut faire relire à apk une tranche quelconque du membre contrôle.
  Ce risque vaut aussi pour l'installation depuis un dépôt. ADR-0017 retire `apk-package` et déplace
  les gardes qui le traitaient dans la validation du pipeline, appliquée à tout `.apk` reçu.
- **Sens inverse** : une signature `apk-index` ne peut pas servir de signature de membre contrôle,
  car aucune clé de `.PKGINFO` n'est lisible dans un index accepté (ADR-0017, décision 5).
- **Risque résiduel `install_if`, `replaces` et provides non contrôlés** : `install_if` n'est pas contrôlé par le
  signataire, car ses noms désignent d'autres paquets (`lang`, `busybox`) par construction. Les provides à
  espace de noms (`so:`, `cmd:`, `pc:`) et les provides sans version ne le sont pas non plus : leurs noms
  désignent des bibliothèques ou des virtuels, et un provides versionné `so:libcrypto.so.3=99` peut faire
  préférer un paquet aux motifs autorisés à la résolution. Ces cas sont traités par la revue obligatoire
  de SEC-02 dans le pipeline et par l'épinglage `@<dépôt>` côté client. Une application compromise peut
  donc faire installer un paquet aux motifs autorisés sur un client qui n'épingle pas le dépôt (e2e de
  M5 : `p:so:libcrypto.so.3=99` sur un client non épinglé).
  Une priorité (`k:`, `provider_priority`) rend actif un provides sans version. Mesuré le 2027-01-01 sur
  apk-tools 2.14.4 et 2.14.12, avec un autre dépôt qui contient le vrai paquet `vraie-lib` et un paquet qui en
  dépend : un paquet autorisé qui porte `p:vraie-lib` et `k:1000` est installé à la place du vrai, demandé
  directement ou par dépendance, sur un client **non étiqueté**. Sans `k:`, ou avec le dépôt étiqueté comme dans
  `docs/03` §4.4, le vrai paquet est installé. Le contrôle du signataire ne change pas.

Un motif est un glob dont seul `*` est spécial. Il est ancré aux deux bouts et sensible à la casse
(`nameAllowed`, `src/domain/signing-key.ts`). Une liste vide ne permet de signer aucun paquet.

Le contenu APK passe en base64 canonique dans la demande (octets compressés du flux gzip n°2 signé).
La réponse est `{signature}` en base64 : le contenu de `.SIGN.RSA256.<clé>`, que l'application place
elle-même dans le membre signature.

## Amendement (décision du porteur, 2026-12-19) : demandes RPM reportées en M5

Les types de demande `rpm-repomd` et `rpm-header` du tableau ci-dessus ne sont pas faits en M2. Ils
arrivent avec la publication RPM (M5), où `rpm -K` et `dnf` (`gpgcheck=1`, `repo_gpgcheck=1`)
permettent de valider les signatures produites par un vrai client. D'ici là, le signataire les refuse
comme un type inconnu et journalise le refus (type `unknown`). Leurs contrôles restent ceux du tableau :
la décision d'origine n'est pas modifiée, seul son calendrier l'est.

## Amendement (2026-12-19, suite) : points de contrôle d'audit monotones

Constat de revue : le contrôle `audit-checkpoint` du tableau (« structure `{seq, hash, at}` uniquement »)
laissait une application compromise faire signer des points de contrôle pour une chaîne d'audit
réécrite (même `seq` avec un autre hachage, ou `seq` qui recule). Seuls le journal du signataire et
l'export hors hôte le révélaient, après coup.

Le contrôle s'ajoute à celui du tableau. Le signataire refuse, avec journalisation du refus comme pour
tout contrôle :
- un `seq` inférieur au dernier `seq` signé, ou égal avec un autre `hash` (`SIGNER_CHECK_SEQUENCE`).
  Le même `seq` avec le même `hash` est accepté : c'est une relance ;
- un `at` à plus de `max_clock_skew` de l'horloge du signataire, dans un sens ou dans l'autre, dès le
  premier point (même règle que `Date` pour `apt-release`), ou antérieur au `at` du dernier point signé
  (`SIGNER_CHECK_DATE`). La borne basse ne s'érode donc pas d'un point à l'autre : un point signé ne peut
  pas être antidaté pour couvrir des événements forgés, et une relance (même `seq`, même `hash`) dont le
  `at` est sorti de la fenêtre est refusée. Un `at` égal à celui du dernier point est accepté. Une horloge
  de l'application qui recule fait refuser les points jusqu'à ce qu'elle dépasse le dernier `at` signé
  (le minuteur suivant réessaie) ; un `at` en avance est borné par la même fenêtre et ne peut pas bloquer
  les points suivants plus de `max_clock_skew`. Si c'est l'horloge du signataire qui recule de plus de
  `max_clock_skew` (correction NTP), les points sont refusés jusqu'à ce qu'elle rattrape le dernier `at`
  signé : le contrôle reste fermé (fail closed), il n'a pas de mode dégradé.

L'état de référence est la dernière entrée `audit-checkpoint` signée du journal de signatures, dont le
contexte journalisé porte désormais `{seq, hash, at}` (auparavant `{seq}` seul). Pas de table ni de
migration : le journal est déjà append-only, chaîné et écrit dans la même base, donc l'état survit au
redémarrage et ne vient jamais de la demande. Le contrôle est fait avant la signature, puis refait dans
la transaction d'ajout au journal (après `BEGIN IMMEDIATE`) : deux demandes concurrentes, même venues de
deux processus ouverts sur `signer.db`, ne sont pas signées contre le même état.

Une entrée signée de l'ancienne forme `{seq}` rend l'état illisible : toute demande `audit-checkpoint` est
alors refusée (`SIGNER_LOG_INVALID`, refus journalisé), définitivement. Ce refus est voulu (fail closed)
et aucune base réelle n'est concernée : aucun module `audit/` n'a demandé de point de contrôle avant ce
changement, et M2 n'est pas publié.

`lockmaster audit verify` devra comparer le `at` de chaque point de contrôle à la date de création de sa
signature OpenPGP (horloge du signataire) : un écart de plus de `max_clock_skew` signale un point qui
n'a pas été signé par ce contrôle.

La purge de l'audit (`docs/05`) s'appuie sur un point de contrôle déjà signé : elle ne supprime que les
entrées couvertes par le dernier point existant et ne demande jamais de point de contrôle en arrière, qui
serait refusé.

Toutes les clés d'audit forment une seule lignée (une clé d'audit non retirée au plus, sans dépôt) :
l'état ne dépend pas de la clé, il survit à une rotation comme à un retrait suivi d'une nouvelle clé
d'audit. Aucune opération du socket ne le remet à zéro.

Conséquences :
- après une restauration de la base de l'application (M9), les points de contrôle sont refusés tant que
  la chaîne restaurée n'a pas dépassé le dernier `seq` signé ; ce refus est exact (la chaîne a changé)
  et la procédure de restauration devra le traiter ;
- une application compromise peut encore faire signer un `seq` très grand et bloquer les points
  suivants : c'est un déni de service, visible au journal, de la même classe que le retrait d'une clé.
