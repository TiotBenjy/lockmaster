# 04 : Pipeline d'ingestion, scans, politique CVE, revue

## 1. Machine à états d'une version de paquet

```mermaid
stateDiagram-v2
  [*] --> received : upload / import / miroir (blob écrit, sha256 calculé)
  received --> validating
  validating --> rejected : format invalide, signature amont invalide, doublon conflictuel
  validating --> error : timeout de parsing / erreur interne (job de reprise)
  validating --> scanning
  scanning --> error : scanner indisponible / timeout (job de reprise)
  error --> validating : reprise (toujours depuis la validation)
  scanning --> rejected : malware (ClamAV FOUND), jamais levable
  pending_review --> rejected : malware détecté après coup, jamais levable
  approved --> rejected : malware détecté après coup, jamais levable (retrait des cibles)
  scanning --> approved : politique allow | warn
  scanning --> pending_review : politique review
  scanning --> rejected : politique block
  pending_review --> approved : décision humaine allow (justifiée, 4 yeux)
  pending_review --> rejected : décision humaine block
  rejected --> pending_review : levée de blocage CVE (justifiée, 4 yeux), pas pour malware ni format
  approved --> pending_review : re-matching CVE quotidien -> nouvelle CVE bloquante (option « retirer »)
  approved --> error : re-signature RPM impossible (§2.5), avant toute entrée dans un canal
  approved --> deleted
  rejected --> deleted
  pending_review --> deleted
  error --> deleted
```

- Un paquet `approved` est ajouté à son canal d'entrée (par défaut le premier canal du dépôt)
  et déclenche une publication. Un RPM d'un dépôt en mode `resign` n'y entre qu'une fois re-signé (§2.5). Les autres canaux sont atteints par **promotion**.
- Implémentation : `src/modules/pipeline/state.ts` (table de transitions pure), `src/modules/pipeline/transition.ts`
  (seule voie de changement d'état : état relu dans la transaction, mise à jour conditionnelle, audit
  `pkg.state`) et `src/modules/pipeline/run.ts` (orchestration, un job par paquet, reprenable après redémarrage).
- Le job `pipeline.run` est enfilé à la réception, dans la transaction qui enregistre le paquet (clé de
  déduplication `pipeline:<id>`). Il enchaîne validation (format relu par l'analyseur isolé, scan_run
  `format` avec `summary.maintainerScripts`), antivirus (§2.3), Grype (§2.4), puis faits du paquet,
  politique (`policy-store.ts`), waivers actifs et décision (scan_run `policy` avec `summary.triggered`,
  décision et transition dans la même transaction). Un paquet trouvé en `validating` ou `scanning` au
  redémarrage repasse par `error` (`fail`, motif `resumed`) puis `retry` : rien n'est sauté. Un échec
  transitoire (clamd injoignable, délai) est rejoué par la file de jobs ; un échec permanent (worker
  d'analyse terminé, limite atteinte, distribution inconnue de Grype, format invalide, paquet que le
  signataire refuserait ou qui vise trop de noms) laisse le paquet
  en `error` jusqu'à une nouvelle analyse demandée. `approved` entre dans le canal d'entrée
  (`admission.ts`) et déclenche la publication.
- La file de jobs traite un job à la fois : une analyse longue retarde les publications en attente.
- Une reprise après `error` repart toujours de la validation : aucune étape n'est sautée. Un rejet pour
  malware ou pour format invalide ne se lève jamais (`lift_block` refusé).
- Chaque étape écrit un `scan_run` et une entrée d'audit dans la même transaction que la transition.

## 2. Étapes

### 2.1 Réception (`src/modules/pipeline/ingest.ts`)
- Upload : `PUT /api/v1/repos/:repo/packages` corps brut (`application/octet-stream`) ou
  multipart, en **flux** vers `data/tmp/<ulid>` en calculant sha256/sha512/sha1/md5 à la volée,
  arrêt immédiat au-delà de `max_upload_bytes`. Hash attendu optionnel
  (`X-Lockmaster-Expected-SHA256`) vérifié.
- `rename` atomique vers `blobs/` si le blob n'existe pas déjà (déduplication).
- Doublon `(repo, name, version, arch)` : même sha256 -> idempotent (200, état existant) ;
  sha256 différent -> **409** (on ne remplace jamais silencieusement une version publiée).

### 2.2 Validation (`src/modules/pipeline/validate.ts`)
- Parseur du format (docs/03) ; format du fichier = format du dépôt ; arch acceptée par le dépôt ;
  champs obligatoires ; regex nom/version ; pour l'import amont : hash = hash de l'index signé.
- Inventaire des scripts mainteneur (noms + taille + hash ; contenu affiché à la revue,
  échappé, jamais exécuté).
- Inventaire obligatoire du contenu, pendant la lecture faite pour l'antivirus (`docs/03` §2.1) :
  setuid/setgid, périphériques, world-writable, chemins sensibles exécutés en root sans script.
- APK (upload, import et miroir) : membre contrôle non relisible après un décalage de lecture
  (`docs/03` §4.3, ADR-0017) ; sinon refus de format, qu'aucune décision humaine ne lève.
- Règles propres à chaque format : `src/modules/pipeline/format-rules/` (un fichier par format, `registry.ts`),
  appelées par la réception (`reception-rules.ts`), les faits de la politique (`facts.ts`) et l'admission.
  L'upload rpm et apk reste refusé (`PKG_FORMAT_UNSUPPORTED`) jusqu'au branchement de SEC-25.

| | deb | rpm | apk |
|---|---|---|---|
| Architecture commune à toutes | `all` | `noarch` | `noarch` |
| Fichier publié, sans collision (`PKG_PATH_COLLISION`) | sans epoch | sans epoch | version entière, aucune collision |
| Comparaison de versions | dpkg | `rpmvercmp` sur epoch, version, release | apk-tools 2.14 |
| Epoch (`epoch-change`) | oui | oui, absent = 0 | n'existe pas |
| Paquet essentiel (`essential`) | `Essential`, `Protected` | pas de champ ; `/etc/dnf/protected.d/` relève de `sensitive-content` | pas de champ ; `/etc/apk/world` relève de `sensitive-content` |

- **Un paquet que le signataire refuserait n'est ni reçu, ni admis dans un canal** : approuvé, il ferait échouer
  toutes les publications suivantes. Contrôle fait à la réception (422) et refait à l'admission (`admission.ts`),
  dans la transaction de l'approbation (409 pour une décision humaine, qui n'est alors pas enregistrée). Le
  pipeline le fait aussi avant la politique : le paquet finit en `error`, échec permanent, sans passer en revue. Codes :
  - `PKG_CLAIM_NOT_ALLOWED` : nom hors des motifs du dépôt ou de plus de 128 caractères parmi le nom du paquet,
    ses `Obsoletes` (rpm en mode `resign`), ses `provides` versionnés sans étiquette (apk ;
    `replaces` n'est pas dans l'index, il part en revue, §3) ;
  - `PKG_NOT_SIGNABLE` (rpm) : tout paquet d'un dépôt en mode `preserve`, tant que sa signature amont ne peut pas être
    vérifiée (M7, `docs/03` §3.4) ; en mode `resign`, en-tête principal de plus de 11,25 Mio, plus de 1 000 `Obsoletes`,
    `Obsoletes` qui n'est pas un nom de paquet, version de plus de 256 ou architecture de plus de 32 caractères,
    `PAYLOADDIGEST` absent (la signature de l'en-tête ne couvrirait pas le payload ; l'absence est gardée dans les
    données d'index, donc revue à l'admission).
- `PKG_NOT_INDEXABLE` (422, à la réception) : rpm lu sans ses données d'index, ou apk sans identifiant `C:` valide.
  Le parseur les fournit toujours ; sans elles, aucun index du canal ne pourrait plus être écrit.

### 2.3 ClamAV (`src/modules/scan/clamd.ts`)

**ClamAV ne sait pas ouvrir les `.deb` ni les `.rpm`** (vérifié avec ClamAV 1.5.4 : un motif placé
dans le binaire ou le `postinst` d'un `.deb`, ou dans un `.rpm`, n'est pas détecté, quelle que soit la
compression ; détecté dès que le flux interne est décompressé : `docs/11` §3, SEC-01). Donc, pour
chaque paquet, Lockmaster envoie à clamd **plusieurs flux**, chacun dans sa propre session `zINSTREAM` :

| Format | Flux envoyés (décompressés en flux par Lockmaster, jamais écrits sur disque) |
|---|---|
| `.deb` | le fichier brut ; `control.tar` décompressé ; `data.tar` décompressé (gzip, xz, zstd, bzip2) |
| `.rpm` | le fichier brut ; le payload cpio décompressé (gzip, xz, zstd, bzip2) |
| `.apk` | le fichier brut ; chaque membre gzip décompressé |

- Les limites de `docs/02` §3.2 s'appliquent à la décompression (ratio, taille, mémoire du
  décodeur). Compression inconnue ou limite atteinte -> `error` (jamais « propre »). Le format lzma
  historique (`data.tar.lzma`, payload rpm `lzdio`) n'est pas pris en charge en v1 (ADR-0015).
- Le résultat est `FOUND` si **un** flux l'est ; `pass` seulement si **tous** les flux sont `OK`.
- L'artefact re-signé (mode `resign`, RPM seulement : les APK ne sont pas re-signés, ADR-0017) est lui
  aussi analysé avant publication (SEC-25).
- `zINSTREAM\0`, morceaux `<uint32 BE longueur><données>` <= 64 KiB, terminé par `0x00000000` ;
  réponse `stream: OK` / `stream: <Signature> FOUND` / `INSTREAM size limit exceeded` / `ERROR`.
- Taille > `max_stream_bytes` ou réponse « size limit » -> **error** (pas « propre »).
- Piège ClamAV : un fichier qui dépasse `MaxFileSize`/`MaxScanSize` de clamd revient `OK`
  **sans avoir été analysé**, sauf si `AlertExceedsMax yes` est configuré. `deploy/clamav/clamd.conf`
  le configure, avec des limites de 4000M, `MaxFiles 600000`, `MaxRecursion 32` et `MaxScanTime` plus long
  que le délai du client. `MaxScanSize` compte chaque niveau d'archive ouvert : un paquet de taille S dont
  les fichiers contiennent des archives peut en faire lire plusieurs fois S. La sonde de
  `src/modules/scan/clamd-probe.ts` passe au démarrage de `serve`, chaque jour, à chaque changement de
  version de clamd ou de sa base, et toutes les 30 s tant que clamd est injoignable. Trois flux placent le
  fichier de test EICAR (assemblé à l'exécution) au-delà d'une limite : taille (`max_stream_bytes` octets,
  un tar dans un tar), récursion (1024 tar imbriqués), nombre de fichiers (un de plus que
  `limits.maxInstalledFiles`). `FOUND` ou `Heuristics.Limits` : limites sûres ; `OK` : clamd tairait un
  contenu non analysé. Sur `size limit`, la sonde de taille recommence à la moitié (jusqu'à 1 Mio) et la
  preuve ne vaut que jusqu'à la taille éprouvée : `GatedMalwareScanner` refuse tout flux plus long
  (`CLAMAV_STREAM_TOO_LARGE`, paquet en `error`). Tant que la sonde n'a pas réussi, `/readyz` répond 503,
  `pipeline.run` ne prend aucun paquet (ils attendent en file) et l'étape antivirus d'une analyse déjà partie
  échoue (`CLAMAV_LIMITS_UNVERIFIED`) ; clamd injoignable fait tomber la preuve jusqu'à la
  sonde suivante. Limites connues : la sonde prouve l'alerte, elle ne borne pas ce que clamd décompresse
  lui-même. Sans `AlertExceedsMax`, un clamd réglé assez haut pour passer les trois sondes (récursion d'au
  moins 1024 niveaux, au moins `maxInstalledFiles` + 1 fichiers, tailles au moins égales à la taille
  éprouvée) laisse dépasser n'importe laquelle de ses limites par une archive compressée interne au paquet
  (un `.gz` de `data.tar` qui se décompresse au-delà de `MaxFileSize`, une archive qui contient plus de
  fichiers que la sonde), sans rien signaler. La configuration livrée et les réglages par défaut de clamd
  échouent à la sonde. Un clamd redémarré avec une autre configuration mais la même version, sans
  qu'aucune analyse n'échoue pendant la coupure, garde sa preuve jusqu'à la sonde quotidienne. La commande `lockmaster doctor` n'existe pas encore : elle reprendra cette sonde.
  Une réponse `Heuristics.Limits.Exceeded... FOUND` est traitée comme **error** (paquet trop gros
  pour être analysé, refus explicite), pas comme malware ; toute autre signature `FOUND` = malware.
- Canari (SEC-14, `src/modules/scan/clamav-canary.ts`, échantillons dans `src/modules/scan/canary/`) : au
  démarrage de `serve` après la sonde des limites, puis toutes les `scanners.clamav.canary_interval` (15 min par
  défaut, entre 1 min et 1 h), un paquet piégé de chaque format est construit en mémoire (jamais écrit sur
  disque, enregistré ni publié) : le fichier de test EICAR dans `data.tar.gz` d'un `.deb`, dans le payload cpio
  gzip d'un RPM, dans le membre données d'un `.apk`. Chacun suit le chemin d'un paquet reçu : fichier brut,
  puis chaque flux interne décompressé par le lecteur du format, analysés par `GatedMalwareScanner` puis clamd.
  Les échantillons, écrits par Lockmaster et de quelques Kio, sont lus dans le fil principal, sans worker, par
  le même code de format (`innerStreams`) que les workers d'analyse. Le flux piégé doit revenir `FOUND` ; un
  `OK` (`CLAMAV_CANARY_NOT_DETECTED`, y compris quand seul le fichier brut est trouvé), une erreur, un délai ou
  clamd injoignable mettent l'antivirus en échec, journalisé par format (`clamav.canary.failed`, champs
  `format` et `code`). Tant que le canari est en échec : `/readyz` répond 503, la réception accepte toujours
  les paquets mais `pipeline.run` n'en prend aucun (job en file, sans tentative consommée, paquet `received`),
  et une analyse déjà partie ne conclut pas « propre » (`CLAMAV_LIMITS_UNVERIFIED`, paquet en `error`, rejoué).
  Le canari est alors relancé toutes les 30 s ; le premier passage complet réussi rétablit l'antivirus
  (`clamav.canary.recovered`) et les paquets en attente repartent. Un canari réussi ne vaut que pour la preuve
  des limites en cours : clamd injoignable, redémarré, ou une nouvelle sonde (base changée, sonde quotidienne) le
  rend caduc, et un nouveau passage part dans les 30 s. Une analyse pendant laquelle l'antivirus a été en échec,
  même rétabli depuis (époque changée), ne conclut pas non plus « propre ». Deux passages ne se chevauchent jamais ;
  l'arrêt de `serve` annule le passage en cours. Limite : entre deux passages, un clamd qui cesserait de
  détecter n'est vu qu'au canari suivant.
- Client (`src/modules/scan/clamd.ts`, `clamd-protocol.ts`) : une connexion par commande, échéance
  `scanners.clamav.timeout` (entre 1 s et 1 h) qui interrompt aussi l'attente d'une source bloquée,
  morceaux de 64 Kio, réponse lue jusqu'à l'octet nul (1 Kio au plus, ASCII imprimable, rien après
  dans le même segment ; la connexion est fermée dès la réponse reçue). Seul `stream: OK` reçu après la fin du flux vaut « propre » ; un verdict reçu
  avant la fin, une réponse inconnue, une coupure, un délai ou une annulation lèvent une erreur.
  Testé contre un faux clamd scripté et contre le clamd de l'image épinglée chargé d'une base de test
  (EICAR, motif maison ; `test/e2e/scan/clamd.test.ts`).
- Version des signatures (`zVERSION`, `<moteur>/<version de la base>`) enregistrée dans
  `scan_run.db_version` ; relue à chaque `canary_interval`, une base plus vieille que
  `max_signature_age` (48 h) est journalisée (`clamav.signatures_stale`). Restent l'état `degraded`
  exposé, la notification (M8) et la politique `clamav_stale: block_new_uploads | warn`, absente de la
  configuration.

### 2.4 Analyse CVE (`src/modules/scan/grype.ts`, `src/modules/scan/sbom.ts`)
Comportements relevés sur Grype 0.120.1 et la base du 2026-12-30, rejoués par `test/e2e/scan/grype.test.ts`.

- SBOM CycloneDX 1.5 (`buildSbom`, fonction pure, sans date ni numéro aléatoire) : un seul composant, tout ce
  que Grype utilise est dans son purl, chaque champ échappé :
  - `distro` : identifiant du dépôt (`debian-12`, `rocky-9`, `alpine-3.20`) ;
  - `epoch` : RPM seulement ; l'epoch Debian reste dans la version ;
  - `upstream` : paquet source, sous la forme `openssl@3.0.9-1` (deb), `openssl-3.0.1-43.el9_0.src.rpm` (rpm) ou
    `openssl` (apk). Il est indispensable : les avis visent le paquet source, et sans lui `libssl3` ne donne
    **aucun** résultat.
- Distributions acceptées (liste fermée par format, avec une version numérique, `src/domain/distribution.ts`) :
  `debian`, `ubuntu` (deb) ; `rocky`, `almalinux`, `rhel`, `centos`, `fedora`, `ol`, `amzn` (rpm) ; `alpine` (apk).
  Toute autre (`debian-sid`, `alpine-edge`, `centos-stream-9`, openSUSE...) est refusée dès la création du dépôt
  (`REPO_DISTRO_UNSUPPORTED`, `lockmaster repo create`) : sinon chaque paquet du dépôt finirait en erreur
  d'analyse. Le SBOM la refuse aussi (`SBOM_DISTRO_UNSUPPORTED`) pour un dépôt créé avant ce contrôle.
  La création ne vérifie que le nom et la forme (version majeure sans zéro en tête) : une version inexistante
  (`debian-99`) n'est détectée qu'à l'analyse, par la sonde de couverture (`GRYPE_DISTRO_UNKNOWN`).
- Commande : `grype sbom:<fichier> -o json --by-cve`. Le fichier est écrit par Lockmaster dans un dossier au nom
  aléatoire de `data/tmp`, supprimé ensuite ; aucune donnée de paquet dans les arguments. Isolement : SEC-15.
- **Piège : Grype sort à 0 avec une liste vide quand il n'a rien pu chercher.** Une liste vide n'est donc
  acceptée qu'après trois contrôles :
  - la distribution rendue dans la sortie est celle du SBOM (vide si le composant ou son `distro` a été
    ignoré), sinon `GRYPE_DISTRO_MISMATCH` ;
  - la base couvre cette distribution : `grype db search --distro <id>` échoue pour une distribution absente
    (`debian-99`), d'où `GRYPE_DISTRO_UNKNOWN`. Vérifié une fois par distribution et par base ;
  - Grype n'a écarté aucune correspondance (`ignoredMatches`), sinon `GRYPE_MATCHES_IGNORED`.

  Ces contrôles prouvent que la recherche a eu lieu, pas que le paquet est sain : la base peut ignorer le paquet, sa
  version ou sa distribution précise (`alpine-3.99` est comparée à toutes les versions d'Alpine), et Grype applique
  en interne des exclusions qu'il ne montre pas (avis « non affecté » de la distribution, faux positifs connus).
- En-têtes du noyau : par défaut, Grype écarte toutes les CVE du noyau pour `linux-libc-dev`, `linux-headers-*` ou
  `kernel-headers` (13 365 exclusions et aucun résultat pour `linux-libc-dev` 6.1.1-1 sur debian-12).
  `GRYPE_MATCH_UPSTREAM_KERNEL_HEADERS=true` coupe ces règles : ces paquets rendent les mêmes CVE que le noyau.
- Fin de vie : `VulnReport.distroEndOfLife` reprend l'alerte `distro-eol` de Grype, avec ou sans correspondance
  (relevée pour `alpine-3.20`, `debian-9`, `debian-10`, `debian-11`, `amzn-2`). Un autre type d'alerte fait échouer
  l'analyse. L'absence d'alerte ne prouve pas que la distribution est maintenue : `centos-7` n'est pas signalée.
  Le client signale, la politique décide : la règle intégrée `distro-eol` met en revue tout paquet d'une
  distribution en fin de vie, même sans CVE (décision du porteur, 2026-12-31 ; §3).
- Constats sans CVE : quand l'avis n'en cite pas, le constat porte l'identifiant de l'avis (`FEDORA-...`, une partie
  des `ALAS...` d'Amazon). KEV et EPSS sont indexés par CVE : ils ne peuvent pas s'y appliquer, et ces faits restent
  inconnus (`null`) sur ces constats. Comme tout fait manquant, une règle `in_kev` ou `epss_*` qui ne se
  déclencherait que faute de lui donne `review` au lieu de son verdict (`block` compris), jamais `allow` (§3).
- Lecture zod stricte sur les champs utilisés : un identifiant, une sévérité ou un état de correctif inconnu fait
  échouer l'analyse (`GRYPE_BAD_OUTPUT`). Chaque vulnérabilité donne un constat : sévérité **de la distribution**
  (elle connaît ses correctifs rétroportés), score CVSS le plus haut entre distribution et NVD (CVSS 2 seulement
  en l'absence de score plus récent), état et versions du correctif.
- Fail closed, toujours une erreur typée : `GRYPE_UNAVAILABLE`, `GRYPE_TIMEOUT` (échéance commune à toute
  l'analyse, SIGKILL), `GRYPE_ABORTED`, `GRYPE_OUTPUT_TOO_LARGE` (128 Mio), `GRYPE_FAILED`, `GRYPE_DB_MISSING`,
  `GRYPE_DB_STALE` (plus vieille que `max_db_age`, 5 j par défaut, contrôlé par Grype puis par le client),
  `GRYPE_DB_INVALID` (altérée ou datée du futur). Il n'y a pas d'analyse en mode dégradé sur une base trop
  vieille.
- Enrichissement : EPSS (score, percentile) et KEV depuis la base locale.

### 2.5 Re-signature des RPM (`src/modules/pipeline/resign.ts`)

Dans un dépôt rpm en mode `resign`, l'approbation (politique ou humaine) n'ajoute pas le paquet à son canal : elle
met en file le job `package.resign` dans la même transaction (clé de déduplication `resign:<id>`). Le paquet reste
`approved`, hors de tout canal, donc ni publié ni envoyé ; un trigger refuse toute autre entrée (`docs/05`
§0009_package_resignature).

0. Coûts d'index manquants et budgets du canal (§3.1) : un canal plein renvoie le paquet en revue, un coût incalculable
   le fait attendre, sans rien signer. Puis place disque et présence du signataire (`ping`) : si l'une
   manque, le paquet n'est ni décompressé ni signé. La place est revérifiée juste avant la signature.
1. Inspection de l'original par un worker d'analyse, comparaison à ce qui a été approuvé (`docs/03` §3.4), signature de l'en-tête, écriture et contrôle de l'artefact dans
   l'ordre de `docs/03` §3.4.
2. Antivirus sur l'artefact : fichier entier et flux internes (§2.3, SEC-25). Un malware rejette le paquet
   définitivement.
3. Relecture de l'artefact par un worker : il doit être lu comme l'original et comme le paquet approuvé, à la taille,
   aux empreintes et à la place de l'en-tête près. Ces trois données sont celles de l'artefact, calculées par le fil
   principal.
4. Une seule transaction enregistre l'artefact (`artifact.derived_from` = original), en fait le contenu du paquet,
   l'ajoute au canal et met la publication en file (audit `pkg.resign`). Elle relit l'état du paquet, la clé du dépôt
   et les aggravations : rien de changé entre-temps n'est ignoré. Elle contrôle aussi les budgets du canal (§3.1) : s'il est
   plein, le paquet retourne en revue (audit `resign: channel_full`, journal `resign.channel_full`).

- **Exécuteur** : celui de `pipeline.run`, dont le job partage les workers et l'antivirus. Il ne prend aucun job tant que
  l'antivirus n'est pas prêt, et traite un job à la fois : une longue analyse retarde une re-signature, et
  l'inverse. Une analyse due passe avant les re-signatures dues (cinq premiers essais), mais après
  quatre analyses de suite, la plus ancienne re-signature due passe : un flot d'envois ne retient pas un correctif
  approuvé, et des re-signatures en panne prennent au plus un tour sur cinq. Le retrait d'un paquet
  (`publish.retire`) est sur l'autre exécuteur et n'attend pas.
- **Panne** (tout échec absent de la liste ci-dessous : signataire arrêté ou mal réglé, clé expirée ou retirée, date
  refusée, antivirus, disque plein, délai, signature datée après l'heure actuelle `RESIGN_CLOCK_SKEW`) : le paquet attend et le job est
  rejoué sans plafond, toutes les 30 s puis jusqu'à 15 min. L'attente se voit dans le journal à chaque essai
  (`resign.waiting`, champ `code`), dans `package_resignature.last_error`, et dans l'audit à chaque changement de code
  (`pkg.resign.failed`, `final: false`). Une clé expirée attend sa rotation (M9).
- **Échec définitif** (liste dans `resign-failures.ts` : `SIGNER_CHECK_NAME`, `SIGNER_CHECK_FORMAT`,
  `SIGNER_CONTENT_TOO_LARGE`, format invalide, signature fausse, blob altéré, contenu différent du paquet approuvé) :
  état `error`, journal `resign.failed`, audit avec `final: true`. Le signataire refuse par exemple un nom ou un `Obsoletes`
  hors des motifs liés à la clé (`SIGNER_CHECK_NAME`). La réception (§2.2), puis l'admission après une approbation,
  arrêtent déjà ces paquets (`PKG_CLAIM_NOT_ALLOWED`, `PKG_NOT_SIGNABLE`) : le signataire est le dernier rempart, utile si les
  motifs du dépôt ont changé depuis.
- **Analyse sans résultat** (`ANALYSIS_*` : délai dépassé, worker tué ; `CLAMAV_STREAM_TOO_LARGE`,
  `CLAMAV_LIMITS_EXCEEDED` : limite de l'antivirus) : machine ou réglage, ou paquet en cause, rien ne les distingue au
  premier essai. Définitif au dixième de ces échecs de suite, tous codes confondus, soit plus d'une heure. Une autre
  panne entre-temps remet le compte à zéro.
- **Analyseur mis à jour pendant l'attente** : si la nouvelle version lit le paquet autrement, ce qui a été approuvé n'est
  plus ce qui serait publié. Le paquet passe en `error` avec le code `RESIGN_METADATA_CHANGED` ; l'audit et le journal
  (`reason`) nomment les parties différentes et cette cause.
- **Malware trouvé alors que le paquet vient d'être retiré** : le scan est enregistré, le journal a `resign.malware`, et un
  paquet en revue est rejeté définitivement. Un paquet déjà rejeté ou supprimé garde son état ; l'audit a alors
  `pkg.resign.malware`.
- **Sortie de `error`** : aucune pour l'instant. Renvoyer le même fichier ne relance rien, un autre contenu de même version
  reçoit 409, et `POST /packages/:id/rescan` (`docs/06`) n'est pas réalisée. Il faut publier une autre version.
- **CVE pendant l'attente** : une vulnérabilité aggravée depuis l'approbation envoie le paquet en revue, même avec la
  conduite `notify` de §5, puisqu'il n'a encore jamais été servi.
- **Retrait puis nouvelle approbation** : l'artefact déjà signé revient dans le canal, sans nouvelle signature.
- **Rotation de clé** : re-signer un paquet déjà publié n'est pas proposé (après M5). Le schéma le permet : la demande
  repart de `original`, et l'ancien artefact reste servi jusqu'au nouveau.

## 3. Politique (document JSON/YAML validé par zod, versionné, audité)

```yaml
version: 1
defaults:
  verdict: allow
rules:                        # évaluées dans l'ordre, la PLUS SÉVÈRE l'emporte
  - id: kev
    when: { in_kev: true }
    verdict: block
  - id: critical-fixable
    when: { severity: [critical], fix_available: true }
    verdict: block
  - id: critical
    when: { severity: [critical] }
    verdict: review
  - id: high-exploitable
    when: { severity: [high], epss_percentile_gte: 0.9 }
    verdict: review
  - id: high
    when: { severity: [high] }
    verdict: warn
  # Règles « intégrité de la flotte » (SEC-02) : INTÉGRÉES au moteur, toujours évaluées,
  # non désactivables par le document de politique ; leurs identifiants sont réservés (refusés
  # dans `rules`, dans les `rules` et les `disabled_rules` d'un dépôt). Listées ici pour mémoire :
  #   new-name         premier upload d'un nom inconnu du dépôt                -> review
  #   protected-name   nom présent dans un index de distribution indexé       -> review (4 yeux)
  #   name-not-owned   nom hors repository.allowed_names                       -> block
  #   epoch-change     epoch autre que celui de la plus haute version approuvée
  #                    du même nom, toutes architectures confondues            -> review
  #   shadowing        Obsoletes/Replaces/Provides/Conflicts/Breaks/Supplements/Enhances/
  #                    install_if visant un nom protégé ou appartenant à un autre dépôt,
  #                    installation automatique possible sans aucun paquet du dépôt,
  #                    conflit ou installation automatique lié à une capacité,
  #                    nom hors des motifs remplacé, cassé ou exclu, ou dans
  #                    un provides apk                                      -> review
  #   essential        Essential: yes / Protected: yes (deb seulement)         -> review
  #   sensitive-content setuid/setgid, périphérique, cron, apt.conf.d, sudoers.d,
  #                    ld.so.preload, règles udev, unités systemd, profile.d,
  #                    dossier partagé fermé à tous (/, /etc, /usr/bin... ;
  #                    liste : docs/03 §2.1)                               -> review
  #   version-jump     version > dernière version amont connue du même nom     -> review
  #   maintainer-scripts upload avec scripts mainteneur (ou non inventoriés)   -> review
  #                    seule exception : allow_maintainer_scripts du dépôt (ci-dessous)
  #   distro-eol       distribution en fin de vie selon l'analyse CVE (ou non
  #                    établi), même sans CVE ; jamais exemptée               -> review
waivers_apply_to: [warn, review, block]   # un waiver actif neutralise la règle pour ce CVE
sla:                          # délais de traitement de la file de revue
  review_hours: 72
overrides:                    # politiques par dépôt (fusionnées sur la globale)
  repos: {}
  # repos:
  #   interne:
  #     allow_maintainer_scripts: true   # écarte maintainer-scripts pour ce seul dépôt (4 yeux, SEC-18)
  #     disabled_rules: [high]           # règles du document global seulement
  #     on_rematch: retire               # re-matching plus sévère : retrait (§5) ; défaut notify
```

Opérateurs `when` (ET logique entre clés, OU dans une liste) : `severity`, `cvss_gte`,
`epss_gte`, `epss_percentile_gte`, `in_kev`, `fix_available`, `vuln_id`, `package_name` (glob),
`origin`, `has_maintainer_scripts`, `age_days_gte` (âge de publication du CVE).

Faits supplémentaires calculés pour les règles intégrées (SEC-02) : `is_new_name`, `is_protected_name`
(nom présent dans `upstream_package` d'une source indexée pour la même distribution),
`name_allowed` (motifs `repository.allowed_names`), `epoch_changed`, `shadows` (liste des noms visés
par `Obsoletes`/`Replaces`/`Provides`/`Conflicts`/`Breaks`/`install_if`), `essential`, `has_setuid`,
`sensitive_paths` (entrées du contenu sous les chemins listés pour `sensitive-content`, et dossiers
partagés auxquels il manque un des bits 0555),
`exceeds_upstream_version`, `distro_end_of_life` (`VulnReport.distroEndOfLife`, absent = inconnu). Les paquets importés depuis un amont signé (`origin: import|mirror`)
sont exemptés de `protected-name`, `version-jump` et `maintainer-scripts` (c'est leur nature) ; une
origine inconnue n'est jamais exemptée. Les règles intégrées ne lisent ni le document ni les waivers :
ni une politique de dépôt, ni un document propre rattaché par `repository.policy_id` ne peuvent donc les
écarter. La seule exception est `overrides.repos.<dépôt>.allow_maintainer_scripts: true`, accordée
explicitement à un dépôt (la modification de politique qui la pose passe par les 4 yeux, SEC-18) ; elle
n'existe pas au niveau global.

Noms visés (`shadows`) selon le format :
- rpm : `Provides`, `Conflicts`, `Obsoletes`, `Supplements` et `Enhances`, chaque nom d'une dépendance riche
  compris (`(openssl >= 3 and (bash or zsh))`). `openssl(x86-64)` désigne le paquet openssl.
- apk : `provides`, `replaces`, conflits (`!nom` dans `depend`) et chaque condition d'`install_if`, négations
  comprises.
- Un nom visé est signalé s'il est protégé ou possédé par un autre dépôt. Une condition de `Supplements`, ou un nom
  de `replaces` (apk), l'est sauf s'il nomme un paquet **déjà approuvé** dans le dépôt, qu'un index amont le
  connaisse ou non : `glibc` ferait installer le paquet sur toute la flotte, et `busybox` laisserait écraser ses
  fichiers. Un motif large (`lib*`) ne suffit pas, il couvre aussi `libgcc`.
- Un paquet qui remplace, casse ou exclut un nom **hors des motifs** de son dépôt est signalé, même si aucun index
  amont ne connaît ce nom : `Replaces`, `Conflicts` et `Breaks` (deb), `Conflicts` et `Obsoletes` (rpm), conflits
  `!nom` (apk). Un `.deb` connu qui gagne `Replaces: openssl` part donc en revue. Le nom du paquet lui-même ne l'est
  jamais. Un nom virtuel l'est (`Provides`, `Conflicts` et `Replaces: mail-transport-agent`) : il évince un paquet
  que le dépôt ne possède pas. Un dépôt `resign` refuse déjà à la réception un `Obsoletes` hors des motifs ; en mode
  `preserve`, seule cette règle l'arrête.
- Un tel nom couvert par les motifs n'est pas signalé, même si le dépôt ne l'a jamais approuvé : `acme-app` qui
  remplace `acme-old`, un ancien nom antérieur au dépôt, est courant. Il l'est s'il est protégé ou possédé par un autre
  dépôt. Limite : sans index amont, un motif large (`lib*`, `*`) laisse passer `Replaces: libssl3`.
- La règle s'évalue une fois, à l'analyse du paquet. Le re-matching (§5) rejoue les règles déclenchées ce jour-là
  sans relire les relations : un paquet approuvé avant cette règle, ou approuvé en revue malgré elle, reste publié.
- Un nom de paquet dans `provides` (apk) l'est aussi dès qu'il est hors des motifs : avec `provider_priority`, apk
  installe le paquet à la place du vrai `busybox` (ADR-0009). Un tel nom avec une version est déjà refusé à la
  réception (`PKG_CLAIM_NOT_ALLOWED`).
- `install_if` (apk) n'installe un paquet que si **toutes** ses conditions sont remplies (constaté sur apk-tools
  2.14.4 et 2.14.12, `test/e2e/publish/apk-install-if.test.ts`), alors que plusieurs `Supplements` s'additionnent
  en OU. Les conditions d'`install_if` ne sont donc pas signalées si l'une d'elles nomme un paquet du dépôt : le
  paquet ne s'installe alors seul que là où ce paquet est déjà présent. Cette condition ne doit être ni niée
  (`!busybox=999` est remplie partout où busybox est installé), ni une capacité, ni le nom du paquet évalué ou un
  nom qu'il fournit ; elle doit nommer un paquet **déjà approuvé** dans le dépôt, conforme à ses motifs, ni
  protégé ni possédé par un autre dépôt. Les motifs ne suffisent pas : `lib*` couvre aussi des paquets de la
  distribution. Sinon toutes les conditions sont signalées (`busybox`, `docs` seul). Un premier envoi d'un paquet
  et de sa documentation part de toute façon en revue (`new-name`).
  Limite : sans index amont, un paquet approuvé qui porte le même nom qu'un paquet de la distribution, ou un nom que
  celui-ci fournit, ne prouve pas que le dépôt est utilisé sur la machine.
- Une capacité (`libfoo.so()(64bit)`, `config(x)`, `perl(X)`, chemin en rpm ; `so:`, `cmd:`, `pc:`, chemin en apk)
  ne désigne aucun paquet par son nom. Elle est toujours signalée, telle quelle, dans `Supplements`, `Conflicts` et
  `Obsoletes` (rpm), `replaces` et les conflits (apk) : elle y fait installer le paquet ou évince
  celui qui la fournit. Il en va de même d'un nom de plus de 255 octets.
- Dans `Provides`, les outils de construction en écrivent dans presque tout paquet : elles ne sont pas signalées,
  sauf un chemin (`/bin/sh`), rare dans les paquets officiels (mesure ci-dessous).
- Un paquet qui vise plus de 10 000 noms distincts (102 au plus dans Rocky 9 et 10), ou qui en cite plus de 100 000
  avec les répétitions et les capacités (13 772 au plus), reste en `error` (`PKG_TOO_MANY_RELATIONS`, échec
  permanent). La lecture s'arrête au plafond.
- Mesure (index du 2027-01-01) : Rocky 9, 12 542 paquets, aucun conflit sur une capacité, 52 avec un chemin fourni
  (0,4 %), 1 037 avec un `Supplements` sur un autre nom (8 %), dont 42 seulement sur un paquet de la même source (admis une
  fois ce paquet approuvé) ; Rocky 10, 8 924 paquets, 11, 44, 966 et 40. Alpine 3.22,
  26 388 paquets : aucun conflit sur une capacité, 3 avec un chemin fourni ; 9 447 ont un `install_if`, dont 129
  (0,5 % des paquets) sans condition sur un autre paquet de la même source ; 490 (1,9 %) fournissent sans version un
  nom étranger à leur source, presque toujours avec une priorité (467).
- Limite des `Provides` rpm et deb : un nom hors des motifs n'est signalé que s'il est protégé ou possédé par un
  autre dépôt. Sans index amont, `Provides: openssl` passe donc sans revue à ce titre. Le signaler mettrait en revue
  un paquet sur quatre : 3 160 sur 12 480 dans Rocky 9, 2 857 sur 8 898 dans Rocky 10 (anciens noms, `python-x` et
  `python3.9-x`, `tex-x`, virtuels comme `MTA` ; BaseOS, AppStream et CRB), et 9 410 sur 63 440 (14,8 %) dans
  Debian 12 main. Indexer la distribution en amont lève cette limite.
- Mesure des noms remplacés, cassés ou exclus qui sont étrangers au paquet source (mêmes index) : 10,4 % de Debian 12
  main (`Replaces` 6,4 %, `Breaks` 5,6 %, `Conflicts` 4,6 %), `Conflicts` 4,6 % de Rocky 9, conflits 0,2 % d'Alpine
  3.22. Un paquet maison en a rarement ; un import amont de tels paquets passe en revue.
- Autre limite : un `provides` apk sur une étiquette n'est pas signalé.

Waivers et 4 yeux : un waiver créé par le compte qui a déposé le paquet évalué (fait `uploaded_by`) ne
neutralise rien pour ce paquet, sinon un maintainer qui cumule `pkg:upload` et `waiver:manage` approuverait
seul sa propre version. Un déposant inconnu ou un waiver sans auteur compte comme le même compte. Un
paquet de miroir planifié, sans déposant, accepte tout waiver ; un envoi ou un import sans déposant n'en
accepte aucun. Le réglage `review.allow_self_approval` à 1 (instance mono-utilisateur, audité) lève cette
restriction, comme les autres 4 yeux.

`vuln_id` et les waivers portent l'identifiant tel que Grype le rend avec `--by-cve` (le CVE quand il
existe, sinon l'identifiant de l'avis) ; la comparaison ignore la casse mais ne connaît pas les alias
(une règle sur `GHSA-...` ne vise pas le CVE correspondant). Une valeur hors de son énumération
(sévérité, origine) ou un fait non booléen compte comme fait manquant.

Moteur : `src/domain/policy.ts`, **fonction pure** `evaluate(policy, findings, pkgFacts, waivers, now)`
-> `{ verdict, triggered: [{ruleId, vulnIds}] }`. Le verdict et la règle déclenchante sont
enregistrés dans `decision` (source `policy`) et affichés dans l'UI.

Fait manquant (catalogue KEV non chargé, état de correctif inconnu, inventaire tronqué...) : il ne vaut
jamais « non ». Une règle intégrée se déclenche alors avec son verdict habituel ; une règle du document
qui ne se déclencherait que faute de ce fait donne `review` au lieu de `block`, jamais `allow`.
`defaults.verdict` sert de plancher : une règle ne peut que durcir le verdict. Code :
`src/domain/policy.ts` (moteur), `policy-integrity.ts` (règles intégrées), `policy-schema.ts` (document),
`policy-default.ts` (politique par défaut).

Verdicts : `allow` (publié), `warn` (publié + bannière + notification), `review`
(file de revue), `block` (rejeté, levable par un humain avec justification + 4 yeux).
Malware : rejet **non levable** (seule action : suppression).

### 3.1 Budgets d'un canal

Un paquet est borné dès sa lecture, mais certains coûts s'additionnent dans l'index que chaque client lit. Un budget
par canal et par architecture les borne (`src/modules/pipeline/index-budget.ts`) ; un paquet `noarch` compte dans
l'index de chaque architecture du dépôt.

| Format | Coût d'un paquet | Limite par index | Compte |
|---|---|---|---|
| apk | produit `depend` x `provides` (`docs/03` §4.3) | 4 194 304 | somme des versions listées |
| apk | paquet sans ligne `F:` : aucun dossier qu'apk retienne (chemin brut), ou `size` nul ou absent | 16 | noms distincts |
| rpm | octets décompressés ajoutés à `primary.xml` et `filelists.xml` | 512 Mio | somme des versions listées |

Un coût non enregistré, un coût ou un total qui n'est pas un entier sûr, positif ou nul, est une erreur
(`INDEX_COST_UNKNOWN`), jamais un coût nul. Un paquet de coût nul passe même
dans un canal déjà plein : il n'aggrave rien.

Le paquet qui ferait déborder un budget n'est ni rejeté ni perdu (`channel-budget.ts`). Une décision `allow` ou `warn`
devient une mise en revue, sous l'identifiant de règle réservé `channel-budget` ; une approbation humaine est refusée
par `CHANNEL_BUDGET_EXCEEDED`. Le motif nomme le canal, l'architecture, le total et la limite, et le paquet reste
`pending_review` tant que d'autres paquets n'ont pas été retirés du canal ; il s'approuve ensuite sans être renvoyé. Ce
retrait par un opérateur est `DELETE /packages/:id` (`docs/06`), prérequis de l'ouverture de l'envoi rpm et apk
(`docs/09` §M5) : sans cette route, seul le re-matching retire un paquet, et un canal plein le reste.

Les coûts d'un paquet s'enregistrent avec la décision du pipeline (`package_index_cost`, `docs/05`). L'admission et le
retrait suivent les règles ci-dessous. La promotion, le retour arrière et l'ajout d'une architecture devront les tenir
quand ils existeront :

- **Une seule transaction.** Le total du canal est lu dans la transaction qui y fait entrer le paquet. Lu avant, deux
  entrées simultanées tiendraient chacune dans le budget et le dépasseraient ensemble.
- **RPM à re-signer.** Il n'entre au canal qu'à la fin de sa re-signature (§2.5), donc deux contrôles. À l'approbation,
  le total compte aussi les paquets approuvés qui attendent leur re-signature. À l'entrée, il ne compte que les paquets
  du canal : un paquet qui n'y tient plus retourne en revue. Ce second contrôle se fait avant de demander la signature,
  puis de nouveau dans la transaction finale. Le coût compté reste celui du fichier reçu : la
  re-signature ne change dans l'index que des nombres (taille, place de l'en-tête), soit quelques octets.
- **Promotion.** Même contrôle qu'à l'admission, sur le canal d'arrivée : il a ses propres voisins. Un refus laisse le
  paquet dans son canal de départ. Une promotion par lot se juge sur l'ensemble du lot, et entre en entier ou pas du
  tout.
- **Snapshot.** Aucun contrôle : il épingle une génération existante, sans rien ajouter à un index.
- **Retour arrière.** Jamais refusé pour un budget : il remet en service un index déjà servi, et sert souvent à réparer.
  Le total se calcule ensuite sur le contenu remis en service, pas sur celui d'avant.
- **Ajout d'une architecture.** Le nouvel index liste d'emblée tous les paquets `noarch` du canal. Leur total est
  contrôlé pour chaque canal, dans la transaction de l'ajout, qui est refusé s'il dépasse un budget.
- **Retrait.** Ni un retrait ni la publication qui le suit ne lisent un budget ou un coût : un canal trop plein, ou un
  coût inconnu, ne garde jamais en service un paquet dangereux.
- **Nom déjà compté.** Pour un budget en noms distincts, une nouvelle version d'un nom déjà compté dans l'index n'ajoute
  rien et passe, même si le canal dépasse déjà la limite : ce peut être un correctif. Pour un budget en somme, chaque
  version listée compte : elle aggrave, et se contrôle comme un autre paquet.
- **Re-matching.** Il n'évalue aucun budget : le paquet est déjà dans l'index.
- **Coût manquant.** Les paquets reçus avant la table n'ont pas de coût. Le pipeline et la re-signature recalculent
  ceux de leur dépôt avant de juger un paquet (`index-cost-job.ts`) : d'après les métadonnées en base pour rpm, en
  relisant l'archive dans un worker d'analyse pour apk, car la ligne `F:` dépend des chemins bruts, qui ne sont pas
  enregistrés. Une approbation humaine ne peut pas attendre cette lecture : elle est refusée (`INDEX_COST_UNKNOWN`) et
  met en file le job `repository.index-cost`, après lequel elle passe. Un RPM à re-signer est approuvé quand même,
  puisque sa re-signature fait le calcul et le contrôle. Un paquet illisible est journalisé (`index_cost.failed`) et
  n'arrête pas les autres. Seul le job le relit ensuite, sans plafond d'essais, toutes les 15 min au plus ; jusqu'à son
  échéance, le pipeline et la re-signature ne recalculent rien eux-mêmes. Tant que le coût manque, le pipeline met en
  revue les entrées de ce canal, et une re-signature attend sans rien faire signer. Publications et retraits
  continuent.
- **Nouvelle voie d'entrée.** Ni la base ni `admitToEntryChannel` n'imposent ce contrôle : l'appelant le fait, dans sa
  transaction. `test/unit/pipeline/channel-entry-callers.test.ts` fige la liste des appelants.

**Risque résiduel : worker d'analyse compromis.** `writesDirectoryLine` et les métadonnées viennent du worker qui lit le
paquet. Un paquet qui en prendrait le contrôle peut se déclarer avec dossier, ou de coût nul, et le canal dépasser alors
les 16 noms sans que rien ne le signale. L'effet est un déni de service chez les clients apk du canal : leur base
installée finit tronquée (`docs/03` §4.3). Un tel worker peut déjà mentir sur tout ce qu'il extrait, y compris les
flux remis à l'antivirus : la protection est l'isolation du bac à sable (`docs/01` §4), pas ce budget. Après un
soupçon, les coûts enregistrés ne sont pas fiables ; aucune commande ne les recalcule encore.

## 4. File de revue

- Page « Revue » : paquets `pending_review` triés par ancienneté/criticité, avec findings, KEV,
  EPSS, scripts mainteneur, diff avec la version précédente (champs de contrôle, dépendances,
  scripts), SLA restant.
- Décision : `allow` ou `block` + **justification obligatoire** (>= 20 caractères) ;
  option « créer un waiver » (CVE + périmètre + **date d'expiration obligatoire** <= 1 an).
- 4 yeux : celui qui a uploadé/demandé ne peut pas approuver ; trigger SQL `decision_four_eyes`
  et CHECK de `promotion_request` (`docs/05`) + vérification applicative + tests.
- SLA : notification quand un paquet dépasse `review_hours`.

Mise en oeuvre (M4, API ; la page vient avec les sessions de M6) : `src/modules/pipeline/review.ts`
et `waivers.ts`, routes de `docs/06` §2.
- La file est triée par entrée dans l'état (`sort=age`) ou par sévérité la plus haute puis ancienneté
  (`sort=severity`). L'échéance vaut l'entrée dans la file plus `sla.review_hours` de la politique du
  dépôt. Les constats viennent de la dernière analyse `grype`, les scripts mainteneur du champ
  `maintainerScripts` du résumé de la dernière analyse `format`, les règles déclenchées du champ
  `triggered` (`[{ruleId, vulnIds}]`) du résumé de la dernière analyse `policy` : le pipeline les y écrit.
- Une décision sur un paquet `pending_review` donne `human_allow` ou `human_block`. Sur un rejet de cause
  `policy` ou `human`, `allow` lève le blocage (`lift_block`, retour en revue, décision `review`). Toute
  autre situation (rejet `malware` ou `format`, paquet hors revue) est refusée : `REVIEW_NOT_DECIDABLE`.
- 4 yeux vérifiés avant la base (`REVIEW_FOUR_EYES`), y compris par un jeton du déposant ; les triggers
  `decision_four_eyes` et `decision_four_eyes_lift` les imposent aussi. Le déposant peut bloquer son
  propre paquet. Le réglage audité `review.allow_self_approval` (instance mono-utilisateur) lève les deux.
- Une approbation ajoute le paquet au premier canal du dépôt et met en file sa publication, dans la
  transaction de la décision (`admission.ts`, même chemin que le pipeline).
- Waiver : identifiant ASCII (famille en majuscules, tiret, puis `[A-Za-z0-9:._-]`), périmètre paquet
  et/ou dépôt (global : rôle global), justification de 20 caractères au moins, expiration obligatoire,
  future et au plus un an plus tard. Jamais supprimé : révoqué (`revoked_at`) ou expiré, il n'est plus
  actif. Créé avec une décision, il vaut pour le dépôt du paquet, demande aussi `waiver:manage`, ne se
  joint qu'à un verdict `allow` et jamais par le déposant du paquet (`REVIEW_FOUR_EYES`, quel que soit le
  verdict). Le moteur ignore de toute façon un waiver créé par le déposant du paquet évalué (§3).
  Création, révocation et décision sont auditées dans leur transaction (`waiver.create`,
  `waiver.revoke`, `pkg.state`).
- SLA : `serve` relève chaque heure les paquets en retard et les journalise (`event`
  `review.sla_exceeded`), en attendant les notifications de M8 qui s'y brancheront
  (`reportOverdueReviews`).

## 5. Re-matching quotidien

Job `cve.rematch` (après la mise à jour des bases) : pour chaque paquet `approved`, réanalyse du
SBOM régénéré depuis sa ligne en base (rapide, aucun binaire relu), mise à jour des findings,
réévaluation de la politique.

Mise en oeuvre (`src/modules/pipeline/rematch.ts`, `rematch-evaluation.ts`, `rematch-package.ts`,
`rematch-facts.ts`, `rematch-report.ts`, `src/domain/policy-couples.ts`) :
- Déclenchement : le job suit la chaîne quotidienne de §6, que ses étapes réussissent ou non. Chaque
  tentative de `grype.db_update` le met en file ; sans mise à jour en ligne de la base Grype (`auto_update`
  faux ou `[feeds] offline`, ou mise en file de `grype.db_update` en échec), c'est `feeds.refresh` qui le
  fait, à la fin du rafraîchissement, même si un flux a échoué. Une panne d'un flux ne suspend donc pas la
  réévaluation : le flux devient inconnu et ses règles présumées, et `GRYPE_DB_STALE` arrête l'analyse si la
  base Grype installée est trop vieille. Un passage automatique par cycle quotidien et par base Grype : chaque
  job `cve.rematch` garde dans sa charge utile la version de la base installée à sa mise en file (`feed_state`
  `grype`, null sans mise à jour en ligne), et la mise en file est ignorée si un job mis en file depuis le début
  du cycle (dernière occurrence de `refresh_at`), quel que soit son état, porte la version installée. Les
  tentatives rejouées d'un job en échec (une cinquantaine sur une dizaine d'heures) ne relancent donc pas
  l'analyse du catalogue, une base installée après un passage sur l'ancienne en obtient un dans le même cycle, et
  un passage hors cycle (démarrage sans base) ne fait pas sauter celui du lendemain. Seuls comptent les jobs
  mis en file entre le début du cycle et maintenant : un job daté du futur par une horloge revenue en arrière
  ne couvre rien. Au plus `REMATCH_MAX_RUNS_PER_CYCLE` (3) passages par cycle, quelle que soit la base : une
  source qui annoncerait une base plus récente à chaque tentative ne relance pas l'analyse du catalogue à
  chacune ; au-delà, la mise en file est ignorée jusqu'au cycle suivant avec le journal
  `cve.rematch.cycle_capped`. Un seul job attend à la fois (clé `cve.rematch`). Il a son propre
  exécuteur et partage l'analyseur Grype sériel du pipeline : une seule analyse Grype à la fois, et ni
  publication ni analyse d'envoi n'attendent la fin du passage.
- SBOM construit par `buildSbom` depuis le nom, la version, l'architecture et le paquet source enregistrés ;
  enrichissement KEV et EPSS comme à l'admission (flux périmé : fait inconnu).
- Évaluation acceptée à l'approbation : le dernier scan_run `policy` commencé au plus tard à l'entrée en
  `approved` (`updated_at`, que le re-matching ne change pas quand il notifie). Ses couples
  règle-vulnérabilité de niveau `review` ou `block` sont enregistrés au complet, sans troncature, dans
  `policy_match` (migration 0008), par le pipeline à l'admission et par chaque évaluation que le re-matching
  écrit : verdict de la règle pour ce couple et certitude (le couple tient à des faits connus, ou il est
  présumé parce qu'un fait est inconnu). Un scan_run sans ces lignes (antérieur à la migration) compte comme
  une évaluation acceptée sans aucun couple : tout couple actuel est alors non accepté (fail closed).
- Faits de la politique : provenance et déposant (waivers, 4 yeux), réglage mono-utilisateur, scripts
  mainteneur (résumé de l'analyse `format`), nom conforme aux motifs `allowed_names` du dépôt et fin de vie de
  la distribution (nouvelle analyse) sont relus. Les autres règles intégrées portent sur le contenu du paquet
  et sur le parc au moment de l'admission, que le re-matching ne relit pas : elles sont rejouées telles que
  relevées dans l'évaluation acceptée (`replayedIntegrityFacts`), jamais dans celle d'un passage précédent, qui
  se renforcerait elle-même. Un résumé illisible rend ces faits inconnus, donc leurs règles se déclenchent.
  Limites : ce qui change dans le parc après l'approbation (un nom devenu amont, des motifs restreints pour
  `protected-name` ou `shadowing`) n'est pas revu, et une règle intégrée ajoutée après l'approbation est rejouée
  comme non déclenchée. La politique et les waivers sont ceux en vigueur.
- Une transaction par paquet, qui relit son état : un paquet qui n'est plus `approved`, réapprouvé pendant
  l'analyse (`updated_at` changé) ou dont l'approbation est datée de l'heure du passage ou après (horloge
  revenue en arrière : une évaluation datée de `updated_at` passerait pour l'évaluation acceptée) n'est pas
  touché.
  Dédoublonnage, pour qu'un passage sans changement n'écrive rien : une analyse `grype` et ses constats ne
  sont écrits que s'ils diffèrent des derniers enregistrés (la date de première apparition d'une
  vulnérabilité est conservée), une évaluation `policy` et ses couples que si son résumé ou ses couples
  diffèrent des derniers, une décision de politique
  (acteur `system`) que si le verdict diffère du dernier verdict de politique, avec l'audit
  `pkg.rematch_verdict` ou `pkg.rematch_escalated` dans la même transaction.
- Aggravation (`unacceptedCouples`, `src/domain/policy-couples.ts`) : un couple règle-vulnérabilité (ou une
  règle de paquet) de niveau `review` ou `block` que l'évaluation acceptée à l'approbation ne couvre pas, même
  si le verdict reste celui qui a été accepté : un paquet approuvé en revue pour ses scripts mainteneur ou son
  nouveau nom est aggravé par une CVE critique sans correctif, un blocage levé par un humain par une CVE du
  catalogue KEV. Un couple enregistré ne couvre le couple actuel que si son verdict est au moins aussi sévère
  et s'il n'est pas passé de présumé à certain : une règle durcie sous le même identifiant (`review` ->
  `block`), ou une règle `kev` présumée à l'approbation (flux périmé, revue humaine) puis confirmée, sont des
  aggravations. Une règle `warn` n'en est jamais une. Une aggravation est notifiée une fois, au passage où son
  couple apparaît (non couvert non plus par l'évaluation précédente, selon la même règle : une confirmation
  d'un couple déjà notifié comme présumé est notifiée) ; un nouveau couple l'est à nouveau. La décision de
  politique n'est écrite que si le verdict change.
- État tenu par le job, lu par les rapports sans relire l'audit : `rematch_escalation` (aggravation en cours
  du paquet, couples non acceptés regroupés par règle, au plus 16 règles et 10 vulnérabilités par règle avec le
  total exact), effacée quand plus aucun couple n'est non accepté, et `rematch_failure` (série d'échecs
  ouverte). Au début de chaque passage, les états des paquets qui ne sont plus `approved` (retirés,
  supprimés, rejetés) sont effacés, et une série d'échecs ainsi fermée est auditée
  (`pkg.rematch_recovered`, raison `not_approved`).
- Notification en attendant M8 : audit `pkg.rematch_escalated` (verdicts avant et après, conduite, règles
  déclenchées et vulnérabilités bornées), journal `event` `cve.rematch.escalated`, et `RematchObserver`,
  prévenu après la validation de la transaction, auquel les e-mails et webhooks de M8 se brancheront. Une
  exception de l'observateur est journalisée (`cve.rematch.observer_failed`) et ne compte pas comme un échec
  du paquet : ce qu'il a écrit est déjà validé. Le rapport « nouveaux CVE bloquants dans le catalogue
  publié » (`listRematchEscalations`, `GET /api/v1/rematch/escalations`) lit `rematch_escalation` pour les
  paquets encore approuvés ; la page de l'UI vient en M6, l'envoi par e-mail en M8.
- Conduite `retire` (`rematchActionForRepository`) : le retrait (`RematchRetirer`, branché dans `serve` sur
  `retirePackage` de cause `cve`, `src/cli/commands/serve-rematch.ts`) est appelé dans la transaction avec la
  décision aggravée, dès qu'un couple non accepté est un motif de retrait (`hasRetireMotive`), même si
  l'aggravation a déjà été notifiée sous `notify` ; un retrait refusé annule tout ce que le paquet aurait
  écrit et sera repris au passage suivant. Motif de retrait : un couple certain, hors règle `distro-eol`.
  La certitude se juge couple par couple : une règle du document déclenchée par une vulnérabilité au fait
  connu et par une autre au fait inconnu donne un couple certain et un couple présumé (`presumedVulnIds`), et
  seul le premier peut motiver un retrait. Un couple présumé (fait inconnu, ou règle intégrée dont le fait est
  inconnu) est notifié sans retrait : un flux KEV périmé, qu'un attaquant réseau peut provoquer en bloquant
  l'accès sortant, rend la règle `kev` présumée pour tout paquet qui a un constat et retirerait sinon tout le
  catalogue. La fin de vie de la distribution (`distro-eol`) tient à un seul indicateur de la base Grype,
  commun à tous les paquets d'une distribution : elle est notifiée (une fois par paquet, comme toute
  aggravation) et jamais retirée.
- Plafond des retraits automatiques sur 24 heures glissantes (`maxRetirementsPerDay`, défaut
  `REMATCH_MAX_RETIREMENTS` = 10), compté en base (`rematch_retirement`, une ligne par retrait, écrite dans la
  transaction du retrait) : ni les passages répétés, ni un passage rejoué, ni un redémarrage ne le remettent à
  zéro. Une fois atteint, une aggravation qui aurait été retirée est notifiée avec `retireCapped`, journal
  `event` `cve.rematch.retire_capped`, compte `retireCapped` du bilan, une seule fois comme toute aggravation
  (au passage où son couple apparaît) ; le paquet reste en attente de retrait et il est retiré au premier
  passage où la fenêtre le permet. Une vague d'aggravations, vraie ou provoquée par une base altérée, ne vide
  pas un dépôt en une nuit : dix retraits par jour au plus.
- Mise à niveau : les évaluations acceptées avant la migration 0008 n'ont aucun couple enregistré, donc tous
  leurs couples actuels sont non acceptés (fail closed). Au premier passage, chaque paquet approuvé qui
  déclenche une règle de revue ou de blocage est notifié, et ceux d'un dépôt sous `retire` sont retirés dans
  la limite du plafond de 24 heures.
- Pas de retour en arrière automatique : une CVE qui disparaît (ou un waiver) donne une décision adoucie,
  auditée, et sort le paquet du rapport, sans rien publier ni notifier ; un paquet retiré reste en revue.
- Échec de l'analyse ou de l'écriture d'un paquet : rien n'est écrit pour lui, son état ne change pas (il reste
  publié : il a été analysé), journal `event` `cve.rematch.failed` avec le code, et le passage continue. Le
  bilan (`checked`, `changed`, `escalated`, `retired`, `retireCapped`, `skipped`, `failed`, premiers échecs)
  est audité
  (`cve.rematch`) et journalisé (`cve.rematch.completed`). Le passage suivant reprend le paquet. Un paquet
  qui échoue à chaque passage n'est plus réévalué et une aggravation pourrait s'y cacher : le premier échec
  d'une série est enregistré (`rematch_failure`) et audité pour lui (`pkg.rematch_failed`, avec le code) et
  signalé à l'observateur, et il est listé (`listRematchFailures`, `GET /api/v1/rematch/failures`) jusqu'au
  passage réussi qui ferme la série (`pkg.rematch_recovered`, raison `rematched`). Une panne de l'environnement de l'analyseur (binaire ou base absents, délai) qu'aucun
  paquet du passage n'a franchie n'ouvre pas de série par paquet : le bilan la signale.
- Rapports de l'API : lecture `repo:read`, dépôts lisibles filtrés en SQL (une question d'accès par dépôt),
  plus récents d'abord, `?limit=` de 1 à 200 (défaut 50) et `truncated` s'il reste des lignes ; les règles
  déclenchées ne sont pas rendues, seulement les couples non acceptés bornés.
- Un malware découvert après coup (nouvelle signature ClamAV sur un paquet publié) ne relève pas de ce job.

Si le verdict devient plus sévère :
- `notify` (défaut) : notification + bannière, le paquet reste publié ;
- `retire` (option par dépôt, `overrides.repos.<dépôt>.on_rematch` de la politique, lue par
  `rematchActionForRepository`) : retrait du canal (nouvelle génération), **suppression immédiate du
  fichier sur toutes les cibles** de publication, générations et snapshots qui le contenaient marqués
  `purged` (ADR-0003), puis `pending_review`.
Un malware détecté après coup (nouvelle signature ClamAV) mène toujours au retrait et à l'état `rejected`
(cause `malware`), jamais à `pending_review` : ce rejet ne se lève pas.
Un rapport « nouveaux CVE dans le catalogue publié » est disponible dans l'UI et par e-mail.

L'option est portée par la politique plutôt que par une colonne du dépôt : elle est validée par zod avec le
document, versionnée et auditée avec lui, et revenir de `retire` à `notify` est une modification de la
politique (4 yeux, SEC-18). Elle ne se donne que dépôt par dépôt ; une clé `on_rematch` au niveau global
est refusée.

Retrait (`src/modules/publish/retire.ts`, `retirePackage`), appelé dans la transaction de l'appelant
(`cve.rematch` avec la décision de politique aggravée, ou l'analyse qui trouve un malware) :
- l'état change d'abord, par la transition `rematch_retire` (décision de politique `review` ou `block`
  obligatoire) ou `malware_found` (aussi depuis `pending_review`, §1). Le paquet n'étant plus
  `approved`, aucune génération nouvelle ne le contient ;
- dans la même transaction : retrait de tous les canaux (`channel_entry`), générations de ses canaux qui
  publiaient son contenu marquées `purged` (un snapshot qui en épingle une est purgé avec elle), publication
  de chaque canal touché mise en file (job `publish`, un seul écrivain par canal), job `publish.retire` mis
  en file, et audit `pkg.retire` (cause, états, canaux, générations purgées) après le `pkg.state` de la
  transition ;
- un paquet déjà retiré pour la même cause (état d'arrivée, hors de tout canal, publié auparavant) rend
  `already_retired` sans rien écrire, sinon une transition interdite lève `PKG_STATE_CONFLICT` : un paquet
  qui n'a jamais été `approved` n'est pas « retiré ».

Le job `publish.retire` (`retire-job.ts`, dédoublonné par paquet, mis en file à chaque retrait) attend la
fin de toute publication en cours des canaux du dépôt (verrou de canal). Il relit alors les générations qui
publient le contenu, purge avec audit (`publish.generation.purge`, raison `retire`) celles qu'une
publication en vol aurait enregistrées et republie leur canal, supprime le staging des générations purgées
qu'aucune cible n'active plus (la vérification relit celui d'une génération active ; il part à une
publication suivante du canal), puis, cible par cible sous son verrou, supprime les fichiers publiés du
paquet et les oublie (`target_file`), avec l'audit `publish.target.retire`. Seuls sont supprimés des chemins
que `generation_entry` associe au contenu dans les canaux du dépôt du paquet (plusieurs par contenu selon le
format : un par canal et par architecture), revalidés par `assertPackagePath` du publieur du format
(APT : `apt/<dépôt>/pool/.../*.deb`). Un RPM re-signé après sa publication a changé de fichier et de chemin :
le retrait, purge des générations comprise, porte sur l'original et sur tous les fichiers qui en sont re-signés
(`artifact.derived_from`). Sur chaque cible, `target_file` fait foi : un chemin que la cible a
reçu depuis pour un autre contenu (job rejoué après une republication au même chemin) est laissé ; un
chemin qu'elle ne connaît pas est supprimé quand même (fail closed).
Il n'attend pas la nouvelle génération : la précédente, encore servie, n'a plus de fichier à livrer. Une
cible en échec n'arrête pas les autres ; l'échec est audité (`publish.retire.failed`), journalisé (`event`
`publish.retire.target_failed`) et lève `RETIRE_TARGET_FAILED`, et la file rejoue le job sans jamais
l'abandonner (`unlimitedRetryKinds`). Ses cinq premiers essais passent avant tout autre job dû de la
publication (`priorityKinds`) ; les rejeux suivants reprennent l'ordre normal, pour qu'une cible en panne ne
bloque pas les autres jobs. Un paquet redevenu `approved` entre-temps n'est plus touché.

Le retrait ne prend aucun verrou de publication : une publication en vol relit donc la base
(`retire-guards.ts`). L'enregistrement d'une génération est refusé si l'un de ses paquets n'est plus
`approved` dans le canal (`PUBLISH_CONTENT_CHANGED`, qui termine le job de publication sans rejeu, avec
l'`event` `publish.content_changed` : le retrait a déjà mis en file la publication du canal) ; l'envoi et chaque bascule sont refusés vers une
génération purgée (`PUBLISH_GENERATION_PURGED`) ; une resynchronisation ne renvoie que la dernière génération
construite du canal, sinon `PUBLISH_GENERATION_STALE` et une nouvelle publication est mise en file (jamais
de retour silencieux à une génération plus ancienne). Un retrait entre deux bascules de la même génération
est couvert par le job `publish.retire` et par la publication mise en file. Au ramassage, une génération
purgée ne retient plus que les fichiers de ses paquets encore `approved` : le fichier du paquet retiré est
libéré, ceux des paquets sains restent, et un snapshot garde les siens.

## 6. Mises à jour des bases

Job `feeds.refresh` planifié chaque jour à `[feeds] refresh_at` (défaut 03:00, heure locale), et mis en
file dès le démarrage tant qu'un flux n'a jamais été lu : KEV, puis EPSS, puis `grype db update` si
`scanners.grype.auto_update` est vrai (ou import hors ligne). État ClamAV : freshclam est géré par le
conteneur ou le paquet ClamAV, Lockmaster ne fait que vérifier l'âge.

- Téléchargement par le client sortant (`src/infra/net/`, SEC-13) : https, échéance `[feeds] timeout`,
  taille bornée (32 Mio pour KEV, 64 Mio pour EPSS compressé), redirection vers un autre hôte refusée
  sauf hôte listé dans `[feeds] redirect_hosts`.
- KEV (`src/modules/scan/feeds/kev.ts`) : JSON validé par zod au schéma publié par la CISA (champs
  inconnus tolérés), `count` égal au nombre d'entrées, `knownRansomwareCampaignUse: Known` -> rançongiciel.
- EPSS (`epss.ts`) : CSV gzip d'environ 440 000 lignes, décompression bornée (256 Mio, ratio 100), ligne
  `#model_version:...,score_date:...` gardée comme version sans être interprétée, en-tête
  `cve,epss,percentile`, valeurs entre 0 et 1.
- Remplacement (`refresh.ts`) : vider puis réinsérer par lots, avec `feed_state` (version, date de
  lecture, sha256) et l'audit `feeds.refresh`, dans une seule transaction. En WAL, les lecteurs voient
  l'ancienne table jusqu'au commit : même effet qu'un échange de tables, sans DDL. Un contenu de même
  sha256 n'est pas réécrit (seule la date de lecture avance).
- Échec (réseau, format, flux qui perd plus de la moitié de ses entrées : `FEED_SHRUNK`) : anciennes
  données conservées, journal `feeds.failed`, et le job est rejoué par la file avec un délai croissant ;
  l'échec d'un flux n'empêche pas les autres. La notification viendra avec le re-matching (§5).
- Base Grype (`src/modules/scan/grype-database.ts`, job `grype.db_update` de `feeds/grype-job.ts`) : feeds.refresh
  ne fait que mettre ce job en file, et `serve` le confie à un exécuteur de jobs qui ne traite que lui, pour qu'un
  long téléchargement ne retarde ni publication ni retrait. Il est aussi mis en file au démarrage tant qu'aucune base
  n'est installée.
  - `grype db update` est la seule commande Grype qui garde le réseau (SEC-15), vers `scanners.grype.db_update_url`
    (https, adresse par défaut de Grype 0.120.1), sans proxy hérité, avec le certificat d'autorité
    `scanners.grype.db_ca_cert` s'il est donné (proxy TLS d'entreprise), dans le délai
    `scanners.grype.update_timeout` (30 min par défaut, 2 h au plus).
  - Le téléchargement va dans une génération neuve `db_dir/gen-<32 hex>`, fichiers temporaires de Grype compris
    (`TMPDIR` dans la génération) : après un arrêt brutal, ils partent avec elle au nettoyage suivant.
  - `grype db status` la vérifie hors réseau : base valide, plus jeune que `max_db_age`, pas plus ancienne que la
    base en place ni que la date enregistrée à la dernière bascule (`GRYPE_DB_ROLLBACK` ; ce plancher vaut même si
    la base en place est illisible, et une date enregistrée illisible fait échouer la mise à jour,
    `GRYPE_DB_STATE_INVALID`). La version de schéma annoncée n'admet que chiffres et points (`v6.1.11`).
  - Le lien `db_dir/current` bascule alors par un seul `rename`, puis une transaction enregistre `feed_state`
    `grype` (version `<schéma> <date de construction>`) et l'audit `feeds.refresh` de cible `grype` ; si elle
    échoue, le job échoue et sera rejoué. L'ancienne génération est enfin supprimée. L'analyse lit `db_dir/current`
    : une analyse en cours garde ses fichiers ouverts.
  - Tout échec avant la bascule supprime la génération neuve et garde la base en place ; un `current` qui n'est
    pas un lien vers une génération (`GRYPE_DB_LAYOUT_INVALID`) arrête la mise à jour sans rien supprimer. Avant
    la première mise à jour réussie, l'analyse échoue (`GRYPE_DB_MISSING`) : fail closed.
- Tant que le catalogue KEV n'a jamais été chargé, ou qu'il n'a pas été relu avec succès depuis
  `FEED_MAX_AGE_MS` (7 jours, `src/modules/scan/feeds/enrichment.ts`), l'appartenance d'une
  vulnérabilité à KEV est inconnue (`inKev: null`) : une règle `in_kev` mène alors en revue, jamais à
  `allow` (§3). Même règle pour EPSS (score et centile `null`). Une relecture au contenu inchangé compte
  comme un chargement réussi.
- Ni la CISA ni FIRST ne signent leurs flux : seul TLS protège le téléchargement. Un hôte de flux
  compromis (ou un intermédiaire qui détiendrait un certificat valide) peut retirer une CVE de KEV ou
  baisser un score EPSS sans déclencher `FEED_SHRUNK`, qui n'arrête que les pertes massives. KEV et EPSS
  ne servent qu'à durcir le verdict : leur altération peut faire passer en `warn` ou `allow` un paquet
  que la règle `kev` ou `high-exploitable` aurait retenu, jamais contourner l'analyse ClamAV ni les
  règles intégrées.
