# ADR-0017 : Le signataire ne signe plus les paquets APK, seul l'APKINDEX est signé

- Statut : proposé
- Date : 2026-12-19
- Modifie ADR-0009 (type de demande `apk-package` retiré du tableau des contrôles et de sa précision
  APK) et `docs/03` §4.3 (mode `resign` des paquets APK)

## Contexte

ADR-0009 prévoyait deux signatures RSA APK : `apk-index` (flux n°2 d'`APKINDEX.tar.gz`) et
`apk-package` (membre contrôle d'un `.apk`, mode `resign`). Le but de `apk-package` était double :
publier des paquets signés par la clé du dépôt (piège G2) et faire contrôler par le signataire les
noms revendiqués par `.PKGINFO` (`pkgname`, `provides` versionnés, `replaces`).

La lecture d'apk-tools 2.14 (ADR-0009, précision APK) montre deux choses :
- **Depuis un dépôt, apk ne vérifie pas la signature d'un `.apk`** : il compare seulement le membre
  contrôle à l'empreinte `C:` de l'index signé (`apk_db_unpack_pkg`, `APK_SIGN_VERIFY_IDENTITY`). Un
  index signé suffit à faire installer un paquet, quelle que soit la signature du paquet.
- **La signature d'un membre contrôle ne garantit pas ce qu'apk y lit** : apk lit tous les membres
  gzip comme un seul flux tar, et le membre de signature, non signé, peut décaler sa lecture dans le
  membre signé. Pour `apk add ./x.apk` (seul cas où la signature du paquet est vérifiée), une
  application compromise pourrait obtenir une signature valide sur un membre qu'apk relit sous un
  autre nom.

Les défenses ajoutées dans le signataire contre ces lectures décalées (tar canonique, aucune ligne de
`.PKGINFO` ni d'APKINDEX dans les scripts, 769 octets non nuls après chaque ligne revendiquée, aucun
octet nul dans `.PKGINFO`) reposent sur le détail du code de lecture d'apk-tools. L'une d'elles a déjà
été contournée une fois pendant la revue (commentaire rempli d'octets nuls, corrigé par `48763ba`).

## Décision

1. Le type de demande `sign` / `apk-package` est **retiré** du protocole du signataire, de son
   journal (`SIGNATURE_KINDS`) et du client (`signApkPackage`). Une demande `apk-package` est refusée
   comme un type inconnu (`SIGNER_REQUEST_INVALID`) et journalisée avec le type `unknown`, sans
   signature, même avec une clé APK valide du dépôt.
2. Le lecteur du membre contrôle présenté à la signature (`readApkControlMember`) et ses gardes contre
   les lectures décalées sont supprimés de `src/formats/apk/signing-input.ts`. Le lecteur de l'index
   (`readApkIndexArchive`) et le tar canonique restent.
3. Seul l'APKINDEX est signé par la clé RSA du dépôt (`apk-index`, inchangé). Les paquets APK sont
   publiés avec les octets analysés par le pipeline, sans re-signature : pour un dépôt `apk`,
   `sign_mode` est sans effet. La migration de M5 qui introduit la publication APK refusera `resign`
   pour un dépôt `apk`.
4. Les instructions client (`docs/03` §4.4) restent l'installation depuis le dépôt étiqueté, jamais
   depuis un fichier téléchargé : `apk add ./x.apk` vérifierait la signature d'origine du paquet,
   pas celle du dépôt.
5. L'e2e de M5 confirme la lecture d'apk-tools sur Alpine 3.20+ : un paquet non re-signé (signature
   d'origine, clé absente de `/etc/apk/keys`) s'installe depuis un dépôt dont l'index est signé, et un
   paquet dont le membre contrôle ne correspond pas à `C:` est refusé. Si l'e2e contredit cette
   lecture, un nouvel ADR rétablit une signature des paquets.

## Justification

- La signature des paquets n'ajoute aucune garantie à l'installation depuis un dépôt : l'intégrité y
  repose sur l'index signé et sur `C:` (SHA-1 du membre contrôle). C'est cet index, et lui seul, que
  le signataire doit protéger.
- Le contrôle des noms par `apk-package` ne protégeait de rien : une application compromise qui veut
  faire installer un paquet au `.PKGINFO` trompeur n'a pas besoin de le faire signer, il lui suffit
  de faire signer un index qui le liste. Ce risque existe avec ou sans `apk-package` ; il est traité
  par le contrôle des noms `P:` et `p:` de l'index, par la revue SEC-02 du pipeline et par
  l'épinglage `@<dépôt>` côté client (ADR-0009, risque résiduel).
- Une signature de paquet qui ne garantit pas le nom lu par `apk add ./x.apk` est pire qu'aucune
  signature : elle donne une confiance que le format ne permet pas d'établir.
- Retirer ce type réduit la surface du signataire (objectif inférieur à 2 000 lignes, ADR-0009) et
  supprime des contrôles fragiles qui dépendent de la version d'apk-tools.
- SEC-25 se simplifie pour APK : les octets publiés sont exactement les octets analysés.

## Alternatives écartées

- **Garder `apk-package` et ses gardes** : surface et complexité sans gain de sécurité à
  l'installation depuis un dépôt, et garanties fragiles pour l'installation depuis un fichier.
- **Re-signer côté application** : interdit, aucune clé privée hors du signataire (invariant 6).
- **Clé RSA distincte pour les paquets** : supprime le risque qu'une signature de paquet soit relue
  comme un index, mais ne règle pas la lecture décalée dans le membre contrôle, et la signature reste
  inutile depuis un dépôt.
- **Format APK v3 (ADB), signé de bout en bout** : hors périmètre v1 (`docs/03` §4.3), Alpine 3.20+
  utilise encore apk-tools 2.x.

## Conséquences

- Code : `src/domain/signer-protocol.ts`, `src/signer/checks.ts`, `src/signer/journal.ts`,
  `src/signer-client/client.ts`, `src/formats/apk/signing-input.ts` (et `readControlFiles` redevient
  privé dans `layout.ts`). La migration fusionnée `0001_signer.sql` garde `apk-package` dans un
  commentaire de la colonne `kind` (aucune contrainte) : elle n'est pas modifiée.
- Tests : une demande `apk-package` est refusée et journalisée (`test/security/SEC-07*`,
  `test/unit/signer/protocol.test.ts`) ; les tests du lecteur de membre contrôle et des signatures de
  paquets sont retirés ; l'aide de fixture `signablePkginfoText` disparaît.
- Sécurité : piège G2 de `docs/00` réécrit (RPM re-signés, APKINDEX signé) ; le risque résiduel
  d'ADR-0009 sur les noms non contrôlés de `.PKGINFO` (`replaces`, `install_if`, provides à espace de
  noms) reste couvert par SEC-02 et l'épinglage client.
- Documents mis à jour : ADR-0009 (statut et tableau), `docs/00` (G2), `docs/03` §4.3, `docs/04`,
  `docs/05` (commentaire de `signature_log.kind`, `sign_mode`), `docs/09` (M5), `docs/11` (SEC-01,
  SEC-25).
