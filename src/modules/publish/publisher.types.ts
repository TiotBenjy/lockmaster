import type { PublishableIdentity, PublishablePackage } from '#db/repos/publication.types.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { RepoFormat } from '#domain/signing-key.js';
import type { SignerClient } from '#signer-client/client.js';

// Ce que la publication par générations (ADR-0003) attend d'un format de dépôt. Le protocole (construire,
// faire signer, vérifier, envoyer, basculer, ramasser) est commun et vit dans build.ts, push.ts, service.ts
// et verify.ts ; tout ce qui dépend du format passe par `ChannelPublisher`. Un format s'ajoute par une
// implémentation inscrite dans publishers.ts, qui passe test/contracts/channel-publisher.contract.ts.

/** Signatures que les publieurs demandent au signataire. */
export type PublishSigner = Pick<SignerClient, 'signAptRelease' | 'signApkIndex' | 'signRpmRepomd'>;

/** Ce qu'un publieur a besoin de savoir du dépôt. */
export type PublishedRepository = Pick<
  RepositoryRecord,
  'name' | 'codename' | 'components' | 'archs' | 'originLabel' | 'allowedNames' | 'signingKey'
>;

/** Clé de signature du dépôt, partie publique. */
export type PublishedKey = Omit<NonNullable<RepositoryRecord['signingKey']>, 'state'>;

/** Génération `number` d'un canal. */
export interface GenerationRef {
  repo: PublishedRepository;
  channel: string;
  number: number;
}

/** Fichier de paquet d'une génération : chemin publié (relatif à public/) et blob. */
export interface GenerationPackageEntry {
  path: string;
  artifact: string;
  size: number;
}

/** Lien symbolique basculé vers une génération. */
export interface GenerationLink {
  /** Chemin du lien, relatif à public/ : `apt/<repo>/dists/<suite>`. */
  path: string;
  /** Cible du lien, relative à son dossier : `../_gen/<suite>/000042`. */
  target: string;
}

export interface ContentRequest {
  generation: GenerationRef;
  packages: readonly PublishablePackage[];
  /** Paquets des générations précédentes encore conservées, de la plus récente à la plus ancienne. */
  previousPackages: () => readonly (readonly PublishablePackage[])[];
  date: Date;
  validUntil: Date;
}

/** Même demande sans les métadonnées des paquets, pour un publieur qui les relit un par un. */
export interface IdentityContentRequest extends Omit<ContentRequest, 'packages' | 'previousPackages'> {
  packages: readonly PublishableIdentity[];
  previousPackages: () => readonly (readonly PublishableIdentity[])[];
}

/** Champs informatifs d'un paquet que son index ne peut pas contenir ; le paquet reste publié. */
export interface IndexOmission {
  packageId: string;
  fields: readonly string[];
}

/** Index dont la lecture ralentit chaque commande des clients ; il est publié quand même. */
export interface SlowIndex {
  arch: string;
  /** Coût total de ses paquets, dans l'unité du format. */
  resolutionCost: number;
  threshold: number;
}

/**
 * Index d'une génération précédente que la nouvelle ne contient pas, faute de pouvoir relire l'un de ses paquets. Ce
 * paquet n'est plus dans le canal : sinon, la publication aurait échoué.
 */
export interface AbandonedIndex {
  arch: string;
  /** Premier paquet illisible rencontré. */
  packageId: string;
}

/** Contenu d'une génération avant signature. */
export interface GenerationContent {
  /** Chemins relatifs au dossier de la génération. */
  files: Map<string, Uint8Array>;
  entries: GenerationPackageEntry[];
  /** Empreinte de la liste triée des sha256 publiés (generation.manifest_sha256). */
  manifestSha256: string;
  /** À journaliser : un paquet publié sans une partie de sa description. */
  omissions?: readonly IndexOmission[];
  /** À journaliser : un canal dont les index sont devenus coûteux pour les clients. */
  slowIndexes?: readonly SlowIndex[];
  /** À journaliser : les clients qui tiennent encore ces anciens index doivent relire le nouveau. */
  abandonedIndexes?: readonly AbandonedIndex[];
}

export interface SignatureRequest {
  generation: GenerationRef;
  keyId: string;
  files: ReadonlyMap<string, Uint8Array>;
  signer: PublishSigner;
}

/** Fichier signé qu'un client lit en premier, comparé par HTTP à celui du staging (ADR-0003, étape 5). */
export interface ServedFile {
  /** Chemin relatif au dossier de la génération. */
  file: string;
  /** Chemin lu par les clients à travers le lien, relatif à public/. */
  publicPath: string;
}

/**
 * Ce que le protocole sait d'un format une fois les index construits : disposition, signature, vérification, clés.
 * Rien n'y lit la base ni les blobs, donc un seul exemplaire sert tout le processus.
 */
export interface PublishedFormat {
  readonly format: RepoFormat;

  /** Dossier de public/ où le format publie tout, clés mises à part : surveillé par la vérification. */
  readonly publicRoot: string;

  /** Dossier de la génération, relatif à public/ : `apt/<repo>/_gen/<suite>/000042`. */
  generationDirectory(repoName: string, channel: string, number: number): string;

  /**
   * Liens basculés vers la génération, l'un après l'autre (un par architecture en RPM et APK). Leurs chemins
   * ne dépendent que du dépôt et du canal, jamais des paquets : un lien qui disparaîtrait d'une génération à
   * l'autre ne serait plus basculé et désignerait une génération que le ramassage supprime.
   */
  links(generation: GenerationRef): GenerationLink[];

  /** Préfixe (terminé par `/`) des fichiers de paquets du dépôt, tous canaux : rien d'autre n'est ramassé. */
  packagePrefix(repoName: string): string;

  /**
   * Rend `path` s'il désigne un fichier de paquet de ce dépôt (jamais un dossier, un index ni un chemin sous
   * `_gen/`), sinon lève PUBLISHED_PATH_INVALID : revalide un chemin lu en base avant une suppression sur les
   * cibles (retrait, invariant 4). Sans I/O.
   */
  assertPackagePath(repoName: string, path: string): string;

  /**
   * Fait signer les index. Rend les fichiers à ajouter à la génération, ou à y remplacer. L'appelant les
   * contrôle ensuite par `verifySignatures` : une implémentation n'a pas à s'en souvenir (G3).
   */
  sign(request: SignatureRequest): Promise<Map<string, Uint8Array>>;

  /**
   * Lève si une signature manque, est invalide à la date `now`, ou ne couvre pas exactement les index de
   * `files`, y compris ceux qu'un fichier signé ne désigne que par leur empreinte (Packages, primary.xml).
   * Si le format signe le nom du canal, lève aussi quand ce n'est pas celui de `generation` : la clé est
   * commune aux canaux du dépôt, donc une signature valide ne prouve pas le canal. Appelée après la signature,
   * puis avant tout renvoi d'une génération relue en staging.
   *
   * Le code distingue, sur un staging intact, une signature refusée (`OPENPGP_*`, `PUBLISH_SIGNATURE_INVALID`,
   * `APK_KEY_INVALID` : le job est rejoué) de tout autre refus (la génération est reconstruite). La signature se
   * vérifie donc avant toute autre règle : sinon, avec une horloge fausse, un autre refus ferait reconstruire et
   * envoyer à toutes les cibles une génération signée à une date fausse.
   */
  verifySignatures(
    files: ReadonlyMap<string, Uint8Array>,
    publicKey: string,
    now: Date,
    generation: GenerationRef,
  ): Promise<void>;

  /** Date après laquelle les clients refusent la génération, ou null si le format n'en a pas. */
  expiresAt(files: ReadonlyMap<string, Uint8Array>): Date | null;

  /** Fichiers de la clé publique, sous keys/ : ils ne valent que pour ce dépôt (SEC-05). */
  keyFiles(repoName: string, key: PublishedKey): Promise<Map<string, Uint8Array>>;

  servedFiles(generation: GenerationRef): ServedFile[];
}

/** Format dont on sait aussi construire les index, à partir des paquets d'un canal. */
export interface ChannelPublisher extends PublishedFormat {
  /** Index et liste des fichiers de paquets, sans signature ni écriture. */
  buildContent(request: ContentRequest): Promise<GenerationContent>;

  /**
   * Même résultat, pour un format dont les métadonnées de tout un canal ne tiendraient pas en mémoire. Présente,
   * elle est préférée à `buildContent` et les métadonnées ne sont pas chargées.
   */
  buildFromIdentities?(request: IdentityContentRequest): Promise<GenerationContent>;
}

/** Formats publiables ; un format absent ne l'est pas (PUBLISH_FORMAT_UNSUPPORTED). */
export type PublishedFormats = ReadonlyMap<RepoFormat, PublishedFormat>;

/** Publieurs par format, pour remplacer ceux du registre. */
export type ChannelPublishers = ReadonlyMap<RepoFormat, ChannelPublisher>;
