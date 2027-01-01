import type { PackageDescription } from '#db/repos/packages.types.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { ContentInventory } from '#domain/content-inventory.js';
import type { IndexBudget, IndexCosts } from '#domain/index-budget.types.js';
import type { PackageFormatName, ParsedPackage } from '#domain/package.js';

// Ce que la réception, la politique et l'admission attendent d'un format de paquets (docs/01 §6). Un format
// s'ajoute par une implémentation inscrite dans registry.ts, sans toucher aux appelants.

/** Ce qui détermine le fichier publié d'une version. */
export interface PublishedIdentity extends Pick<ParsedPackage, 'name' | 'version' | 'arch'> {
  /** Paquet source, ou le nom du paquet s'il n'en déclare pas. */
  readonly source: string;
}

/** Ce que l'index d'un dépôt écrit d'un paquet, relu en base ou dans l'archive. */
export type IndexedPackage = PackageDescription & Pick<ParsedPackage, 'size' | 'digests'>;

/** Ce que les relations d'un paquet visent hors de lui-même (règle `shadowing`, SEC-02). */
export interface RelationTargets {
  /** Noms de paquets, à comparer aux noms protégés ou possédés par un autre dépôt. */
  readonly packages: readonly string[];
  /**
   * Ceux de `packages` dont chacun suffit à installer le paquet (`Supplements`), ou dont apk laisse écraser les
   * fichiers (`replaces`) : signalés sauf s'ils nomment un paquet déjà approuvé dans le dépôt, même si aucun index
   * amont ne les connaît. `glibc` ou `busybox` désigne toute la flotte.
   */
  readonly mustBeOwned: readonly string[];
  /**
   * Ceux de `packages` que le paquet remplace, casse ou exclut, ou sous lesquels il se présente (`provides` d'apk) :
   * signalés hors des motifs du dépôt, même si aucun index amont ne les connaît.
   */
  readonly patternBound: readonly string[];
  /**
   * Ce que rien ne rattache à un paquet (`so:libc.musl-x86_64.so.1`, `config(openssl)`, `/bin/sh`), visé par une
   * relation qui fait installer, évince ou remplace : toujours signalé, car il peut s'agir d'un composant présent
   * sur toute la flotte.
   */
  readonly unattributed: readonly string[];
  readonly jointConditions: JointConditions;
}

/**
 * Conditions d'installation automatique qui doivent être remplies toutes ensemble (`install_if` d'apk). Si l'une
 * d'elles ne peut l'être que par un paquet du dépôt, le paquet ne s'installe seul que là où le dépôt est déjà
 * utilisé ; sinon toutes sont signalées.
 */
export interface JointConditions {
  /** Toutes les conditions, capacités et négations comprises. */
  readonly cited: readonly string[];
  /** Celles qui exigent la présence d'un paquet nommé, autre que le paquet lui-même et que ce qu'il fournit. */
  readonly anchors: readonly string[];
}

/**
 * Lève PKG_CLAIM_NOT_ALLOWED ou PKG_NOT_SIGNABLE si le signataire refuserait ce paquet, ou l'index qui le liste
 * (ADR-0009) : approuvé, il bloquerait les publications suivantes de son canal.
 */
export type SignableCheck = (
  repo: Pick<RepositoryRecord, 'allowedNames' | 'signMode'>,
  pkg: PackageDescription,
) => void;

export interface FormatRules {
  readonly format: PackageFormatName;

  /** Architecture des paquets listés dans l'index de chaque architecture du dépôt. */
  readonly anyArch: string;

  /**
   * Nom du fichier publié, relatif au dossier de paquets du dépôt ou du canal : deux versions de même nom
   * s'écraseraient. Lève PUBLISHED_PATH_INVALID s'il ne peut pas exister sur une cible.
   */
  publishedFile(repo: Pick<RepositoryRecord, 'components'>, identity: PublishedIdentity): string;

  /** Négatif, nul ou positif ; lève une erreur pour une version invalide. */
  compareVersions(a: string, b: string): number;

  /** Epoch d'une version, 0 si elle n'en porte pas ; toujours 0 pour un format sans epoch. */
  epochOf(version: string): number;

  relationTargets(parsed: ParsedPackage): RelationTargets;

  /** Vrai si le gestionnaire de paquets refuserait ensuite de retirer ce paquet, sur sa seule déclaration. */
  isEssential(parsed: ParsedPackage): boolean;

  /**
   * Faux s'il manque au paquet lu une donnée sans laquelle l'index du dépôt ne peut pas être écrit : reçu, il
   * bloquerait la publication de tout le canal.
   */
  isIndexable(parsed: ParsedPackage): boolean;

  /** Budgets de l'index d'une architecture dans un canal ; chacun porte sur un coût rendu par `indexCosts`. */
  readonly indexBudgets: readonly IndexBudget[];

  /**
   * Ce que le paquet ajoute à l'index de chaque architecture qui le liste. Lève INDEX_COST_UNKNOWN si le
   * paquet lu ou son inventaire ne permet pas de le dire.
   */
  indexCosts(
    parsed: IndexedPackage,
    inventory: ContentInventory | undefined,
    signal?: AbortSignal,
  ): Promise<IndexCosts>;

  /** Vrai si ces coûts dépendent du contenu de l'archive : les recalculer demande de la relire. */
  readonly indexCostsNeedInventory: boolean;

  /** `null` si le signataire ne voit rien du paquet : ses métadonnées n'ont alors pas à être relues. */
  readonly assertSignable: SignableCheck | null;
}
