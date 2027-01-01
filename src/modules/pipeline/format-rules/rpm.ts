import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { PackageIndex, RpmIndex, RpmIndexRelation } from '#domain/package-index.types.js';
import { MAX_SIGNED_CONTENT_BYTES } from '#domain/signer-protocol.js';
import { FormatError } from '#formats/common/errors.js';
import { RPM_NAME } from '#formats/rpm/metadata.js';
import { richDependencyNames } from '#formats/rpm/rich-dependency.js';
import { assertSignableRpmClaims } from '#formats/rpm/signing-input.js';
import { compareRpmEvr, parseRpmEvr } from '#formats/rpm/version.js';
import { assertPublishedPath } from '#storage/paths.js';
import { isTooLongForPackage } from './cited-name.js';
import { assertSignedNames } from './signed-names.js';
import type { FormatRules, RelationTargets, SignableCheck } from './types.js';

// Règles RPM (docs/03 §3).

const EPOCH_PREFIX = /^\d+:/;
/** `openssl(x86-64)`, écrit par `%{?_isa}` : le paquet openssl de cette architecture. */
const ISA_SUFFIX = /\([a-z0-9_]+-(?:32|64)\)$/;
/** Partie de version d'une bibliothèque, après `.so`. */
const SONAME_PART = /^[A-Za-z0-9_]+$/;

function requireIndex(index: PackageIndex | undefined): RpmIndex {
  if (index?.format === 'rpm') return index;
  throw new LockmasterError('PACKAGE_METADATA_INVALID', "paquet RPM sans données d'index");
}

/** Noms et capacités cités, dépendances riches comprises. */
function citedNames(relations: readonly RpmIndexRelation[]): string[] {
  return relations.flatMap(({ name }) => (name.startsWith('(') ? richDependencyNames(name) : [name]));
}

/**
 * Bibliothèque 32 bits, que rpmbuild fournit sans parenthèses : `libacme.so.1`, `ld-linux.so.2` (aucun paquet de
 * Rocky 9 et 10 ne porte un tel nom). Parcours depuis la fin, jusqu'au premier `.so` : une expression régulière
 * reprendrait la lecture à chaque `.so` du nom.
 */
function isSoname(name: string): boolean {
  const [, ...suffixes] = name.split('.');
  for (const part of suffixes.reverse()) {
    if (part === 'so') return true;
    if (!SONAME_PART.test(part)) return false;
  }
  return false;
}

/** Nom de paquet désigné, ou undefined pour une autre capacité (bibliothèque, chemin, `perl(...)`). */
function packageNameOf(cited: string): string | undefined {
  if (isTooLongForPackage(cited)) return undefined;
  const name = cited.replace(ISA_SUFFIX, '');
  return RPM_NAME.test(name) && !isSoname(name) ? name : undefined;
}

function packageNames(cited: readonly string[]): string[] {
  return cited.map(packageNameOf).filter((name) => name !== undefined);
}

/**
 * Supplements fait installer le paquet dès que sa condition est présente, Conflicts et Obsoletes en évincent un
 * autre : une capacité y est toujours signalée, car elle peut désigner n'importe quel paquet installé. Dans
 * Provides, rpmbuild en écrit dans presque tout paquet ; seul un chemin (`/bin/sh`), qu'il n'écrit jamais, l'est.
 * Enhances n'a pas d'effet à lui seul.
 */
function relationTargets(parsed: ParsedPackage): RelationTargets {
  const { relations } = requireIndex(parsed.index);
  const provided = citedNames(relations.provides);
  const supplemented = citedNames(relations.supplements);
  const evicted = citedNames([...relations.conflicts, ...relations.obsoletes]);
  const installConditions = packageNames(supplemented);
  const others = packageNames([...evicted, ...citedNames(relations.enhances)]);
  return {
    packages: [...packageNames(provided), ...installConditions, ...others],
    mustBeOwned: installConditions,
    unattributed: [
      ...provided.filter((name) => name.startsWith('/')),
      ...[...supplemented, ...evicted].filter((name) => packageNameOf(name) === undefined),
    ],
    // Plusieurs Supplements s'additionnent en OU. Une dépendance riche `(a and b)` garde la revue de chaque nom.
    jointConditions: { cited: [], anchors: [] },
  };
}

const assertSignable: SignableCheck = (repo, { name, version, arch, index }) => {
  // En mode preserve, le client se fie à la signature d'origine, que rien ne vérifie encore (docs/03 §3.4).
  if (repo.signMode !== 'resign') {
    throw new LockmasterError(
      'PKG_NOT_SIGNABLE',
      'dépôt en mode preserve : la signature amont du RPM ne peut pas encore être vérifiée (import amont, M7)',
    );
  }
  const { headerRange, relations, payloadDigestMissing } = requireIndex(index);
  const obsoletes = relations.obsoletes.map((relation) => relation.name);
  if (payloadDigestMissing) {
    throw new LockmasterError('PKG_NOT_SIGNABLE', 'RPM sans PAYLOADDIGEST : sa signature ne couvrirait pas le payload');
  }
  if (headerRange.end - headerRange.start > MAX_SIGNED_CONTENT_BYTES) {
    throw new LockmasterError('PKG_NOT_SIGNABLE', 'en-tête RPM trop grand pour être re-signé');
  }
  try {
    assertSignableRpmClaims({ version, arch, obsoletes });
  } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw new LockmasterError('PKG_NOT_SIGNABLE', 'en-tête RPM que le signataire refuserait', { cause: error });
  }
  assertSignedNames([name, ...obsoletes], repo.allowedNames);
};

export const rpmRules: FormatRules = {
  format: 'rpm',
  anyArch: 'noarch',
  // Nom du fichier sans l'epoch ni le dossier tiré de l'empreinte (docs/03 §3.2) : `1:1.0-1` et `1.0-1` auraient deux
  // chemins, mais le même nom, et rpm refuse de revenir de l'une à l'autre (« is already installed »). Les recevoir
  // toutes deux donnerait une version que les clients ne pourraient plus quitter.
  publishedFile: (_repo, { name, version, arch }) =>
    assertPublishedPath(`${name}-${version.replace(EPOCH_PREFIX, '')}.${arch}.rpm`),
  compareVersions: compareRpmEvr,
  epochOf: (version) => parseRpmEvr(version).epoch,
  relationTargets,
  // rpm n'a pas d'équivalent déclaré par le paquet : la protection de dnf vient de fichiers de
  // /etc/dnf/protected.d/, relevés par la règle `sensitive-content`.
  isEssential: () => false,
  isIndexable: ({ index }) => index?.format === 'rpm',
  assertSignable,
};
