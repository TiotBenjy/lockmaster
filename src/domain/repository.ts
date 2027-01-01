import { isDistributionName, supportedDistro, supportedDistroNames } from './distribution.js';
import { LockmasterError } from './errors.js';
import { isRepositoryName } from './repository-name.js';
import { APK_ARCH, type RepoFormat } from './signing-key.js';

export { isRepositoryName };

// Dépôts et canaux (docs/03 §1, docs/05 repository/channel) : règles pures de validation, première
// barrière avant les contraintes SQL. Les noms servent dans des URL et des chemins publiés (ADR-0003) :
// regex stricte, jamais de nettoyage silencieux.

export interface RepositoryDefinition {
  name: string;
  format: RepoFormat;
  /** Identifiant de distribution pour le SBOM : debian-12, rocky-9, alpine-3.20. */
  distro: string;
  /** APT : nom de code de la distribution (bookworm), publié dans `Codename`. */
  codename: string | null;
  components: readonly string[];
  archs: readonly string[];
  /** Canaux dans l'ordre de promotion : le premier reçoit les uploads (M3), chacun promeut vers le suivant. */
  channels: readonly string[];
  /** Origin publiée dans Release ; Label = Origin suivie du canal (docs/03 §2.4, SEC-05). */
  originLabel: string;
  /** Motifs glob des noms que le dépôt possède (SEC-02) ; vide = aucun upload accepté. */
  allowedNames: readonly string[];
  /** Dépôt public : marqueur `private/public-repos/<repo>` publié (ADR-0008). */
  public: boolean;
}

// Canal : sert de suite APT et de segment de chemin (CHECK SQL de la table channel).
const CHANNEL_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
// Composant et architecture : segments de chemin publiés (`<comp>/binary-<arch>`).
const COMPONENT = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ARCH = /^[a-z0-9][a-z0-9_-]{0,31}$/;
/** Paquets valables pour toutes les architectures : `all` en deb, `noarch` en rpm et apk. */
const ANY_ARCHITECTURE = ['all', 'noarch'];
const DISTRO = /^[a-z0-9][a-z0-9.-]{0,31}$/;
const CODENAME = /^[a-z0-9][a-z0-9.-]{0,31}$/;
// Même règle que l'identité liée à la clé du signataire (src/domain/signing-key.ts), sans espace : la
// valeur est recopiée dans les préférences apt (`Pin: release o=...`).
const ORIGIN_LABEL = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/;
const NAME_PATTERN = /^[A-Za-z0-9*+._-]{1,128}$/;
const MAX_LIST = 32;

const invalid = (reason: string) => new LockmasterError('REPO_INVALID', `dépôt : ${reason}`);

export function isChannelName(value: string): boolean {
  return CHANNEL_NAME.test(value);
}

function list(values: readonly string[], pattern: RegExp, what: string, allowEmpty = false): void {
  if (!allowEmpty && values.length === 0) throw invalid(`${what} : au moins une valeur`);
  if (values.length > MAX_LIST) throw invalid(`${what} : ${MAX_LIST} valeurs au plus`);
  if (new Set(values).size !== values.length) throw invalid(`${what} : valeur en double`);
  for (const value of values) {
    if (!pattern.test(value)) throw invalid(`${what} non conforme (${JSON.stringify(value.slice(0, 64))})`);
  }
}

/**
 * Valide une définition de dépôt ; lève REPO_INVALID au premier écart de forme, puis REPO_ORIGIN_RESERVED et
 * REPO_DISTRO_UNSUPPORTED.
 */
export function validateRepositoryDefinition(definition: RepositoryDefinition): void {
  if (!isRepositoryName(definition.name)) throw invalid('nom non conforme');
  if (!['deb', 'rpm', 'apk'].includes(definition.format)) throw invalid('format inconnu');
  if (!DISTRO.test(definition.distro)) throw invalid('distribution non conforme');
  if (definition.codename !== null && !CODENAME.test(definition.codename)) throw invalid('nom de code non conforme');
  if (definition.format !== 'deb' && definition.codename !== null) throw invalid('nom de code réservé à APT');
  if (!ORIGIN_LABEL.test(definition.originLabel)) throw invalid('Origin non conforme');
  list(definition.components, COMPONENT, 'composant');
  if (definition.format !== 'deb' && definition.components.join() !== 'main') {
    throw invalid('composants réservés à APT');
  }
  assertArchitectures(definition);
  list(definition.channels, CHANNEL_NAME, 'canal');
  list(definition.allowedNames, NAME_PATTERN, 'motif de nom', true);
  assertOriginFree(definition.originLabel);
  assertDistroSupported(definition);
}

/**
 * Un dépôt rpm ou apk a un index signé par architecture : le signataire n'en accepte pas d'autre nom (APK_ARCH,
 * commun aux deux formats). Un paquet `all` ou `noarch` est listé dans l'index de chaque architecture (docs/03
 * §2.2), il n'en désigne aucune.
 */
function assertArchitectures({ format, archs }: RepositoryDefinition): void {
  list(archs, format === 'deb' ? ARCH : APK_ARCH, 'architecture');
  for (const arch of ANY_ARCHITECTURE) {
    if (archs.includes(arch)) throw invalid(`« ${arch} » n'est pas une architecture de dépôt`);
  }
}

/**
 * L'épinglage client désigne le dépôt par son Origin (SEC-02) : avec celle d'une distribution, la même règle
 * abaisserait aussi les paquets de la distribution, et le dépôt pourrait les remplacer.
 */
function assertOriginFree(originLabel: string): void {
  if (!isDistributionName(originLabel)) return;
  throw new LockmasterError('REPO_ORIGIN_RESERVED', `dépôt : Origin réservée à une distribution (${originLabel})`);
}

/**
 * Distribution couverte par l'analyse CVE pour ce format (docs/04 §2.4) : sinon chaque paquet du dépôt
 * finirait en erreur d'analyse (SBOM_DISTRO_UNSUPPORTED). Vérifiée après la forme de la définition.
 */
function assertDistroSupported(definition: RepositoryDefinition): void {
  if (supportedDistro(definition.format, definition.distro) !== undefined) return;
  const accepted = supportedDistroNames(definition.format).join(', ');
  throw new LockmasterError(
    'REPO_DISTRO_UNSUPPORTED',
    `dépôt : distribution non prise en charge par l'analyse CVE (${JSON.stringify(definition.distro)}) ; ` +
      `pour ${definition.format}, <nom>-<version numérique> avec un nom parmi : ${accepted}`,
  );
}

/** Origin par défaut : unique par dépôt, sans espace. */
export function defaultOriginLabel(repoName: string): string {
  return `lockmaster-${repoName}`;
}
