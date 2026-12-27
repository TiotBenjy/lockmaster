import { FormatError } from '../common/errors.js';
import { type ControlField, serializeControl } from './control.js';
import { formatReleaseDate, parseRelease } from './release.js';

// Release d'un canal APT (docs/03 §2.4), dans la forme canonique que le signataire accepte (contrôle
// apt-release, ADR-0009) : un champ par ligne, aucune ligne vide, sommes de contrôle sur les lignes
// suivantes. Origin/Label viennent de l'identité du dépôt (SEC-05) ; Date et Valid-Until sont des
// paramètres (jamais l'horloge lue ici). Le texte produit est relu par le lecteur strict avant d'être
// rendu : ce que Lockmaster écrit est exactement ce que le signataire et apt liront.
// Côté appelant (vérifié dans apt 3.0, acquire-item.cc et debmetaindex.cc, et par essai sur apt 2.6 et
// 3.0) : le Packages non compressé doit figurer dans `files`, sinon apt ignore l'index sans message ;
// by-hash est demandé pour l'algorithme le plus fort listé (ici SHA512) ; sans `all` dans Architectures,
// apt ne cherche pas binary-all et lit les paquets `all` dans chaque binary-<arch>. Les dates sont en
// UTC et jamais arrondies vers le haut (Acquire::Max-FutureTime : 10 s).

export interface ReleaseFile {
  /** Chemin relatif au dossier de la suite : `main/binary-amd64/Packages.gz`. */
  path: string;
  size: number;
  sha256: string;
  sha512: string;
}

export interface ReleaseInput {
  origin: string;
  /** Origin suivie du canal (contrôle apt-release du signataire). */
  label: string;
  suite: string;
  codename: string | null;
  date: Date;
  validUntil: Date;
  architectures: readonly string[];
  components: readonly string[];
  description: string;
  files: readonly ReleaseFile[];
}

const PATH = /^[A-Za-z0-9_][A-Za-z0-9._+~-]*(?:\/[A-Za-z0-9_][A-Za-z0-9._+~-]*)*$/;
const SHA256 = /^[0-9a-f]{64}$/;
const SHA512 = /^[0-9a-f]{128}$/;

const invalid = (reason: string) => new FormatError('FORMAT_INVALID', `Release : ${reason}`);

/** Date à la seconde : Release n'a pas de millisecondes, la date relue doit égaler celle écrite. */
const toSecond = (date: Date) => new Date(Math.floor(date.getTime() / 1000) * 1000);

// Un élément de liste ne contient pas d'espace : « main contrib » ajouterait un composant (docs/03 §2.4).
const LIST_ITEM = /^[a-z0-9][a-z0-9-]*$/;

function checkList(name: string, items: readonly string[]): string {
  if (items.length === 0 || !items.every((item) => LIST_ITEM.test(item)) || new Set(items).size !== items.length) {
    throw invalid(`${name} vide, mal formé ou en double`);
  }
  return [...items].sort().join(' ');
}

function checkFiles(files: readonly ReleaseFile[], components: readonly string[]): ReleaseFile[] {
  if (files.length === 0) throw invalid("aucun fichier d'index");
  const seen = new Set<string>();
  for (const file of files) {
    if (!PATH.test(file.path) || seen.has(file.path)) throw invalid("chemin d'index mal formé ou en double");
    if (!components.includes(file.path.split('/')[0] ?? '')) throw invalid("chemin d'index hors des composants");
    if (!Number.isSafeInteger(file.size) || file.size < 0) throw invalid("taille d'index");
    if (!SHA256.test(file.sha256) || !SHA512.test(file.sha512)) throw invalid("empreinte d'index");
    seen.add(file.path);
  }
  return [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

const checksumField = (
  name: string,
  files: readonly ReleaseFile[],
  hash: (file: ReleaseFile) => string,
): ControlField => ({
  name,
  value: ['', ...files.map((file) => ` ${hash(file)} ${file.size} ${file.path}`)].join('\n'),
});

export function buildRelease(input: ReleaseInput): string {
  const date = toSecond(input.date);
  const validUntil = toSecond(input.validUntil);
  if (validUntil.getTime() <= date.getTime()) throw invalid('Valid-Until doit suivre Date');
  const architectures = checkList('Architectures', input.architectures);
  const components = checkList('Components', input.components);
  const files = checkFiles(input.files, input.components);
  const fields: ControlField[] = [
    { name: 'Origin', value: input.origin },
    { name: 'Label', value: input.label },
    { name: 'Suite', value: input.suite },
    ...(input.codename === null ? [] : [{ name: 'Codename', value: input.codename }]),
    { name: 'Date', value: formatReleaseDate(date) },
    { name: 'Valid-Until', value: formatReleaseDate(validUntil) },
    { name: 'Architectures', value: architectures },
    { name: 'Components', value: components },
    { name: 'Description', value: input.description },
    { name: 'Acquire-By-Hash', value: 'yes' },
    checksumField('SHA256', files, (file) => file.sha256),
    checksumField('SHA512', files, (file) => file.sha512),
  ];
  for (const field of fields.slice(0, -2)) {
    if (field.value === '' || field.value.includes('\n') || field.value !== field.value.trim()) {
      throw invalid(`champ ${field.name} vide ou sur plusieurs lignes`);
    }
  }
  const text = serializeControl(fields);
  // Relecture stricte : un champ hors de la liste ou une somme mal formée lève FORMAT_INVALID.
  parseRelease(text);
  return text;
}
