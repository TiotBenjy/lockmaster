import { FormatError } from '../common/errors.js';
import { type ControlField, serializeControl } from './control.js';
import { PACKAGE_NAME } from './metadata.js';
import { compareDebVersion, parseDebVersion } from './version.js';

// Fichier Packages d'un dépôt APT (docs/03 §2.1 et §2.3). Chaque strophe est construite depuis une liste
// de champs AUTORISÉS, jamais par recopie du contrôle du paquet : un champ inconnu (X-*, Essential...) est
// ignoré, et la recherche se fait sans tenir compte de la casse (apt lit les noms de champ sans casse : un
// `filename` dans le contrôle serait un second Filename). Les champs que l'archive écrit elle-même
// (Filename, Size, sommes de contrôle) viennent de Lockmaster seul ; s'ils figurent dans le contrôle, le
// paquet est refusé (déjà au parsing, revérifié ici). Strophes triées par (nom, version dpkg, arch),
// séparées par une ligne vide : même entrée, mêmes octets.

export interface DebIndexEntry {
  /** Champs bruts du contrôle, tels que lus et validés au parsing (ParsedPackage.control). */
  readonly control: Readonly<Record<string, string>>;
  /** Chemin du paquet relatif à la racine du dépôt APT (pool/...), calculé par src/infra/storage/paths.ts. */
  readonly filename: string;
  readonly size: number;
  readonly digests: { readonly md5: string; readonly sha1: string; readonly sha256: string; readonly sha512: string };
}

/**
 * Champs recopiés du contrôle, avec leur casse canonique, dans un ordre fixe pour le déterminisme : apt
 * indexe les champs par nom et ignore leur ordre (apt-pkg/tag.cc, pkgTagSection ; vérifié sur apt 2.6 et
 * 3.0). Exclus volontairement : Essential (apt-pkg/upgrade.cc : dist-upgrade installe tout paquet
 * Essential absent, même épinglé à une priorité basse), Protected et Important (suppression bloquée,
 * apt-pkg/depcache.cc), Origin et Bugs, Phased-Update-Percentage, Package-Type, Tag, Task,
 * Description-<langue>, tout champ X-* ou propre à un outil. Essential et Protected du contrôle sont
 * aussi lus par dpkg dans le .deb lui-même : la règle d'intégrité SEC-02 (M4) doit les examiner.
 */
const ALLOWED_FIELDS = [
  'Package',
  'Source',
  'Version',
  'Installed-Size',
  'Maintainer',
  'Architecture',
  'Replaces',
  'Provides',
  'Depends',
  'Pre-Depends',
  'Recommends',
  'Suggests',
  'Enhances',
  'Conflicts',
  'Breaks',
  'Built-Using',
  'Multi-Arch',
  'Description',
  'Homepage',
  'Section',
  'Priority',
] as const;

/** Champs que seul Lockmaster écrit (deb-control(5), dpkg-scanpackages) ou propres à la base de dpkg. */
const RESERVED_FIELDS = new Set(
  [
    'Filename',
    'Size',
    'MD5sum',
    'SHA1',
    'SHA256',
    'SHA512',
    'Description-md5',
    'Status',
    'Config-Version',
    'Conffiles',
  ].map((name) => name.toLowerCase()),
);

const REQUIRED = ['package', 'version', 'architecture', 'maintainer', 'description'];
const DIGEST = { md5: /^[0-9a-f]{32}$/, sha1: /^[0-9a-f]{40}$/, sha256: /^[0-9a-f]{64}$/, sha512: /^[0-9a-f]{128}$/ };
// Même règle que les segments de chemin publiés (src/infra/storage/paths.ts), sous pool/.
const FILENAME = /^pool(?:\/[A-Za-z0-9_][A-Za-z0-9._+~^-]*){4}\.deb$/;

const invalid = (reason: string) => new FormatError('FORMAT_INVALID', `Packages : ${reason}`);

/** Champs d'une seule ligne (deb-control(5)) ; les listes de relations peuvent être repliées. */
const SINGLE_LINE = new Set(
  [
    'Package',
    'Source',
    'Version',
    'Installed-Size',
    'Maintainer',
    'Architecture',
    'Multi-Arch',
    'Homepage',
    'Section',
    'Priority',
  ].map((name) => name.toLowerCase()),
);
// Mêmes règles que le parseur (metadata.ts) : revérifiées ici, le contrôle vient d'une relecture en base.
const ARCHITECTURE = /^[a-z0-9][a-z0-9-]*$/;
const MULTI_ARCH = new Set(['same', 'foreign', 'allowed', 'no']);

/** Revalide les champs d'identité et la forme des champs mono-ligne. */
function checkValues(control: ReadonlyMap<string, string>): void {
  for (const [key, value] of control) {
    if (SINGLE_LINE.has(key) && value.includes('\n')) throw invalid(`champ ${key} sur plusieurs lignes`);
  }
  if (!PACKAGE_NAME.test(control.get('package') ?? '')) throw invalid('Package');
  parseDebVersion(control.get('version') ?? '');
  if (!ARCHITECTURE.test(control.get('architecture') ?? '')) throw invalid('Architecture');
  const multiArch = control.get('multi-arch');
  if (multiArch !== undefined && !MULTI_ARCH.has(multiArch)) throw invalid('Multi-Arch');
}

/** Contrôle indexé par nom en minuscules ; doublons par la casse et champs réservés refusés. */
function indexControl(control: Readonly<Record<string, string>>): Map<string, string> {
  const index = new Map<string, string>();
  for (const [name, value] of Object.entries(control)) {
    const key = name.toLowerCase();
    if (RESERVED_FIELDS.has(key)) throw invalid("champ réservé à l'archive dans le contrôle");
    if (index.has(key)) throw invalid('champ de contrôle en double');
    index.set(key, value);
  }
  for (const key of REQUIRED) if (!index.has(key)) throw invalid(`champ ${key} absent`);
  return index;
}

function archiveFields(entry: DebIndexEntry): ControlField[] {
  if (!FILENAME.test(entry.filename) || entry.filename.split('/').includes('..')) throw invalid('Filename');
  if (!Number.isSafeInteger(entry.size) || entry.size <= 0) throw invalid('Size');
  for (const [algorithm, pattern] of Object.entries(DIGEST)) {
    if (!pattern.test(entry.digests[algorithm as keyof typeof DIGEST])) throw invalid(`empreinte ${algorithm}`);
  }
  return [
    { name: 'Filename', value: entry.filename },
    { name: 'Size', value: String(entry.size) },
    { name: 'MD5sum', value: entry.digests.md5 },
    { name: 'SHA1', value: entry.digests.sha1 },
    { name: 'SHA256', value: entry.digests.sha256 },
    { name: 'SHA512', value: entry.digests.sha512 },
  ];
}

interface Stanza {
  name: string;
  version: string;
  arch: string;
  text: string;
}

function stanzaOf(entry: DebIndexEntry): Stanza {
  const control = indexControl(entry.control);
  checkValues(control);
  const fields: ControlField[] = [];
  for (const name of ALLOWED_FIELDS) {
    const value = control.get(name.toLowerCase());
    if (value !== undefined) fields.push({ name, value });
  }
  // serializeControl refuse caractère de contrôle et continuation qui ouvrirait un autre champ.
  const text = serializeControl([...fields, ...archiveFields(entry)]);
  return {
    name: control.get('package') ?? '',
    version: control.get('version') ?? '',
    arch: control.get('architecture') ?? '',
    text,
  };
}

const byCodeUnit = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Contenu de `Packages` ; chaîne vide pour un canal sans paquet. */
export function buildPackagesIndex(entries: readonly DebIndexEntry[]): string {
  const stanzas = entries.map(stanzaOf);
  stanzas.sort(
    (a, b) =>
      byCodeUnit(a.name, b.name) ||
      compareDebVersion(a.version, b.version) ||
      byCodeUnit(a.arch, b.arch) ||
      byCodeUnit(a.text, b.text),
  );
  return stanzas.map((stanza) => stanza.text).join('\n');
}
