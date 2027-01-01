import type { Db } from '#db/connection.js';
import { insertPackage } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, insertRepository, type RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import type { PackageFormatName, ParsedPackage } from '#domain/package.js';
import { parseApk } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';
import { buildRpm, type RpmSpec, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';
import { advancePackage } from '#test/helpers/publish.js';

// Dépôts rpm et apk et leurs paquets, écrits directement en base : la réception refuse encore ces formats
// (ingest.ts), leurs règles se testent donc une par une, sans passer par elle.

const DISTRO: Readonly<Record<PackageFormatName, string>> = { deb: 'debian-12', rpm: 'rocky-9', apk: 'alpine-3.20' };
const ARCH: Readonly<Record<PackageFormatName, string>> = { deb: 'amd64', rpm: 'x86_64', apk: 'x86_64' };
/** Tags nom, drapeaux, version de chaque liste de relations (lib/rpmtag.h). */
const RELATION_TAGS = {
  provides: [1047, 1112, 1113],
  conflicts: [1054, 1053, 1055],
  obsoletes: [1090, 1114, 1115],
  supplements: [5052, 5054, 5053],
  enhances: [5055, 5057, 5056],
} as const;
const EMPTY_RELATIONS = Object.values(RELATION_TAGS).flat();

let counter = 0;

export function insertFormatRepository(
  db: Db,
  format: PackageFormatName,
  allowedNames: readonly string[] = ['acme', 'acme-*'],
): RepositoryRecord {
  counter++;
  const id = `repo-${format}-${counter}`;
  const name = `${format}${counter}`;
  const now = Date.now();
  const key = {
    id: `cle-${counter}`,
    kind: format === 'apk' ? ('apk-rsa' as const) : ('openpgp' as const),
    fingerprint: String(counter).padStart(40, '0'),
    publicKey: 'publique',
    createdAt: now,
    expiresAt: null,
  };
  const definition = {
    id,
    name,
    format,
    distro: DISTRO[format],
    codename: null,
    components: ['main'],
    archs: [ARCH[format]],
    channels: [{ id: `canal-${counter}`, name: 'stable' }],
    originLabel: `lockmaster-${name}`,
    allowedNames,
    public: true,
    createdAt: now,
    key,
  };
  tx(db, (t) => insertRepository(t, definition));
  const repo = findRepository(db, name);
  if (repo === undefined) throw new Error('dépôt absent');
  return repo;
}

export function addParsedPackage(
  db: Db,
  repo: RepositoryRecord,
  parsed: ParsedPackage,
  state: PackageState = 'received',
): string {
  counter++;
  const id = `paquet-${counter}`;
  const now = Date.now();
  tx(db, (t) => {
    insertPackage(t, { id, repoId: repo.id, parsed, state: 'received', uploadedBy: null, now });
    advancePackage(t, id, state, now);
  });
  return id;
}

export type RpmRelations = Partial<Record<keyof typeof RELATION_TAGS, readonly string[]>>;

/** Relations sans version : seuls les noms intéressent les règles du pipeline. */
function relationTags(relations: RpmRelations): RpmTag[] {
  return Object.entries(relations).flatMap(([kind, names]) => {
    const [name, flags, version] = RELATION_TAGS[kind as keyof typeof RELATION_TAGS];
    return [
      { tag: name, type: TYPE.STRING_ARRAY, value: names },
      { tag: flags, type: TYPE.INT32, value: names.map(() => 0) },
      { tag: version, type: TYPE.STRING_ARRAY, value: names.map(() => '') },
    ];
  });
}

export async function rpmPackage(spec: RpmSpec = {}, relations: RpmRelations = {}): Promise<ParsedPackage> {
  const tags = relationTags(relations);
  const written = new Set(tags.map((entry) => entry.tag));
  const omit = EMPTY_RELATIONS.filter((tag) => !written.has(tag));
  const bytes = buildRpm({ name: 'acme-app', ...spec, tags: [...tags, ...(spec.tags ?? [])], omit });
  return parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
}

const RELATION_KEYS = new Set(['depend', 'provides', 'replaces', 'install_if']);

/** Paquet apk dont .PKGINFO ne porte d'autres relations que celles de `lines`. */
export async function apkPackage(
  lines: readonly (readonly [string, string])[] = [],
  identity: Readonly<Record<string, string>> = {},
): Promise<ParsedPackage> {
  const fields: Record<string, string> = { pkgname: 'acme-app', ...identity };
  const base = DEFAULT_PKGINFO.filter(([key]) => !RELATION_KEYS.has(key)).map(
    ([key, value]) => [key, fields[key] ?? value] as const,
  );
  const bytes = buildApk({ pkginfo: [...base, ...lines] });
  return parseApk(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
}
