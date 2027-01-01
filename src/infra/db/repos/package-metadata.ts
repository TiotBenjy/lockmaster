// Colonne package_version.metadata (docs/05). Un paquet sans données d'index (deb) y garde ses seuls champs de
// contrôle ; un paquet qui en a (rpm, apk) y garde `{ control, index }`. Les deux formes ne se confondent pas :
// une valeur de contrôle est toujours une chaîne, jamais un objet.

import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { ApkIndex, PackageIndex, RpmIndex, RpmIndexRelation } from '#domain/package-index.types.js';
import { APK_INDEX_CHECKSUM } from '#formats/apk/index-builder.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { PackageMetadata, PackageMetadataRow } from './package-metadata.types.js';

const count = z.number().int().nonnegative();

/** Bornes de l'analyse, revérifiées : une valeur démesurée rendrait l'index du dépôt illisible. */
const versionPart = z.string().min(1).max(DEFAULT_LIMITS.rpmMaxRelationVersionBytes);
const fieldText = z.string().max(DEFAULT_LIMITS.maxFieldBytes);
const MAX_EPOCH = 0xffffffff;

/** Une relation versionnée porte opérateur, epoch et version ; la release, facultative, suit la version. */
function isCoherentRelation(relation: RpmIndexRelation): boolean {
  const isVersioned = relation.version !== undefined;
  const hasOperator = relation.operator !== undefined;
  const hasEpoch = relation.epoch !== undefined;
  if (hasOperator !== isVersioned || hasEpoch !== isVersioned) return false;
  return isVersioned || relation.release === undefined;
}

const relationShape = z.strictObject({
  name: z.string().min(1).max(DEFAULT_LIMITS.maxFieldBytes),
  operator: z.enum(['lt', 'le', 'eq', 'ge', 'gt']).exactOptional(),
  epoch: count.max(MAX_EPOCH).exactOptional(),
  version: versionPart.exactOptional(),
  release: versionPart.exactOptional(),
  pre: z.literal(true).exactOptional(),
}) satisfies z.ZodType<RpmIndexRelation>;
const relationSchema = relationShape.refine(isCoherentRelation);

const relations = z.array(relationSchema);

const rpmIndexSchema = z.strictObject({
  format: z.literal('rpm'),
  headerRange: z.strictObject({ start: count, end: count }).refine(({ start, end }) => start < end),
  payloadDigestMissing: z.literal(true).exactOptional(),
  buildTime: count,
  installedSize: count,
  archiveSize: count,
  relations: z.strictObject({
    provides: relations,
    requires: relations,
    conflicts: relations,
    obsoletes: relations,
    suggests: relations,
    enhances: relations,
    recommends: relations,
    supplements: relations,
  }),
  directories: z.array(count),
  ghosts: z.array(count),
  changelogs: z.array(z.strictObject({ author: fieldText, time: count, text: fieldText })),
}) satisfies z.ZodType<RpmIndex>;

/**
 * Plus qu'aucun fichier de contrôle de 1 Mio ne peut en porter. Une ligne vide prend au moins `x:\n` dans un
 * deb et `x = \n` dans un apk, et les noms d'un ou deux caractères sont peu nombreux : 210 598 clés au plus
 * pour un deb, 135 757 pour un apk (mesurés).
 */
const MAX_CONTROL_KEYS = DEFAULT_LIMITS.maxControlTextBytes / 4;

/** Nombre de clés vérifié avant les valeurs : une ligne altérée est refusée sans être parcourue. */
const boundedKeys = z.custom<Record<string, unknown>>(
  (value) => typeof value === 'object' && value !== null && Object.keys(value).length <= MAX_CONTROL_KEYS,
);

const rpmControlSchema = boundedKeys.pipe(z.record(z.string(), fieldText));

/**
 * Les clés répétées d'un .PKGINFO (`triggers`) sont réunies en une valeur, qui n'a d'autre borne que celle du
 * fichier de contrôle entier.
 */
const controlText = z.string().max(DEFAULT_LIMITS.maxControlTextBytes);
const controlSchema = boundedKeys.pipe(z.record(z.string(), controlText));

const apkIndexSchema = z.strictObject({
  format: z.literal('apk'),
  indexChecksum: z.string().regex(APK_INDEX_CHECKSUM),
}) satisfies z.ZodType<ApkIndex>;

const metadataSchema = z.union([
  z.strictObject({ control: rpmControlSchema, index: rpmIndexSchema }),
  z
    .strictObject({ control: controlSchema, index: apkIndexSchema })
    .transform(({ control, index }) => ({ control, indexChecksum: index.indexChecksum })),
  controlSchema.transform((control) => ({ control })),
]);

function isInstalledPath(value: unknown): boolean {
  return typeof value === 'string' && value.startsWith('/') && value.length <= DEFAULT_LIMITS.rpmMaxPathBytes;
}

/** Une seule fonction pour toute la liste : un schéma par chemin prend 0,2 s pour 470 000 fichiers, d'un bloc. */
const filesSchema = z.custom<string[]>((value) => Array.isArray(value) && value.every(isInstalledPath));

function storedIndex({ index, indexChecksum }: Pick<ParsedPackage, 'index' | 'indexChecksum'>) {
  if (indexChecksum === undefined) return index;
  return { format: 'apk', indexChecksum } satisfies PackageIndex;
}

export function serializePackageMetadata(parsed: Pick<ParsedPackage, 'control' | 'index' | 'indexChecksum'>): string {
  const index = storedIndex(parsed);
  if (index === undefined) return JSON.stringify(parsed.control);
  return JSON.stringify({ control: parsed.control, index });
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

const unreadable = (): LockmasterError =>
  new LockmasterError('PACKAGE_METADATA_INVALID', "métadonnées d'un paquet illisibles en base");

function parseColumn<T>(schema: z.ZodType<T>, text: string): T {
  const result = schema.safeParse(parseJson(text));
  if (!result.success) throw unreadable();
  return result.data;
}

/** Relit les colonnes ; lève PACKAGE_METADATA_INVALID pour toute autre forme que celles écrites ci-dessus. */
export function readPackageMetadata(row: PackageMetadataRow): PackageMetadata {
  const metadata = parseColumn(metadataSchema, row.metadata);
  if (!('index' in metadata)) return metadata;
  const files = parseColumn(filesSchema, row.files ?? '');
  const positions = [...metadata.index.directories, ...metadata.index.ghosts];
  if (positions.some((position) => position >= files.length)) throw unreadable();
  return { ...metadata, files };
}
