// Colonne package_version.metadata (docs/05). Un paquet sans données d'index (deb, et apk pour l'instant)
// y garde ses seuls champs de contrôle ; un paquet qui en a (rpm) y garde `{ control, index }`. Les deux
// formes ne se confondent pas : une valeur de contrôle est toujours une chaîne, jamais un objet.

import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { RpmIndex, RpmIndexRelation } from '#domain/package-index.types.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { PackageMetadata } from './package-metadata.types.js';

const count = z.number().int().nonnegative();

/** Bornes de l'analyse, revérifiées : une valeur démesurée rendrait l'index du dépôt illisible. */
const versionPart = z.string().min(1).max(DEFAULT_LIMITS.rpmMaxRelationVersionBytes);
const MAX_EPOCH = 0xffffffff;

const relationSchema = z.strictObject({
  name: z.string().min(1).max(DEFAULT_LIMITS.maxFieldBytes),
  operator: z.enum(['lt', 'le', 'eq', 'ge', 'gt']).exactOptional(),
  epoch: count.max(MAX_EPOCH).exactOptional(),
  version: versionPart.exactOptional(),
  release: versionPart.exactOptional(),
  pre: z.literal(true).exactOptional(),
}) satisfies z.ZodType<RpmIndexRelation>;

const relations = z.array(relationSchema);

const rpmIndexSchema = z.strictObject({
  format: z.literal('rpm'),
  headerRange: z.strictObject({ start: count, end: count }),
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
  changelogs: z.array(z.strictObject({ author: z.string(), time: count, text: z.string() })),
}) satisfies z.ZodType<RpmIndex>;

const controlSchema = z.record(z.string(), z.string());

/** Un format de plus (APKINDEX) ajoute son schéma à cette union, discriminée par `format`. */
const indexedSchema = z.strictObject({
  control: controlSchema,
  index: z.discriminatedUnion('format', [rpmIndexSchema]),
});

const metadataSchema = z.union([indexedSchema, controlSchema.transform((control) => ({ control }))]);

export function serializePackageMetadata(parsed: Pick<ParsedPackage, 'control' | 'index'>): string {
  if (parsed.index === undefined) return JSON.stringify(parsed.control);
  return JSON.stringify({ control: parsed.control, index: parsed.index });
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Relit la colonne ; lève PACKAGE_METADATA_INVALID pour toute autre forme que les deux écrites ci-dessus. */
export function readPackageMetadata(text: string): PackageMetadata {
  const result = metadataSchema.safeParse(parseJson(text));
  if (!result.success) {
    throw new LockmasterError('PACKAGE_METADATA_INVALID', "métadonnées d'un paquet illisibles en base");
  }
  return result.data;
}
