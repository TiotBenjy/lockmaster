import { z } from 'zod';
import type { ContentInventory } from '#domain/content-inventory.js';
import type { ParsedPackage } from '#domain/package.js';
import type { RpmInspectionReport } from '#formats/rpm/resign.types.js';
import type { WorkerMessage } from './protocol.types.js';

// Messages d'un worker relus par le fil principal : une réponse inattendue (type, code ou forme) fait
// échouer la tâche (fail closed, docs/02), le worker étant alors terminé.

const FAILURE_CODES = [
  'FORMAT_TRUNCATED',
  'FORMAT_INVALID',
  'FORMAT_LIMIT_EXCEEDED',
  'FORMAT_UNSUPPORTED_COMPRESSION',
  'FORMAT_CORRUPT_STREAM',
  'FORMAT_ABORTED',
  'BLOB_NOT_FOUND',
  'ANALYSIS_FAILED',
] as const;

/** Champs du paquet sur lesquels s'appuient l'identité et le stockage ; le reste vient du même parseur. */
const parsedSchema = z
  .looseObject({
    format: z.enum(['deb', 'rpm', 'apk']),
    name: z.string().min(1),
    version: z.string().min(1),
    arch: z.string().min(1),
    size: z.number().int().nonnegative(),
    digests: z.looseObject({ sha256: z.string().regex(/^[0-9a-f]{64}$/) }),
  })
  .transform((value) => value as unknown as ParsedPackage);

/** Faits de l'inventaire, tous lus par la règle `sensitive-content` : un fait manquant serait un faux négatif. */
const paths = z.array(z.string());
const inventorySchema = z.strictObject({
  entries: z.number().int().nonnegative(),
  setuid: paths,
  setgid: paths,
  devices: paths,
  worldWritable: paths,
  capabilities: paths,
  extendedAttributes: paths,
  sensitivePaths: paths,
  sensitiveWritable: paths,
  nonRootOwned: paths,
  truncated: z.boolean(),
  writesDirectoryLine: z.boolean().exactOptional(),
}) satisfies z.ZodType<ContentInventory>;

const byteCount = z.number().int().nonnegative();

/** Rapport d'inspection d'un RPM : sa forme seulement ; ses faits sont comparés au fichier à la frontière du pool. */
const rpmReportSchema = z.strictObject({
  parsed: parsedSchema,
  header: z.instanceof(Uint8Array),
  headerSha256: z.string().regex(/^[0-9a-f]{64}$/),
  headerStart: byteCount,
  md5: z.string().regex(/^[0-9a-f]{32}$/),
  payloadSize: byteCount,
}) satisfies z.ZodType<RpmInspectionReport>;

const messageSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('parsed'), parsed: parsedSchema }),
  z.object({ type: z.literal('stream'), name: z.string().regex(/^[a-z0-9.-]{1,32}$/) }),
  z.object({ type: z.literal('chunk'), data: z.instanceof(Uint8Array) }),
  z.object({ type: z.literal('stream-end') }),
  z.object({ type: z.literal('inspected'), streams: z.array(z.string()), inventory: inventorySchema }),
  z.object({ type: z.literal('rpm-inspected'), report: rpmReportSchema }),
  z.object({ type: z.literal('failed'), code: z.enum(FAILURE_CODES), message: z.string().max(512) }),
]);

/** Message valide, ou `undefined` pour toute réponse inattendue. */
export function readWorkerMessage(value: unknown): WorkerMessage | undefined {
  const result = messageSchema.safeParse(value);
  if (!result.success) return undefined;
  return result.data;
}
