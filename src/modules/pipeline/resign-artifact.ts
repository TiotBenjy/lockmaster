import { isDeepStrictEqual } from 'node:util';
import { verifyDetachedBinary } from '#crypto/openpgp.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { FormatLimits } from '#formats/common/limits.js';
import { replaceRpmSignature, verifyResignedRpm } from '#formats/rpm/resign.js';
import type { InspectedRpm, ResignedRpm, RpmSignatureVerifier } from '#formats/rpm/resign.types.js';
import type { StoredBlob } from '#storage/types.js';
import type {
  ArtifactWritten,
  RepositoryKey,
  ResignArtifactDeps,
  ResignedArtifact,
  ResignTask,
} from './resign.types.js';
import type { AnalysisOptions, AnalysisTarget } from './sandbox/types.js';
import { clamavStep } from './scan-steps.js';

// Fabrication de l'artefact re-signé d'un RPM approuvé, dans l'ordre imposé par src/formats/rpm/resign.ts :
// inspection de l'original, comparaison au paquet approuvé, signature, écriture, preuve, antivirus (fichier entier
// et flux internes), relecture. Rien n'est retenu ici : l'appelant conclut en base.

/** Écriture et contrôle de l'artefact : une minute, plus le temps de relire deux fois le paquet à 10 Mo/s. */
const BASE_DEADLINE_MS = 60_000;
const DEADLINE_BYTES_PER_MS = 5_000;

const analysisOptions = (signal: AbortSignal | undefined): AnalysisOptions => (signal === undefined ? {} : { signal });

function rpmTarget(deps: ResignArtifactDeps, sha256: string, size: number, limits: FormatLimits): AnalysisTarget {
  return { format: 'rpm', path: deps.blobs.filePath(sha256), size, limits };
}

/** L'original inspecté est celui que le pipeline a approuvé, et pas seulement un RPM valide. */
function assertApprovedPackage(task: ResignTask, parsed: ParsedPackage): void {
  const isSameContent = parsed.digests.sha256 === task.original;
  const isSamePackage = parsed.name === task.name && parsed.version === task.version && parsed.arch === task.arch;
  if (isSameContent && isSamePackage) return;
  throw new LockmasterError('RESIGN_PACKAGE_MISMATCH', 'contenu différent du paquet approuvé');
}

/** Borne une étape du fil principal ; son dépassement est une panne passagère, pas un défaut du paquet. */
async function withDeadline<T>(
  size: number,
  signal: AbortSignal | undefined,
  step: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const deadline = AbortSignal.timeout(BASE_DEADLINE_MS + Math.ceil(size / DEADLINE_BYTES_PER_MS));
  const either = signal === undefined ? deadline : AbortSignal.any([signal, deadline]);
  try {
    return await step(either);
  } catch (error) {
    if (deadline.aborted) throw new LockmasterError('RESIGN_TIMEOUT', 'écriture de l artefact trop longue');
    throw error;
  }
}

async function writeArtifact(
  deps: ResignArtifactDeps,
  task: ResignTask,
  resigned: ResignedRpm,
  signal: AbortSignal,
): Promise<StoredBlob> {
  const free = await deps.disk.freeBytes();
  if (free < deps.minFreeDiskBytes + resigned.size) {
    throw new LockmasterError('STORAGE_FULL', 'espace disque insuffisant pour l artefact re-signé');
  }
  const original = deps.blobs.source(task.original, task.originalSize);
  async function* content() {
    yield resigned.head;
    yield* original.stream(resigned.copyFrom, task.originalSize - resigned.copyFrom, signal);
  }
  return deps.blobs.write(content(), { maxBytes: resigned.size, signal });
}

/** Une clé expirée n'est pas un défaut du paquet : il attend la rotation de la clé du dépôt. */
export function requireUnexpiredKey(key: RepositoryKey, now: Date): void {
  if (key.expiresAt === null || key.expiresAt > now.getTime()) return;
  throw new LockmasterError('RESIGN_KEY_UNAVAILABLE', 'clé du dépôt expirée');
}

function signatureVerifier(deps: ResignArtifactDeps, key: RepositoryKey): RpmSignatureVerifier {
  return async (header, signature) => {
    const now = deps.clock.now();
    // Expirée depuis la signature : sans ce contrôle, la signature serait jugée invalide, un échec définitif.
    requireUnexpiredKey(key, now);
    await verifyDetachedBinary(key.publicKey, header, signature, now);
    return true;
  };
}

async function proveArtifact(
  deps: ResignArtifactDeps,
  task: ResignTask,
  blob: StoredBlob,
  proof: { inspected: InspectedRpm; signature: Uint8Array },
  signal: AbortSignal,
): Promise<void> {
  const files = {
    original: deps.blobs.source(task.original, task.originalSize),
    resigned: deps.blobs.source(blob.sha256, blob.size),
  };
  const verifySignature = signatureVerifier(deps, task.key);
  const digests = await verifyResignedRpm(files, { ...proof, verifySignature }, { limits: deps.formatLimits, signal });
  if (digests.sha256 !== blob.sha256) {
    throw new LockmasterError('BLOB_CORRUPT', 'artefact re-signé modifié depuis son écriture');
  }
}

/** Ce qu'une re-signature ne change pas : tout, sauf la taille, les empreintes et la place de l'en-tête. */
function unchangedByResigning(parsed: ParsedPackage): unknown {
  const { size: _size, digests: _digests, headerRange: _headerRange, index, ...rest } = parsed;
  if (index === undefined) return rest;
  const { headerRange: _indexRange, archiveSize: _archiveSize, ...stableIndex } = index;
  return { ...rest, index: stableIndex };
}

async function rereadArtifact(
  deps: ResignArtifactDeps,
  target: AnalysisTarget,
  sha256: string,
  original: ParsedPackage,
  signal: AbortSignal | undefined,
): Promise<ParsedPackage> {
  const parsed = await deps.analyzer.parse(target, analysisOptions(signal));
  if (parsed.digests.sha256 !== sha256) {
    throw new LockmasterError('BLOB_CORRUPT', 'artefact re-signé modifié depuis son contrôle');
  }
  if (!isDeepStrictEqual(unchangedByResigning(parsed), unchangedByResigning(original))) {
    throw new LockmasterError('RESIGN_PACKAGE_MISMATCH', 'artefact re-signé lu autrement que l original');
  }
  return parsed;
}

export async function buildResignedArtifact(
  deps: ResignArtifactDeps,
  task: ResignTask,
  written: ArtifactWritten,
  signal?: AbortSignal,
): Promise<ResignedArtifact> {
  const source = rpmTarget(deps, task.original, task.originalSize, deps.formatLimits);
  const inspected = await deps.inspector.inspectRpm(source, analysisOptions(signal));
  assertApprovedPackage(task, inspected.parsed);

  const signature = await deps.signer.signRpmHeader(task.key.id, inspected.header, { repo: task.repo.name });
  signal?.throwIfAborted();
  const resigned = replaceRpmSignature(inspected, signature);
  const blob = await withDeadline(resigned.size, signal, async (bounded) => {
    const stored = await writeArtifact(deps, task, resigned, bounded);
    written(stored);
    await proveArtifact(deps, task, stored, { inspected, signature }, bounded);
    return stored;
  });

  // Un original à la taille maximale reste re-signable : son nouvel en-tête de signature peut être plus grand.
  const limits = { ...deps.formatLimits, maxPackageBytes: deps.formatLimits.maxPackageBytes + resigned.head.length };
  const target = rpmTarget(deps, blob.sha256, blob.size, limits);
  const scanStartedAt = deps.clock.now().getTime();
  const clamav = await clamavStep(deps, target, signal);
  const scanned = { sha256: blob.sha256, clamav, scanStartedAt };
  if (clamav.kind === 'malware') return scanned;
  return { ...scanned, parsed: await rereadArtifact(deps, target, blob.sha256, inspected.parsed, signal) };
}
