import {
  addChannelEntry,
  artifactExists,
  findPackageByIdentity,
  insertPackage,
  listPackageVariants,
} from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { nameAllowed } from '#domain/signing-key.js';
import { FormatError } from '#formats/common/errors.js';
import { PARSE_TIMEOUT_MS } from '#formats/common/limits.js';
import { enqueuePublish } from '#publish/job.js';
import { debPoolPath } from '#storage/paths.js';
import type { BlobWriteOptions, StoredBlob } from '#storage/types.js';
import type { IngestDeps, IngestInput, IngestResult } from './ingest.types.js';

/** L'espace libre est revérifié pendant la réception à chaque fois que ce volume a été reçu. */
const DISK_CHECK_BYTES = 64 * 1024 * 1024;

// Réception d'un paquet (docs/04 §2.1 et §2.2) : le corps est écrit en flux dans le stockage de blobs
// (empreintes calculées à la volée, arrêt au-delà de max_upload_bytes), puis le paquet est lu depuis
// son blob. Son identité (dépôt, nom, version, architecture) vient du contenu, jamais du nom de fichier
// envoyé (S10). Un même contenu est idempotent ; un autre contenu sous la même identité est refusé.
//
// L'analyse se fait dans le pool de workers (docs/01 §4), qui borne aussi le nombre d'analyses
// simultanées. Un paquet reçu reste `received` tant que le pipeline de scan n'existe pas, sauf sous le
// drapeau de test. Limites (SEC-22, R4) : espace disque minimal, quota journalier d'octets par compte,
// et le blob d'un upload refusé est supprimé.

function packageInvalid(error: FormatError): LockmasterError {
  return new LockmasterError('PKG_INVALID', `paquet invalide (${error.code})`, { cause: error });
}

function repositoryFor(deps: IngestDeps, name: string): RepositoryRecord {
  const repo = findRepository(deps.db, name);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
  // RPM et APK : M5.
  if (repo.format !== 'deb') throw new LockmasterError('PKG_FORMAT_UNSUPPORTED', 'format de dépôt non pris en charge');
  return repo;
}

/** Le paquet a fait terminer son worker (boucle, mémoire) : refusé, jamais enregistré (fail closed). */
function isHostileAnalysis(error: unknown): boolean {
  return error instanceof LockmasterError && (error.code === 'ANALYSIS_TIMEOUT' || error.code === 'ANALYSIS_CRASHED');
}

/** Le pool n'a pas pu prendre la tâche (file pleine, arrêt) : rien n'est reproché au paquet. */
function isPoolUnavailable(error: unknown): boolean {
  return error instanceof LockmasterError && (error.code === 'ANALYSIS_BUSY' || error.code === 'ANALYSIS_POOL_CLOSED');
}

async function parseStored(
  deps: IngestDeps,
  repo: RepositoryRecord,
  blob: StoredBlob,
  signal?: AbortSignal,
): Promise<ParsedPackage> {
  try {
    const target = {
      format: repo.format,
      path: deps.blobs.filePath(blob.sha256),
      size: blob.size,
      limits: deps.formatLimits,
    };
    // Échéance de la lecture seule, plus courte que celle du pool (qui couvre aussi l'antivirus), comptée
    // à partir de l'obtention d'un worker : l'attente dans la file n'est pas reprochée au paquet.
    const options = signal === undefined ? { deadlineMs: PARSE_TIMEOUT_MS } : { deadlineMs: PARSE_TIMEOUT_MS, signal };
    const parsed = await deps.analyzer.parse(target, options);
    // Le blob a pu changer entre l'écriture et la lecture : le contenu analysé doit être celui stocké.
    if (parsed.digests.sha256 !== blob.sha256) {
      throw new LockmasterError('BLOB_CORRUPT', 'blob modifié pendant l analyse');
    }
    return parsed;
  } catch (error) {
    if (error instanceof FormatError) throw packageInvalid(error);
    if (isHostileAnalysis(error)) {
      throw new LockmasterError('PKG_ANALYSIS_FAILED', 'analyse du paquet interrompue (durée ou mémoire)', {
        cause: error,
      });
    }
    if (isPoolUnavailable(error)) {
      throw new LockmasterError('UPLOAD_RETRY', 'analyses saturées : réessayer plus tard', { cause: error });
    }
    // Course étroite : un upload refusé du même contenu a supprimé le blob juste après notre écriture.
    if (error instanceof LockmasterError && error.code === 'BLOB_NOT_FOUND') {
      throw new LockmasterError('UPLOAD_RETRY', 'réception concurrente du même contenu : réessayer', { cause: error });
    }
    throw error;
  }
}

/** Règles du dépôt : nom possédé (SEC-02), architecture publiée ou `all`. */
function assertAccepted(repo: RepositoryRecord, parsed: ParsedPackage): void {
  if (!nameAllowed(parsed.name, repo.allowedNames)) {
    throw new LockmasterError('PKG_NAME_NOT_ALLOWED', 'nom de paquet non possédé par le dépôt');
  }
  const archAccepted = parsed.arch === 'all' || repo.archs.includes(parsed.arch);
  if (!archAccepted) throw new LockmasterError('PKG_ARCH_NOT_ALLOWED', 'architecture non publiée par le dépôt');
}

function poolPathOf(repo: RepositoryRecord, name: string, version: string, arch: string, source: string): string {
  const component = repo.components[0];
  if (component === undefined) throw new LockmasterError('REPO_INVALID', 'dépôt sans composant');
  return debPoolPath({ component, source, name, version, arch });
}

/**
 * L'epoch n'entre pas dans le nom de fichier Debian (docs/03 §2.2) : `1:1.0` et `1.0` d'un même nom
 * auraient le même chemin `pool/`. Refusé dès la réception plutôt qu'à la publication.
 */
function assertNoPathCollision(deps: IngestDeps, repo: RepositoryRecord, parsed: ParsedPackage): void {
  const source = parsed.sourceName ?? parsed.name;
  const path = poolPathOf(repo, parsed.name, parsed.version, parsed.arch, source);
  for (const variant of listPackageVariants(deps.db, repo.id, parsed.name, parsed.arch)) {
    const variantSource = variant.sourceName ?? parsed.name;
    const samePath = poolPathOf(repo, parsed.name, variant.version, parsed.arch, variantSource) === path;
    if (samePath && variant.artifact !== parsed.digests.sha256) {
      throw new LockmasterError('PKG_PATH_COLLISION', 'une autre version publierait le même fichier');
    }
  }
}

function firstChannel(deps: IngestDeps, repo: RepositoryRecord): { id: string; name: string } {
  const channel = listChannels(deps.db, repo.id).find((candidate) => candidate.promoteFrom === null);
  if (channel === undefined) throw new LockmasterError('REPO_INVALID', 'dépôt sans premier canal');
  return channel;
}

function record(deps: IngestDeps, repo: RepositoryRecord, parsed: ParsedPackage, input: IngestInput): IngestResult {
  const now = deps.clock.now().getTime();
  const identity = { repoId: repo.id, name: parsed.name, version: parsed.version, arch: parsed.arch };
  return tx(deps.db, (t) => {
    if (!input.uploader.stillAllowed()) {
      throw new LockmasterError('UPLOAD_NOT_ALLOWED', 'jeton ou droits retirés pendant l envoi');
    }
    const existing = findPackageByIdentity(t, identity);
    if (existing !== undefined) {
      if (existing.artifact !== parsed.digests.sha256) {
        throw new LockmasterError('PKG_DUPLICATE', 'cette version existe déjà avec un autre contenu');
      }
      return { packageId: existing.id, state: existing.state, created: false };
    }
    assertNoPathCollision(deps, repo, parsed);
    let state: PackageState = 'received';
    if (deps.approveWithoutScanForTests) state = 'approved';
    const packageId = deps.newId();
    insertPackage(t, { id: packageId, repoId: repo.id, parsed, state, uploadedBy: input.uploader.userId, now });
    let channel: string | null = null;
    if (deps.approveWithoutScanForTests) {
      const first = firstChannel(deps, repo);
      addChannelEntry(t, first.id, packageId, input.uploader.userId, now);
      enqueuePublish(t, {
        id: deps.newId(),
        repo: repo.name,
        channel: first.name,
        now,
        createdBy: input.uploader.userId,
      });
      channel = first.name;
    }
    deps.recorder.record(t, {
      at: now,
      actor: input.uploader.actor,
      ip: input.uploader.ip,
      action: 'pkg.upload',
      target: packageId,
      details: {
        repo: repo.name,
        name: parsed.name,
        version: parsed.version,
        arch: parsed.arch,
        sha256: parsed.digests.sha256,
        state,
        channel,
      },
    });
    return { packageId, state, created: true };
  });
}

async function assertFreeSpace(deps: IngestDeps): Promise<void> {
  if ((await deps.disk.freeBytes()) < deps.minFreeDiskBytes) {
    throw new LockmasterError('STORAGE_FULL', 'espace disque insuffisant pour recevoir un paquet');
  }
}

/** Corps compté au fil de l'eau : quota journalier du compte, espace libre revérifié tous les 64 Mio. */
async function* meteredBody(deps: IngestDeps, input: IngestInput): AsyncGenerator<Uint8Array> {
  let sinceLastCheck = 0;
  for await (const chunk of input.body) {
    deps.quota.charge(input.uploader.userId, chunk.length);
    sinceLastCheck += chunk.length;
    if (sinceLastCheck >= DISK_CHECK_BYTES) {
      sinceLastCheck = 0;
      await assertFreeSpace(deps);
    }
    yield chunk;
  }
}

async function writeBlob(deps: IngestDeps, input: IngestInput): Promise<StoredBlob> {
  const options: BlobWriteOptions = { maxBytes: deps.maxUploadBytes };
  if (input.expectedSha256 !== undefined) options.expectedSha256 = input.expectedSha256;
  if (input.signal !== undefined) options.signal = input.signal;
  return deps.blobs.write(meteredBody(deps, input), options);
}

/**
 * Supprime le blob d'un upload refusé s'il vient d'être créé, qu'aucun autre upload du même contenu
 * n'est en cours et qu'aucune ligne ne le référence : un refus ne consomme pas de disque.
 */
async function discardRefused(deps: IngestDeps, blob: StoredBlob, isLastClaim: boolean): Promise<void> {
  if (!blob.created || !isLastClaim || artifactExists(deps.db, blob.sha256)) return;
  await deps.blobs.remove(blob.sha256);
}

export async function ingestPackage(deps: IngestDeps, input: IngestInput): Promise<IngestResult> {
  const repo = repositoryFor(deps, input.repoName);
  await assertFreeSpace(deps);
  const blob = await writeBlob(deps, input);
  deps.claims.claim(blob.sha256);
  let accepted = false;
  try {
    const parsed = await parseStored(deps, repo, blob, input.signal);
    assertAccepted(repo, parsed);
    const result = record(deps, repo, parsed, input);
    accepted = true;
    return result;
  } finally {
    const isLastClaim = deps.claims.release(blob.sha256);
    if (!accepted) await discardRefused(deps, blob, isLastClaim);
  }
}
