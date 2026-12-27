import { addChannelEntry, findPackageByIdentity, insertPackage, listPackageVariants } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { nameAllowed } from '#domain/signing-key.js';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS, PARSE_TIMEOUT_MS } from '#formats/common/limits.js';
import { parseDeb } from '#formats/deb/format.js';
import { enqueuePublish } from '#publish/job.js';
import { debPoolPath } from '#storage/paths.js';
import type { StoredBlob } from '#storage/types.js';
import type { IngestDeps, IngestInput, IngestResult } from './ingest.types.js';

// Réception d'un paquet (docs/04 §2.1 et §2.2) : le corps est écrit en flux dans le stockage de blobs
// (empreintes calculées à la volée, arrêt au-delà de max_upload_bytes), puis le paquet est lu depuis
// son blob. Son identité (dépôt, nom, version, architecture) vient du contenu, jamais du nom de fichier
// envoyé (S10). Un même contenu est idempotent ; un autre contenu sous la même identité est refusé.
//
// M3 : l'analyse se fait dans le fil principal ; le pool de workers et le pipeline de scan arrivent en
// M4. Un paquet reçu reste `received` tant que le pipeline n'existe pas, sauf sous le drapeau de test.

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

async function parseStored(deps: IngestDeps, blob: StoredBlob, signal?: AbortSignal): Promise<ParsedPackage> {
  const deadline = AbortSignal.timeout(PARSE_TIMEOUT_MS);
  let parseSignal = deadline;
  if (signal !== undefined) parseSignal = AbortSignal.any([signal, deadline]);
  try {
    const parsed = await parseDeb(deps.blobs.source(blob.sha256, blob.size), {
      limits: { ...DEFAULT_LIMITS, maxPackageBytes: deps.maxUploadBytes },
      signal: parseSignal,
    });
    // Le blob a pu changer entre l'écriture et la lecture : le contenu analysé doit être celui stocké.
    if (parsed.digests.sha256 !== blob.sha256)
      throw new LockmasterError('BLOB_CORRUPT', 'blob modifié pendant l analyse');
    return parsed;
  } catch (error) {
    if (error instanceof FormatError) throw packageInvalid(error);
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
      ip: null,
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

export async function ingestPackage(deps: IngestDeps, input: IngestInput): Promise<IngestResult> {
  const repo = repositoryFor(deps, input.repoName);
  const writeOptions: { maxBytes: number; expectedSha256?: string; signal?: AbortSignal } = {
    maxBytes: deps.maxUploadBytes,
  };
  if (input.expectedSha256 !== undefined) writeOptions.expectedSha256 = input.expectedSha256;
  if (input.signal !== undefined) writeOptions.signal = input.signal;
  const blob = await deps.blobs.write(input.body, writeOptions);
  const parsed = await parseStored(deps, blob, input.signal);
  assertAccepted(repo, parsed);
  return record(deps, repo, parsed, input);
}
