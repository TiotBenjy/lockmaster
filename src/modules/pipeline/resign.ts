import { z } from 'zod';
import { artifactExists, artifactSize, findPackageById } from '#db/repos/packages.js';
import type { PackageRecord } from '#db/repos/packages.types.js';
import { escalationSinceApproval } from '#db/repos/rematch.js';
import { findRepositoryById } from '#db/repos/repositories.js';
import {
  completeResignature,
  findResignature,
  isResignaturePending,
  setResignatureCandidate,
  setResignatureError,
} from '#db/repos/resignature.js';
import type { ResignatureRecord } from '#db/repos/resignature.types.js';
import { insertScanRun } from '#db/repos/scans.js';
import { activeRepositoryKey } from '#db/repos/signing-keys.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { JobHandler } from '#jobs/types.js';
import { enterEntryChannel } from './admission.js';
import type { RepositoryKey, ResignDeps, ResignedArtifact, ResignTask } from './resign.types.js';
import { buildResignedArtifact, requireUnexpiredKey } from './resign-artifact.js';
import { isPermanentFailure } from './run.js';
import { transitionPackage } from './transition.js';

// Job `package.resign` (docs/04 §2.5, SEC-25) : re-signe un RPM approuvé, puis le fait entrer dans son canal. Jusqu'à
// la transaction finale, le paquet est `approved` mais hors de tout canal : ni publié, ni envoyé.
//
// Une panne (signataire, antivirus, disque) laisse le paquet en attente, avec son code, et la file rejoue le job sans
// plafond. Un échec que rejouer ne changerait pas mène à `error`, un malware à un rejet définitif : le job s'achève.
// Une aggravation constatée par la ré-analyse depuis l'approbation mène en revue : pour un paquet déjà publié, la
// conduite `notify` se contente de prévenir, mais celui-ci n'a encore jamais été servi.

const ACTOR = 'system';
const MAX_CODE_LENGTH = 64;
const payloadSchema = z.strictObject({ packageId: z.string().min(1).max(64) });

/** Échecs propres à la re-signature qui se reproduiraient à l'identique ; les refus du signataire en sont. */
const PERMANENT_CODES = new Set([
  'RESIGN_PACKAGE_MISMATCH',
  'OPENPGP_SIGNATURE_INVALID',
  'BLOB_TOO_LARGE',
  'SIGNER_CONTENT_TOO_LARGE',
  'SIGNER_REQUEST_INVALID',
  'SIGNER_KEY_PURPOSE',
]);
const SIGNER_REFUSAL_PREFIX = 'SIGNER_CHECK_';

function isPermanentResignFailure(error: unknown): boolean {
  if (isPermanentFailure(error)) return true;
  if (!(error instanceof LockmasterError)) return false;
  return PERMANENT_CODES.has(error.code) || error.code.startsWith(SIGNER_REFUSAL_PREFIX);
}

function errorCodeOf(error: unknown): string {
  if (error instanceof LockmasterError) return error.code.slice(0, MAX_CODE_LENGTH);
  return 'RESIGN_FAILED';
}

interface PendingResignature {
  readonly pkg: PackageRecord;
  readonly resignature: ResignatureRecord;
}

/** Re-signature encore attendue : demandée, pas achevée, et paquet toujours approuvé. */
function pendingResignature(db: Tx | ResignDeps['db'], packageId: string): PendingResignature | undefined {
  const pkg = findPackageById(db, packageId);
  const resignature = findResignature(db, packageId);
  if (pkg?.state !== 'approved' || resignature === undefined || !isResignaturePending(resignature)) return undefined;
  return { pkg, resignature };
}

function activeKey(db: Tx | ResignDeps['db'], repoId: string): RepositoryKey {
  const key = activeRepositoryKey(db, repoId);
  if (key === null) throw new LockmasterError('RESIGN_KEY_UNAVAILABLE', 'dépôt sans clé active');
  return key;
}

/** Un job de re-signature, pour un paquet. */
class PackageResign {
  readonly #deps: ResignDeps;
  readonly #packageId: string;
  readonly #signal: AbortSignal | undefined;
  /** Blob écrit par cet essai. */
  #written: string | undefined;

  constructor(deps: ResignDeps, packageId: string, signal: AbortSignal | undefined) {
    this.#deps = deps;
    this.#packageId = packageId;
    this.#signal = signal;
  }

  async run(): Promise<void> {
    const pending = pendingResignature(this.#deps.db, this.#packageId);
    if (pending === undefined) return;
    if (tx(this.#deps.db, (t) => this.#sendBackToReview(t))) return;
    try {
      await this.#discardCandidate(pending.resignature.candidate);
      const task = this.#task(pending);
      const artifact = await buildResignedArtifact(
        this.#deps,
        task,
        (blob) => this.#keepTrack(blob.sha256),
        this.#signal,
      );
      this.#conclude(task, artifact);
    } catch (error) {
      // Arrêt du processus : rien n'est conclu, le job est repris au démarrage suivant.
      if (this.#signal?.aborted) throw error;
      this.#fail(error);
    } finally {
      await this.#releaseWritten();
    }
  }

  #now(): number {
    return this.#deps.clock.now().getTime();
  }

  #task({ pkg, resignature }: PendingResignature): ResignTask {
    const { db } = this.#deps;
    const repo = findRepositoryById(db, pkg.repoId);
    const originalSize = artifactSize(db, resignature.original);
    if (repo === undefined || originalSize === undefined) {
      throw new LockmasterError('BLOB_NOT_FOUND', 'dépôt ou contenu d origine non enregistré');
    }
    const { id: packageId, name, version, arch } = pkg;
    const key = activeKey(db, pkg.repoId);
    requireUnexpiredKey(key, this.#deps.clock.now());
    return { packageId, name, version, arch, original: resignature.original, originalSize, repo, key };
  }

  /** L'aggravation est relue à chaque essai et dans la transaction finale ; vrai si le paquet part en revue. */
  #sendBackToReview(t: Tx): boolean {
    const verdict = escalationSinceApproval(t, this.#packageId);
    if (verdict === undefined) return false;
    const reason = 'ré-analyse : aggravation constatée avant la première publication';
    transitionPackage(t, this.#deps, {
      packageId: this.#packageId,
      event: 'rematch_retire',
      actor: ACTOR,
      now: this.#now(),
      decision: { verdict, reason },
      details: { resign: 'escalated' },
    });
    return true;
  }

  #conclude(task: ResignTask, artifact: ResignedArtifact): void {
    const isPublished = tx(this.#deps.db, (t) => {
      const pending = pendingResignature(t, this.#packageId);
      if (pending === undefined) return false;
      this.#insertScan(t, artifact);
      const { parsed } = artifact;
      if (artifact.clamav.kind === 'malware' || parsed === undefined) {
        const event = { packageId: this.#packageId, event: 'malware_found' as const, actor: ACTOR, now: this.#now() };
        transitionPackage(t, this.#deps, { ...event, details: { artifact: artifact.sha256 } });
        return false;
      }
      if (this.#sendBackToReview(t)) return false;
      // La clé a pu changer depuis le début du job : une signature de l'ancienne ferait échouer la publication.
      if (activeKey(t, task.repo.id).fingerprint !== task.key.fingerprint) {
        throw new LockmasterError('RESIGN_KEY_CHANGED', 'clé du dépôt remplacée pendant la re-signature');
      }
      this.#retain(t, task, parsed, pending.resignature.requestedBy);
      return true;
    });
    if (isPublished) this.#deps.notifyJobs();
  }

  #retain(t: Tx, task: ResignTask, parsed: ParsedPackage, requestedBy: string | null): void {
    const now = this.#now();
    const { packageId, original, repo, key } = task;
    if (parsed.index?.format !== 'rpm') {
      throw new LockmasterError('RESIGN_PACKAGE_MISMATCH', 'artefact sans données d index');
    }
    const { headerRange, archiveSize } = parsed.index;
    const index = { headerRange, archiveSize };
    completeResignature(t, { packageId, original, artifact: parsed, index, keyFingerprint: key.fingerprint, now });
    const details = { repo: repo.name, original, artifact: parsed.digests.sha256, key: key.fingerprint };
    this.#audit(t, 'pkg.resign', details, now);
    enterEntryChannel(t, this.#deps.newId, { packageId, repoId: repo.id, repoName: repo.name, by: requestedBy, now });
    this.#deps.logger.info({ event: 'resign.done', packageId, artifact: details.artifact });
  }

  #insertScan(t: Tx, { sha256, clamav, scanStartedAt }: ResignedArtifact): void {
    insertScanRun(t, {
      id: this.#deps.newId(),
      packageId: this.#packageId,
      scanner: 'clamav',
      scannerVersion: null,
      dbVersion: clamav.signatureVersion,
      status: clamav.kind === 'clean' ? 'pass' : 'fail',
      summary: { artifact: sha256, streams: clamav.streams },
      startedAt: scanStartedAt,
      finishedAt: this.#now(),
    });
  }

  /** Échec définitif : état `error`. Panne : le code est noté et l'erreur remonte, pour que la file rejoue. */
  #fail(error: unknown): void {
    const code = errorCodeOf(error);
    const isFinal = isPermanentResignFailure(error);
    const packageId = this.#packageId;
    tx(this.#deps.db, (t) => {
      if (pendingResignature(t, packageId) === undefined) return;
      const now = this.#now();
      const isNewCode = setResignatureError(t, packageId, code) === 1;
      // Sans plafond d'essais, une panne n'est auditée qu'à son début ; le journal, lui, a chaque essai.
      if (isNewCode || isFinal) this.#audit(t, 'pkg.resign.failed', { code, final: isFinal }, now);
      if (!isFinal) return;
      transitionPackage(t, this.#deps, { packageId, event: 'resign_failed', actor: ACTOR, now, details: { code } });
    });
    if (isFinal) {
      this.#deps.logger.error({ event: 'resign.failed', packageId, code });
      return;
    }
    this.#deps.logger.warn({ event: 'resign.waiting', packageId, code });
    throw error;
  }

  #audit(t: Tx, action: string, details: Record<string, unknown>, at: number): void {
    this.#deps.recorder.record(t, { at, actor: ACTOR, ip: null, action, target: this.#packageId, details });
  }

  #keepTrack(sha256: string): void {
    this.#deps.claims.claim(sha256);
    this.#written = sha256;
    tx(this.#deps.db, (t) => setResignatureCandidate(t, this.#packageId, sha256));
  }

  async #releaseWritten(): Promise<void> {
    if (this.#written === undefined) return;
    const isLastClaim = this.#deps.claims.release(this.#written);
    if (isLastClaim) await this.#discardCandidate(this.#written);
  }

  /** Supprime le blob d'un essai qui n'a pas abouti ; jamais un contenu enregistré. */
  async #discardCandidate(sha256: string | null): Promise<void> {
    if (sha256 === null) return;
    const { db, blobs } = this.#deps;
    if (!artifactExists(db, sha256)) await blobs.remove(sha256);
    tx(db, (t) => setResignatureCandidate(t, this.#packageId, null));
  }
}

export async function resignPackage(deps: ResignDeps, packageId: string, signal?: AbortSignal): Promise<void> {
  await new PackageResign(deps, packageId, signal).run();
}

export function resignJobHandler(deps: ResignDeps): JobHandler {
  return async (job, signal) => {
    const payload = payloadSchema.safeParse(job.payload);
    if (!payload.success) {
      // Sans plafond d'essais, une demande illisible serait rejouée à jamais.
      deps.logger.error({ event: 'resign.invalid_job', jobId: job.id });
      return;
    }
    await resignPackage(deps, payload.data.packageId, signal);
  };
}
