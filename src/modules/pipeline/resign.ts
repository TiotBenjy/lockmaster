import { z } from 'zod';
import { artifactExists, artifactSize, findPackageById, findPackageDescription } from '#db/repos/packages.js';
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
import type { JobHandler } from '#jobs/types.js';
import { enterEntryChannel } from './admission.js';
import { overrunReview } from './channel-budget.js';
import { prepareIndexCosts } from './index-cost-job.js';
import type { RepositoryKey, ResignDeps, ResignedArtifact, ResignTask } from './resign.types.js';
import { buildResignedArtifact, requireUnexpiredKey } from './resign-artifact.js';
import { countFailures, isFinalResignFailure, resignErrorCode } from './resign-failures.js';
import { canTransition } from './state.js';
import { transitionPackage } from './transition.js';

// Job `package.resign` (docs/04 §2.5, SEC-25) : re-signe un RPM approuvé, puis le fait entrer dans son canal. Jusqu'à
// la transaction finale, le paquet est `approved` mais hors de tout canal : ni publié, ni envoyé.
//
// Une panne (signataire, antivirus, disque) laisse le paquet en attente, avec son code, et la file rejoue le job sans
// plafond. Un échec que rejouer ne changerait pas mène à `error`, un malware à un rejet définitif : le job s'achève.
// Une aggravation constatée par la ré-analyse depuis l'approbation mène en revue : pour un paquet déjà publié, la
// conduite `notify` se contente de prévenir, mais celui-ci n'a encore jamais été servi.

const ACTOR = 'system';
const payloadSchema = z.strictObject({ packageId: z.string().min(1).max(64) });

/** Explication d'un échec : seulement celles écrites par ce job, qui ne citent rien du paquet. */
function reasonOf(error: unknown): { reason?: string } {
  const isOwnError = error instanceof LockmasterError && error.code.startsWith('RESIGN_');
  return isOwnError ? { reason: error.message } : {};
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
      if (!(await this.#canEnter(task))) return;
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
    const approved = findPackageDescription(db, pkg.id);
    if (repo === undefined || originalSize === undefined || approved === undefined) {
      throw new LockmasterError('BLOB_NOT_FOUND', 'dépôt ou contenu d origine non enregistré');
    }
    const key = activeKey(db, pkg.repoId);
    requireUnexpiredKey(key, this.#deps.clock.now());
    return { packageId: pkg.id, approved, original: resignature.original, originalSize, repo, key };
  }

  /**
   * Premier contrôle du budget, avant de faire signer : rejoué sans plafond, un canal plein ou un coût inconnu
   * demanderait sinon une signature à chaque essai. La transaction finale le refait, car le canal a pu se remplir.
   */
  async #canEnter({ repo }: ResignTask): Promise<boolean> {
    await prepareIndexCosts(this.#deps, repo, this.#signal);
    return tx(this.#deps.db, (t) => {
      // Le paquet a pu être retiré pendant le calcul des coûts.
      if (pendingResignature(t, this.#packageId) === undefined) return false;
      return !this.#sendBackIfFull(t, repo.id);
    });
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

  /**
   * Budget du canal, déjà contrôlé à l'approbation : il a pu se remplir depuis. Seuls les paquets entrés comptent ici,
   * sinon deux paquets en attente pourraient se renvoyer en revue l'un l'autre. Vrai si le paquet part en revue.
   */
  #sendBackIfFull(t: Tx, repoId: string): boolean {
    const packageId = this.#packageId;
    const decision = overrunReview(t, { packageId, repoId }, 'listed');
    if (decision === null) return false;
    const details = { resign: 'channel_full' };
    const now = this.#now();
    transitionPackage(t, this.#deps, { packageId, event: 'rematch_retire', actor: ACTOR, now, decision, details });
    this.#deps.logger.warn({ event: 'resign.channel_full', packageId });
    return true;
  }

  #conclude(task: ResignTask, artifact: ResignedArtifact): void {
    const isPublished = tx(this.#deps.db, (t) => {
      const { clamav, index } = artifact;
      if (clamav.kind === 'malware' || index === undefined) {
        this.#rejectMalware(t, artifact);
        return false;
      }
      const pending = pendingResignature(t, this.#packageId);
      if (pending === undefined) return false;
      this.#insertScan(t, artifact);
      if (this.#sendBackToReview(t)) return false;
      // La clé a pu changer depuis le début du job : une signature de l'ancienne ferait échouer la publication.
      if (activeKey(t, task.repo.id).fingerprint !== task.key.fingerprint) {
        throw new LockmasterError('RESIGN_KEY_CHANGED', 'clé du dépôt remplacée pendant la re-signature');
      }
      if (this.#sendBackIfFull(t, task.repo.id)) return false;
      this.#retain(t, task, { blob: artifact.blob, index }, pending.resignature.requestedBy);
      return true;
    });
    if (isPublished) this.#deps.notifyJobs();
  }

  /**
   * Gardé et journalisé même si le paquet a quitté `approved` pendant le job (retrait, suppression) : un paquet en
   * revue est alors rejeté lui aussi, sans qu'une décision humaine puisse le lever.
   */
  #rejectMalware(t: Tx, artifact: ResignedArtifact): void {
    const packageId = this.#packageId;
    const pkg = findPackageById(t, packageId);
    if (pkg === undefined) return;
    this.#insertScan(t, artifact);
    const { state } = pkg;
    this.#deps.logger.error({ event: 'resign.malware', packageId, state, artifact: artifact.blob.sha256 });
    const now = this.#now();
    const details = { artifact: artifact.blob.sha256 };
    if (!canTransition(state, 'malware_found')) {
      // Déjà rejeté ou supprimé : aucun changement d'état ne porterait l'audit.
      this.#audit(t, 'pkg.resign.malware', { ...details, state }, now);
      return;
    }
    transitionPackage(t, this.#deps, { packageId, event: 'malware_found', actor: ACTOR, now, details });
  }

  #retain(
    t: Tx,
    task: ResignTask,
    { blob, index }: Required<Pick<ResignedArtifact, 'blob' | 'index'>>,
    requestedBy: string | null,
  ): void {
    const now = this.#now();
    const { packageId, original, repo, key } = task;
    const artifact = { size: blob.size, digests: blob };
    completeResignature(t, { packageId, original, artifact, index, keyFingerprint: key.fingerprint, now });
    const details = { repo: repo.name, original, artifact: blob.sha256, key: key.fingerprint };
    this.#audit(t, 'pkg.resign', details, now);
    enterEntryChannel(t, this.#deps.newId, { packageId, repoId: repo.id, repoName: repo.name, by: requestedBy, now });
    this.#deps.logger.info({ event: 'resign.done', packageId, artifact: details.artifact });
  }

  #insertScan(t: Tx, { blob, clamav, scanStartedAt }: ResignedArtifact): void {
    insertScanRun(t, {
      id: this.#deps.newId(),
      packageId: this.#packageId,
      scanner: 'clamav',
      scannerVersion: null,
      dbVersion: clamav.signatureVersion,
      status: clamav.kind === 'clean' ? 'pass' : 'fail',
      summary: { artifact: blob.sha256, streams: clamav.streams },
      startedAt: scanStartedAt,
      finishedAt: this.#now(),
    });
  }

  /** Échec définitif : état `error`. Panne : le code est noté et l'erreur remonte, pour que la file rejoue. */
  #fail(error: unknown): void {
    const packageId = this.#packageId;
    const cause = { code: resignErrorCode(error), ...reasonOf(error) };
    const isFinal = tx(this.#deps.db, (t) => this.#recordFailure(t, error, cause));
    if (isFinal) {
      this.#deps.logger.error({ event: 'resign.failed', packageId, ...cause });
      return;
    }
    this.#deps.logger.warn({ event: 'resign.waiting', packageId, ...cause });
    throw error;
  }

  /** Rend vrai si l'échec est définitif. Un paquet qui n'attend plus (retiré entre-temps) n'est pas jugé. */
  #recordFailure(t: Tx, error: unknown, cause: { code: string; reason?: string }): boolean {
    const packageId = this.#packageId;
    const pending = pendingResignature(t, packageId);
    if (pending === undefined) return false;
    const now = this.#now();
    const failures = countFailures(pending.resignature, cause.code);
    setResignatureError(t, packageId, cause.code, failures);
    const isFinal = isFinalResignFailure(error, failures);
    const isNewCode = pending.resignature.lastError !== cause.code;
    // Sans plafond d'essais, une panne n'est auditée qu'à son début ; le journal, lui, a chaque essai.
    if (isNewCode || isFinal) this.#audit(t, 'pkg.resign.failed', { ...cause, final: isFinal }, now);
    if (!isFinal) return false;
    const details = { code: cause.code };
    transitionPackage(t, this.#deps, { packageId, event: 'resign_failed', actor: ACTOR, now, details });
    return true;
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
