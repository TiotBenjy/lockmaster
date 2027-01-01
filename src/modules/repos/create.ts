import type { AuditRecorder } from '#audit/types.js';
import { apkKeyFingerprint } from '#crypto/apk-rsa.js';
import { isOpenPgpKeyReadableByRpm, readOpenPgpPublicKey } from '#crypto/openpgp.js';
import { findRepository, insertRepository, type NewRepository } from '#db/repos/repositories.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import { type RepositoryDefinition, validateRepositoryDefinition } from '#domain/repository.js';
import type { PublicSigningKey } from '#domain/signer-protocol.js';
import type { KeyIdentity, KeyKind } from '#domain/signing-key.js';
import type { Logger } from '#log';
import type { SignerClient } from '#signer-client/client.js';

// Création d'un dépôt (M3, `lockmaster repo create`) : la clé du dépôt est générée par le signataire
// (ADR-0009), une par dépôt (SEC-05), avec l'identité qui borne ce qu'elle peut signer (nom, format,
// Origin, motifs de noms). Son certificat de révocation est rendu une seule fois (SEC-06) : ni stocké,
// ni journalisé, ni audité ; l'appelant l'affiche.
// Idempotence après une interruption (clé générée, transaction non écrite) : la clé non retirée du
// signataire pour ce dépôt est adoptée si son identité est exactement celle demandée, sinon refus
// (REPO_KEY_IDENTITY) ; son certificat est alors perdu et le résultat le dit. La partie publique est
// vérifiée (empreinte recalculée) avant d'être gardée. Dépôt, canaux, clé publique et entrée d'audit
// `repo.create` sont écrits dans une seule transaction (invariant 9).

export interface CreateRepositoryDeps {
  signer: Pick<SignerClient, 'listKeys' | 'generateKey'>;
  recorder: AuditRecorder;
  transaction: <T>(fn: (t: Tx) => T) => T;
  clock: Clock;
  newId: IdGenerator;
  /** Acteur de l'audit : `cli:<utilisateur système>`. */
  actor: string;
  logger: Logger;
}

export interface CreateRepositoryInput extends RepositoryDefinition {
  /** OpenPGP : RSA 4096 par défaut (docs/02 §3.3), Ed25519 en option pour APT. */
  keyAlgorithm?: 'rsa4096' | 'ed25519';
}

export interface CreatedRepository {
  id: string;
  name: string;
  keyId: string;
  fingerprint: string;
  publicKey: string;
  keyOutcome: 'generated' | 'adopted';
  /** Rendu seulement à la génération (SEC-06). */
  revocationCertificate?: string;
}

const invalidKey = (reason: string) =>
  new LockmasterError('REPO_KEY_INVALID', `clé du dépôt rendue par le signataire : ${reason}`);

const keyKindOf = (format: RepositoryDefinition['format']): KeyKind => (format === 'apk' ? 'apk-rsa' : 'openpgp');

function identityOf(input: RepositoryDefinition): KeyIdentity & { allowedNames: string[] } {
  return {
    repoName: input.name,
    repoFormat: input.format,
    originLabel: input.originLabel,
    allowedNames: [...input.allowedNames],
  };
}

function sameIdentity(a: KeyIdentity | null, b: KeyIdentity): boolean {
  return (
    a !== null &&
    a.repoName === b.repoName &&
    a.repoFormat === b.repoFormat &&
    a.originLabel === b.originLabel &&
    JSON.stringify([...a.allowedNames].sort()) === JSON.stringify([...b.allowedNames].sort())
  );
}

async function remoteKey(deps: CreateRepositoryDeps, input: RepositoryDefinition): Promise<PublicSigningKey | null> {
  const kind = keyKindOf(input.format);
  const keys = (await deps.signer.listKeys()).filter(
    (key) =>
      key.purpose === 'repo' && key.kind === kind && key.state !== 'retired' && key.identity?.repoName === input.name,
  );
  const [only, ...others] = keys;
  if (only === undefined) return null;
  if (others.length > 0 || only.state !== 'active') {
    throw new LockmasterError('REPO_KEY_STATE', 'le signataire a une rotation en cours pour ce dépôt');
  }
  if (!sameIdentity(only.identity, identityOf(input))) {
    throw new LockmasterError(
      'REPO_KEY_IDENTITY',
      "le signataire a déjà une clé pour ce dépôt avec une autre identité : la retirer ou reprendre l'identité",
    );
  }
  return only;
}

/** Une clé créée avant la correction de la liaison (docs/03 §5) est refusée par `rpm --import` sur Rocky 9. */
async function requireRpmImportable(publicKey: string): Promise<void> {
  if (await isOpenPgpKeyReadableByRpm(publicKey)) return;
  throw new LockmasterError(
    'REPO_KEY_UNIMPORTABLE',
    "la clé du signataire pour ce dépôt ne peut pas être importée par rpm 4.16 (Rocky 9) : la remplacer par rotation, retirer l'ancienne, puis relancer la création",
  );
}

/** Partie publique vérifiée : empreinte recalculée, usage et identité attendus. */
async function verified(key: PublicSigningKey, input: RepositoryDefinition): Promise<NewRepository['key']> {
  if (key.purpose !== 'repo' || key.kind !== keyKindOf(input.format) || key.state !== 'active') {
    throw invalidKey('usage, type ou état inattendus');
  }
  if (!sameIdentity(key.identity, identityOf(input))) throw invalidKey('identité différente de celle demandée');
  if (key.kind === 'apk-rsa') {
    let fingerprint: string;
    try {
      fingerprint = apkKeyFingerprint(key.publicKey);
    } catch {
      throw invalidKey('partie publique illisible');
    }
    if (fingerprint !== key.fingerprint) throw invalidKey("l'empreinte ne correspond pas à la clé publique");
    return {
      id: key.id,
      kind: key.kind,
      fingerprint,
      publicKey: key.publicKey,
      createdAt: key.createdAt,
      expiresAt: key.expiresAt,
    };
  }
  let read: Awaited<ReturnType<typeof readOpenPgpPublicKey>>;
  try {
    read = await readOpenPgpPublicKey(key.publicKey);
  } catch {
    throw invalidKey('partie publique illisible');
  }
  if (read.fingerprint !== key.fingerprint) throw invalidKey("l'empreinte ne correspond pas à la clé publique");
  if (input.format === 'rpm') await requireRpmImportable(read.armored);
  return {
    id: key.id,
    kind: key.kind,
    fingerprint: read.fingerprint,
    publicKey: read.armored,
    createdAt: read.createdAt,
    expiresAt: read.expiresAt,
  };
}

async function obtainKey(
  deps: CreateRepositoryDeps,
  input: CreateRepositoryInput,
): Promise<{ key: PublicSigningKey; revocationCertificate?: string }> {
  const existing = await remoteKey(deps, input);
  if (existing !== null) return { key: existing };
  const kind = keyKindOf(input.format);
  try {
    const generated = await deps.signer.generateKey({
      purpose: 'repo',
      kind,
      ...(kind === 'openpgp' ? { algorithm: input.keyAlgorithm ?? 'rsa4096' } : {}),
      identity: identityOf(input),
    });
    if (kind === 'openpgp' && generated.revocationCertificate === undefined) {
      throw new LockmasterError('REPO_KEY_REVOCATION_MISSING', 'certificat de révocation absent (SEC-06)');
    }
    return generated.revocationCertificate === undefined
      ? { key: generated.key }
      : { key: generated.key, revocationCertificate: generated.revocationCertificate };
  } catch (error) {
    // Clé apparue depuis list-keys (création concurrente) : l'adopter si son identité convient.
    if (!(error instanceof LockmasterError) || error.code !== 'KEY_EXISTS') throw error;
    const appeared = await remoteKey(deps, input);
    if (appeared === null) throw error;
    return { key: appeared };
  }
}

export async function createRepository(
  deps: CreateRepositoryDeps,
  input: CreateRepositoryInput,
): Promise<CreatedRepository> {
  validateRepositoryDefinition(input);
  if (deps.transaction((t) => findRepository(t, input.name)) !== undefined) {
    throw new LockmasterError('REPO_EXISTS', `le dépôt ${input.name} existe déjà`);
  }
  const obtained = await obtainKey(deps, input);
  const key = await verified(obtained.key, input);
  const outcome = obtained.revocationCertificate === undefined ? 'adopted' : 'generated';
  const id = deps.newId();
  const createdAt = deps.clock.now().getTime();
  deps.transaction((t) => {
    insertRepository(t, {
      ...input,
      id,
      channels: input.channels.map((name) => ({ id: deps.newId(), name })),
      createdAt,
      key,
    });
    deps.recorder.record(t, {
      at: createdAt,
      actor: deps.actor,
      ip: null,
      action: 'repo.create',
      target: input.name,
      details: {
        format: input.format,
        channels: [...input.channels],
        public: input.public,
        keyId: key.id,
        fingerprint: key.fingerprint,
        key: outcome,
      },
    });
  });
  deps.logger.info({ event: 'repo.created', repo: input.name, keyId: key.id, fingerprint: key.fingerprint, outcome });
  if (outcome === 'adopted') {
    deps.logger.warn({ event: 'repo.key.revocation_unavailable', repo: input.name, keyId: key.id });
  }
  return {
    id,
    name: input.name,
    keyId: key.id,
    fingerprint: key.fingerprint,
    publicKey: key.publicKey,
    keyOutcome: outcome,
    ...(obtained.revocationCertificate === undefined ? {} : { revocationCertificate: obtained.revocationCertificate }),
  };
}
