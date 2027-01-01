import type { Selectable } from 'kysely';
import { LockmasterError } from '#domain/errors.js';
import { KEY_FINGERPRINT, KEY_ID, type KeyKind, type KeyPurpose, type KeyState } from '#domain/signing-key.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { SigningKeyTable } from '../schema.js';
import type { Tx } from '../tx.js';

// Partie publique des clés de signature (docs/05 signing_key). Aucune clé privée ici : elles n'existent
// que dans le signataire (ADR-0009, invariant 6). L'ajout exige un `Tx` : il s'audite dans la même
// transaction (invariant 9). Une seule clé d'audit active (index de 0002_audit_chain) ; les clés d'audit
// retirées restent lisibles pour vérifier les anciens points de contrôle.

export interface SigningKeyRecord {
  id: string;
  kind: KeyKind;
  purpose: KeyPurpose;
  /** Dépôt de la clé ; NULL pour la clé d'audit. */
  repoId: string | null;
  fingerprint: string;
  publicKey: string;
  state: KeyState;
  createdAt: number;
  expiresAt: number | null;
}

export type NewSigningKey = SigningKeyRecord;

const MAX_PUBLIC_KEY_LENGTH = 64 * 1024;

const invalid = (reason: string) => new LockmasterError('DB_SIGNING_KEY_INVALID', `clé de signature : ${reason}`);

function validate(key: NewSigningKey): void {
  if (!KEY_ID.test(key.id)) throw invalid('identifiant invalide');
  if (!KEY_FINGERPRINT.test(key.fingerprint)) throw invalid('empreinte invalide');
  if (key.publicKey.length === 0 || key.publicKey.length > MAX_PUBLIC_KEY_LENGTH) throw invalid('clé publique');
  if (!Number.isSafeInteger(key.createdAt) || key.createdAt < 0) throw invalid('horodatage invalide');
  if (key.expiresAt !== null && (!Number.isSafeInteger(key.expiresAt) || key.expiresAt <= key.createdAt)) {
    throw invalid('expiration invalide');
  }
  const coherent = key.purpose === 'audit' ? key.kind === 'openpgp' && key.repoId === null : key.repoId !== null;
  if (!coherent) throw invalid("une clé d'audit est OpenPGP et sans dépôt ; une clé de dépôt a son dépôt");
}

function isConstraint(error: unknown): boolean {
  const code = (error as { code?: unknown }).code;
  return code === 'SQLITE_CONSTRAINT_UNIQUE' || code === 'SQLITE_CONSTRAINT_PRIMARYKEY';
}

export function insertSigningKey(t: Tx, key: NewSigningKey): void {
  validate(key);
  try {
    run(
      t,
      qb.insertInto('signing_key').values({
        id: key.id,
        kind: key.kind,
        purpose: key.purpose,
        repo_id: key.repoId,
        fingerprint: key.fingerprint,
        public_key: key.publicKey,
        state: key.state,
        created_at: key.createdAt,
        expires_at: key.expiresAt,
      }),
    );
  } catch (error) {
    if (isConstraint(error)) {
      throw new LockmasterError(
        'DB_SIGNING_KEY_CONFLICT',
        "clé déjà présente (identifiant, empreinte) ou seconde clé d'audit active",
        { cause: error },
      );
    }
    throw error;
  }
}

const toRecord = (row: Selectable<SigningKeyTable>): SigningKeyRecord => ({
  id: row.id,
  kind: row.kind,
  purpose: row.purpose,
  repoId: row.repo_id,
  fingerprint: row.fingerprint,
  publicKey: row.public_key,
  state: row.state,
  createdAt: row.created_at,
  expiresAt: row.expires_at,
});

/** Clé active désignée par un dépôt ; null s'il n'en a pas. Son échéance reste à comparer à l'horloge. */
export function activeRepositoryKey(db: Db | Tx, repoId: string): SigningKeyRecord | null {
  const row = first(
    db,
    qb
      .selectFrom('repository')
      .innerJoin('signing_key', 'signing_key.id', 'repository.signing_key_id')
      .selectAll('signing_key')
      .where('repository.id', '=', repoId)
      .where('signing_key.state', '=', 'active'),
  );
  return row === undefined ? null : toRecord(row);
}

const auditKeys = qb.selectFrom('signing_key').selectAll().where('purpose', '=', 'audit');

/** Clé d'audit qui signe les nouveaux points de contrôle ; null avant `lockmaster init`. */
export function activeAuditKey(db: Db): SigningKeyRecord | null {
  const row = first(db, auditKeys.where('state', '=', 'active'));
  return row === undefined ? null : toRecord(row);
}

/** Toutes les clés d'audit, retirées comprises, de la plus ancienne à la plus récente. */
export function auditPublicKeys(db: Db): SigningKeyRecord[] {
  return all(db, auditKeys.orderBy('created_at').orderBy('id')).map(toRecord);
}
