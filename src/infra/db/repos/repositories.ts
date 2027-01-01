import type { InferResult, Selectable } from 'kysely';
import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import { type RepositoryDefinition, validateRepositoryDefinition } from '#domain/repository.js';
import type { KeyKind } from '#domain/signing-key.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { RepositoryTable } from '../schema.js';
import type { Tx } from '../tx.js';
import { insertSigningKey, type SigningKeyRecord } from './signing-keys.js';

// Dépôts, architectures et canaux (docs/05). Un dépôt naît avec sa clé de signature (une par dépôt,
// SEC-05) dans la même transaction que son entrée d'audit (l'appelant l'écrit avec `t`). Les canaux
// s'enchaînent dans l'ordre donné : chacun a pour `promote_from` le précédent. L'Origin est unique entre
// dépôts : elle sert à l'épinglage côté client (docs/03 §2.5, SEC-05).

export interface NewRepository extends Omit<RepositoryDefinition, 'channels'> {
  id: string;
  channels: readonly { id: string; name: string }[];
  createdAt: number;
  key: {
    id: string;
    kind: KeyKind;
    fingerprint: string;
    publicKey: string;
    createdAt: number;
    expiresAt: number | null;
  };
}

export interface RepositoryRecord extends Omit<RepositoryDefinition, 'channels'> {
  id: string;
  createdAt: number;
  /** RPM : `resign`, signature des paquets remplacée par celle du dépôt ; `preserve`, paquets publiés tels quels. */
  signMode: Selectable<RepositoryTable>['sign_mode'];
  /** Clé de signature du dépôt (partie publique) ; null seulement si la ligne a été altérée. */
  signingKey: Pick<SigningKeyRecord, 'id' | 'fingerprint' | 'publicKey' | 'state' | 'createdAt'> | null;
}

export interface ChannelRecord {
  id: string;
  repoId: string;
  name: string;
  promoteFrom: string | null;
  currentGeneration: number | null;
}

const stringList = z.array(z.string());
const parseList = (text: string): string[] => stringList.parse(JSON.parse(text));

function assertFree(t: Tx, repo: NewRepository): void {
  const taken = first(
    t,
    qb
      .selectFrom('repository')
      .select('id')
      .where((eb) => eb.or([eb('name', '=', repo.name), eb('origin_label', '=', repo.originLabel)])),
  );
  if (taken !== undefined) {
    throw new LockmasterError('REPO_EXISTS', `un dépôt porte déjà ce nom ou cette Origin (${repo.name})`);
  }
}

export function insertRepository(t: Tx, repo: NewRepository): void {
  validateRepositoryDefinition({ ...repo, channels: repo.channels.map((channel) => channel.name) });
  assertFree(t, repo);
  run(
    t,
    qb.insertInto('repository').values({
      id: repo.id,
      name: repo.name,
      format: repo.format,
      distro: repo.distro,
      codename: repo.codename,
      components: JSON.stringify(repo.components),
      sign_mode: repo.format === 'apk' ? 'preserve' : 'resign',
      signing_key_id: null,
      require_auth: repo.public ? 0 : 1,
      allowed_names: JSON.stringify(repo.allowedNames),
      origin_label: repo.originLabel,
      policy_id: null,
      created_at: repo.createdAt,
    }),
  );
  for (const arch of [...repo.archs].sort()) run(t, qb.insertInto('repo_arch').values({ repo_id: repo.id, arch }));
  let previous: string | null = null;
  for (const channel of repo.channels) {
    run(
      t,
      qb.insertInto('channel').values({
        id: channel.id,
        repo_id: repo.id,
        name: channel.name,
        promote_from: previous,
        current_generation: null,
      }),
    );
    previous = channel.id;
  }
  insertSigningKey(t, { ...repo.key, purpose: 'repo', repoId: repo.id, state: 'active' });
  run(t, qb.updateTable('repository').set({ signing_key_id: repo.key.id }).where('id', '=', repo.id));
}

const repositoryQuery = qb
  .selectFrom('repository')
  .leftJoin('signing_key', 'signing_key.id', 'repository.signing_key_id')
  .select([
    'repository.id',
    'repository.name',
    'repository.format',
    'repository.distro',
    'repository.codename',
    'repository.components',
    'repository.sign_mode',
    'repository.require_auth',
    'repository.allowed_names',
    'repository.origin_label',
    'repository.created_at',
    'signing_key.id as key_id',
    'signing_key.fingerprint as key_fingerprint',
    'signing_key.public_key as key_public',
    'signing_key.state as key_state',
    'signing_key.created_at as key_created_at',
  ]);

type RepositoryRow = InferResult<typeof repositoryQuery>[number];

function archsOf(db: Db, repoId: string): string[] {
  return all(db, qb.selectFrom('repo_arch').select('arch').where('repo_id', '=', repoId).orderBy('arch')).map(
    (row) => row.arch,
  );
}

/** Colonnes de la clé, toutes nulles si la jointure n'a rien trouvé. */
function signingKeyOf(row: RepositoryRow): RepositoryRecord['signingKey'] {
  const { key_id: id, key_fingerprint: fingerprint, key_public: publicKey, key_state: state } = row;
  const createdAt = row.key_created_at;
  if (id === null || fingerprint === null || publicKey === null || state === null || createdAt === null) return null;
  return { id, fingerprint, publicKey, state, createdAt };
}

function toRecord(db: Db, row: RepositoryRow): RepositoryRecord {
  return {
    id: row.id,
    name: row.name,
    format: row.format,
    distro: row.distro,
    codename: row.codename,
    components: parseList(row.components),
    archs: archsOf(db, row.id),
    signMode: row.sign_mode,
    originLabel: row.origin_label,
    allowedNames: parseList(row.allowed_names),
    public: row.require_auth === 0,
    createdAt: row.created_at,
    signingKey: signingKeyOf(row),
  };
}

export function findRepository(db: Db, name: string): RepositoryRecord | undefined {
  const row = first(db, repositoryQuery.where('repository.name', '=', name));
  return row === undefined ? undefined : toRecord(db, row);
}

export function findRepositoryById(db: Db, id: string): RepositoryRecord | undefined {
  const row = first(db, repositoryQuery.where('repository.id', '=', id));
  return row === undefined ? undefined : toRecord(db, row);
}

export function listRepositories(db: Db): RepositoryRecord[] {
  return all(db, repositoryQuery.orderBy('repository.name')).map((row) => toRecord(db, row));
}

/** Canaux d'un dépôt dans l'ordre de promotion (du canal d'entrée au dernier). */
export function listChannels(db: Db, repoId: string): ChannelRecord[] {
  const rows = all(
    db,
    qb
      .selectFrom('channel')
      .select(['id', 'repo_id', 'name', 'promote_from', 'current_generation'])
      .where('repo_id', '=', repoId),
  );
  const ordered: ChannelRecord[] = [];
  let previous: string | null = null;
  for (let i = 0; i < rows.length; i++) {
    const next = rows.find((row) => row.promote_from === previous && !ordered.some((c) => c.id === row.id));
    if (next === undefined) break;
    ordered.push({
      id: next.id,
      repoId: next.repo_id,
      name: next.name,
      promoteFrom: next.promote_from,
      currentGeneration: next.current_generation,
    });
    previous = next.id;
  }
  // Canaux hors de la chaîne (ligne altérée) : à la suite, par nom, plutôt qu'ignorés.
  const rest = rows.filter((row) => !ordered.some((c) => c.id === row.id)).sort((a, b) => a.name.localeCompare(b.name));
  return [
    ...ordered,
    ...rest.map((row) => ({
      id: row.id,
      repoId: row.repo_id,
      name: row.name,
      promoteFrom: row.promote_from,
      currentGeneration: row.current_generation,
    })),
  ];
}
