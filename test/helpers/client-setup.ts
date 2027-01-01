import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import type { RepositoryDefinition } from '#domain/repository.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { createRepository } from '#repos/create.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import type { TestSigner } from '#test/helpers/test-signer.js';

// Dépôts réels (clé générée par le signataire de test) pour les tests de la configuration client.

const now = () => new Date();
const logger = testDeps().logger;

/** Dépôt public valide de chaque format ; canaux dans l'ordre testing, stable. */
export function repositoryOf(format: RepoFormat, patch: Partial<RepositoryDefinition> = {}): RepositoryDefinition {
  const byFormat = {
    deb: { name: 'debian-12.5', distro: 'debian-12', codename: 'bookworm', archs: ['amd64', 'arm64'] },
    rpm: { name: 'rocky-9', distro: 'rocky-9', codename: null, archs: ['x86_64'] },
    apk: { name: 'alpine-3.20', distro: 'alpine-3.20', codename: null, archs: ['x86_64'] },
  }[format];
  const name = patch.name ?? byFormat.name;
  return {
    ...byFormat,
    format,
    components: ['main'],
    channels: ['testing', 'stable'],
    originLabel: `lockmaster-${name}`,
    allowedNames: ['acme-*', 'libacme1'],
    public: true,
    ...patch,
  };
}

export function emptyDatabase(): Db {
  const db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
  return db;
}

export async function addRepository(db: Db, signer: TestSigner, definition: RepositoryDefinition) {
  return createRepository(
    {
      signer: signer.client,
      recorder: new SqliteAuditLog(db),
      transaction: (fn) => tx(db, fn),
      clock: { now },
      newId: createIdGenerator({ now }, new FakeRandom(`client-setup-${definition.name}`)),
      actor: 'cli:test',
      logger,
    },
    definition,
  );
}
