import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import {
  findRepository,
  insertRepository,
  listChannels,
  listRepositories,
  type NewRepository,
} from '#db/repos/repositories.js';
import { insertSigningKey } from '#db/repos/signing-keys.js';
import { tx } from '#db/tx.js';

// Dépôts, architectures et canaux (docs/05) : créés ensemble, avec la clé du dépôt (SEC-05), dans une
// seule transaction. Les canaux s'enchaînent dans l'ordre de promotion.

const NOW = 1_800_000_000_000;
let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
});
afterEach(() => db.close());

const repo = (overrides: Partial<NewRepository> = {}): NewRepository => ({
  id: '01JREPO0000000000000000001',
  name: 'debian-bookworm',
  format: 'deb',
  distro: 'debian-12',
  codename: 'bookworm',
  components: ['main'],
  archs: ['arm64', 'amd64'],
  channels: [
    { id: '01JCHAN0000000000000000001', name: 'testing' },
    { id: '01JCHAN0000000000000000002', name: 'stable' },
  ],
  originLabel: 'lockmaster-debian-bookworm',
  allowedNames: ['acme-*'],
  public: true,
  createdAt: NOW,
  key: {
    id: '01JKEY00000000000000000001',
    kind: 'openpgp',
    fingerprint: 'b'.repeat(40),
    publicKey: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n-----END PGP PUBLIC KEY BLOCK-----\n',
    createdAt: NOW,
    expiresAt: null,
  },
  ...overrides,
});

describe('dépôts', () => {
  it('crée dépôt, architectures, canaux chaînés et clé active liée', () => {
    tx(db, (t) => insertRepository(t, repo()));
    const found = findRepository(db, 'debian-bookworm');
    expect(found).toMatchObject({
      id: '01JREPO0000000000000000001',
      format: 'deb',
      codename: 'bookworm',
      components: ['main'],
      archs: ['amd64', 'arm64'],
      allowedNames: ['acme-*'],
      public: true,
      signingKey: {
        id: '01JKEY00000000000000000001',
        fingerprint: 'b'.repeat(40),
        state: 'active',
        createdAt: NOW,
      },
    });
    const channels = listChannels(db, '01JREPO0000000000000000001');
    expect(channels.map((c) => [c.name, c.promoteFrom])).toEqual([
      ['testing', null],
      ['stable', '01JCHAN0000000000000000001'],
    ]);
  });

  it('rend undefined pour un dépôt inconnu et liste par nom', () => {
    expect(findRepository(db, 'absent')).toBeUndefined();
    tx(db, (t) => insertRepository(t, repo()));
    tx(db, (t) =>
      insertRepository(
        t,
        repo({
          id: '01JREPO0000000000000000002',
          name: 'alpha',
          channels: [{ id: '01JCHAN0000000000000000003', name: 'stable' }],
          originLabel: 'lockmaster-alpha',
          key: { ...repo().key, id: '01JKEY00000000000000000002', fingerprint: 'c'.repeat(40) },
        }),
      ),
    );
    expect(listRepositories(db).map((r) => r.name)).toEqual(['alpha', 'debian-bookworm']);
  });

  it('refuse un nom déjà pris (REPO_EXISTS) sans rien laisser', () => {
    tx(db, (t) => insertRepository(t, repo()));
    const again = repo({ id: '01JREPO0000000000000000009', key: { ...repo().key, id: '01JKEY0000000000000000009' } });
    expect(() => tx(db, (t) => insertRepository(t, again))).toThrow(expect.objectContaining({ code: 'REPO_EXISTS' }));
    expect(listRepositories(db)).toHaveLength(1);
  });

  it('refuse une Origin déjà utilisée par un autre dépôt (épinglage client, SEC-05)', () => {
    tx(db, (t) => insertRepository(t, repo()));
    const other = repo({
      id: '01JREPO0000000000000000002',
      name: 'other',
      channels: [{ id: '01JCHAN0000000000000000003', name: 'stable' }],
      key: { ...repo().key, id: '01JKEY00000000000000000002', fingerprint: 'c'.repeat(40) },
    });
    expect(() => tx(db, (t) => insertRepository(t, other))).toThrow(expect.objectContaining({ code: 'REPO_EXISTS' }));
  });

  it('refuse une définition invalide avant toute écriture', () => {
    expect(() => tx(db, (t) => insertRepository(t, repo({ name: 'a..b' })))).toThrow(
      expect.objectContaining({ code: 'REPO_INVALID' }),
    );
  });

  it("une clé d'un autre dépôt ne peut pas être liée (empreinte unique)", () => {
    tx(db, (t) =>
      insertSigningKey(t, {
        id: '01JKEYAUDIT000000000000001',
        kind: 'openpgp',
        purpose: 'audit',
        repoId: null,
        fingerprint: 'b'.repeat(40),
        publicKey: 'x',
        state: 'active',
        createdAt: NOW,
        expiresAt: null,
      }),
    );
    expect(() => tx(db, (t) => insertRepository(t, repo()))).toThrow(
      expect.objectContaining({ code: 'DB_SIGNING_KEY_CONFLICT' }),
    );
    expect(listRepositories(db)).toHaveLength(0);
  });
});
