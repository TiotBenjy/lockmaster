import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import {
  activeAuditKey,
  auditPublicKeys,
  insertSigningKey,
  type NewSigningKey,
} from '../../../src/db/repos/signing-keys.js';
import { tx } from '../../../src/db/tx.js';

// Partie publique des clés de signature côté application (docs/05 signing_key) : la clé privée n'existe
// que dans le signataire (invariant 6). La clé d'audit active signe les points de contrôle ; les clés
// d'audit retirées restent lisibles pour vérifier les anciens.

const NOW = 1_800_000_000_000;
let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
});
afterEach(() => db.close());

const auditKey = (overrides: Partial<NewSigningKey> = {}): NewSigningKey => ({
  id: '01JKEYAUDIT000000000000001',
  kind: 'openpgp',
  purpose: 'audit',
  repoId: null,
  fingerprint: 'a'.repeat(40),
  publicKey: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n-----END PGP PUBLIC KEY BLOCK-----\n',
  state: 'active',
  createdAt: NOW,
  expiresAt: null,
  ...overrides,
});

const insert = (key: NewSigningKey) => tx(db, (t) => insertSigningKey(t, key));
const run = (sql: string) => db.prepare(sql).run();

function codeOf(fn: () => unknown): string {
  try {
    fn();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

describe('clés de signature (partie publique)', () => {
  it("rend la clé d'audit active, ou null s'il n'y en a pas", () => {
    expect(activeAuditKey(db)).toBeNull();
    insert(auditKey());
    expect(activeAuditKey(db)).toEqual(auditKey());
  });

  it("liste toutes les clés d'audit, retirées comprises, par ancienneté", () => {
    insert(auditKey({ id: 'K2', fingerprint: 'b'.repeat(40), state: 'active', createdAt: NOW + 1 }));
    insert(auditKey({ id: 'K1', fingerprint: 'c'.repeat(64), state: 'retired', createdAt: NOW }));
    run(
      "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'debian-12', 'deb', 'd', 'o', 0)",
    );
    insert(auditKey({ id: 'KR', purpose: 'repo', repoId: 'r', fingerprint: 'd'.repeat(40) }));
    expect(auditPublicKeys(db).map((key) => [key.id, key.state])).toEqual([
      ['K1', 'retired'],
      ['K2', 'active'],
    ]);
    expect(activeAuditKey(db)?.id).toBe('K2');
  });

  it("refuse une seconde clé d'audit active", () => {
    insert(auditKey());
    expect(codeOf(() => insert(auditKey({ id: 'K2', fingerprint: 'b'.repeat(40) })))).toBe('DB_SIGNING_KEY_CONFLICT');
    expect(auditPublicKeys(db)).toHaveLength(1);
  });

  it('refuse un identifiant ou une empreinte déjà présents', () => {
    insert(auditKey({ state: 'retired' }));
    expect(codeOf(() => insert(auditKey({ fingerprint: 'b'.repeat(40) })))).toBe('DB_SIGNING_KEY_CONFLICT');
    expect(codeOf(() => insert(auditKey({ id: 'K2' })))).toBe('DB_SIGNING_KEY_CONFLICT');
  });

  it.each([
    ['identifiant invalide', { id: '../x' }],
    ['empreinte invalide', { fingerprint: 'A'.repeat(40) }],
    ["clé d'audit liée à un dépôt", { repoId: 'r' }],
    ["clé d'audit RSA", { kind: 'apk-rsa' as const }],
    ['clé de dépôt sans dépôt', { purpose: 'repo' as const }],
    ['clé publique vide', { publicKey: '' }],
    ['horodatage invalide', { createdAt: -1 }],
  ])('refuse une clé incohérente : %s', (_label, change) => {
    expect(codeOf(() => insert(auditKey(change)))).toBe('DB_SIGNING_KEY_INVALID');
  });
});
