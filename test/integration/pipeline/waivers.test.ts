import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listActiveWaivers } from '#db/repos/waivers.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import {
  createWaiver,
  listWaiverViews,
  MAX_WAIVER_LIFETIME_MS,
  revokeWaiverById,
  waiverRepository,
} from '#pipeline/waivers.js';
import type { WaiverRequest } from '#pipeline/waivers.types.js';
import { FakeRandom } from '#test/fakes/random.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Exceptions sur une vulnérabilité (docs/04 §4) : expiration obligatoire et au plus un an, identifiant
// ASCII, justification, révocation datée ; chaque création et révocation auditée dans sa transaction.

const NOW = 1_767_000_000_000;
const DAY = 24 * 3600 * 1000;
const AUTHOR = { accountId: '01KDH0000000000000000000SE', actor: 'token:01KDH0000000000000000000T3', ip: null };
let signer: TestSigner;
let fx: PublishFixture;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  newId = createIdGenerator({ now: () => new Date(NOW) }, new FakeRandom('waivers'));
  createLocalAccount(fx.db, {
    id: AUTHOR.accountId,
    username: 'secu',
    passwordHash: 'scrypt$x' as PasswordHash,
    now: NOW,
  });
});
afterEach(() => fx.close());

let newId = createIdGenerator({ now: () => new Date(NOW) }, new FakeRandom('waivers'));
const deps = () => ({ recorder: new SqliteAuditLog(fx.db), newId });

function request(patch: Partial<WaiverRequest> = {}): WaiverRequest {
  return {
    vulnId: 'CVE-2024-0001',
    packageName: 'acme-app',
    repoName: fx.repoName,
    reason: 'correctif amont sans effet sur notre usage',
    expiresAt: NOW + 30 * DAY,
    ...patch,
  };
}

function create(patch: Partial<WaiverRequest> = {}, now = NOW) {
  return tx(fx.db, (t) => createWaiver(t, deps(), request(patch), AUTHOR, now));
}

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

function auditActions(): unknown[] {
  return fx.db.prepare("SELECT action, target FROM audit_event WHERE action LIKE 'waiver.%' ORDER BY seq").all();
}

describe('création', () => {
  it('enregistre l exception et l audite dans la même transaction', () => {
    const waiver = create();
    expect(listActiveWaivers(fx.db, NOW).map((active) => active.id)).toEqual([waiver.id]);
    expect(auditActions()).toEqual([{ action: 'waiver.create', target: waiver.id }]);
    expect(waiverRepository(fx.db, waiver.id)).toBe(fx.repoName);
  });

  it.each([
    ['sans expiration', { expiresAt: Number.NaN }],
    ['expirée', { expiresAt: NOW }],
    ['au-delà d un an', { expiresAt: NOW + MAX_WAIVER_LIFETIME_MS + 1 }],
    ['identifiant en minuscules', { vulnId: 'cve-2024-0001' }],
    ['identifiant non ASCII', { vulnId: 'CVE-2024-0\u0661' }],
    ['identifiant avec espace', { vulnId: 'CVE-2024 0001' }],
    ['justification trop courte', { reason: 'trop court' }],
    ['nom de paquet invalide', { packageName: '../acme' }],
  ])('refuse une exception %s (WAIVER_INVALID), sans rien écrire', (_label, patch) => {
    expect(codeOf(() => create(patch))).toBe('WAIVER_INVALID');
    expect(listActiveWaivers(fx.db, NOW)).toEqual([]);
    expect(auditActions()).toEqual([]);
  });

  it('accepte une expiration d un an exactement, un GHSA et une exception globale', () => {
    expect(create({ expiresAt: NOW + MAX_WAIVER_LIFETIME_MS }).expiresAt).toBe(NOW + MAX_WAIVER_LIFETIME_MS);
    const global = create({ vulnId: 'GHSA-abcd-efgh-ijkl', repoName: null, packageName: null });
    expect(waiverRepository(fx.db, global.id)).toBeNull();
  });

  it('refuse un dépôt inconnu', () => {
    expect(codeOf(() => create({ repoName: 'inconnu' }))).toBe('REPO_NOT_FOUND');
  });
});

describe('expiration et révocation', () => {
  it('une exception expirée ou révoquée n est plus active', () => {
    const expiring = create({ expiresAt: NOW + DAY });
    const revoked = create({ vulnId: 'CVE-2024-0002' });
    tx(fx.db, (t) => revokeWaiverById(t, deps(), revoked.id, AUTHOR, NOW + 1));
    expect(listActiveWaivers(fx.db, NOW + 2).map((active) => active.id)).toEqual([expiring.id]);
    expect(listActiveWaivers(fx.db, NOW + DAY)).toEqual([]);
    const views = listWaiverViews(fx.db, NOW + 2, () => true);
    expect(views.map(({ id, active }) => ({ id, active }))).toEqual(
      expect.arrayContaining([
        { id: expiring.id, active: true },
        { id: revoked.id, active: false },
      ]),
    );
  });

  it('la révocation est auditée, et refusée une seconde fois ou sur une exception inconnue', () => {
    const waiver = create();
    tx(fx.db, (t) => revokeWaiverById(t, deps(), waiver.id, AUTHOR, NOW + 1));
    expect(auditActions()).toEqual([
      { action: 'waiver.create', target: waiver.id },
      { action: 'waiver.revoke', target: waiver.id },
    ]);
    expect(codeOf(() => tx(fx.db, (t) => revokeWaiverById(t, deps(), waiver.id, AUTHOR, NOW + 2)))).toBe(
      'WAIVER_ALREADY_REVOKED',
    );
    expect(codeOf(() => tx(fx.db, (t) => revokeWaiverById(t, deps(), 'inconnu', AUTHOR, NOW)))).toBe(
      'WAIVER_NOT_FOUND',
    );
  });

  it('la liste ne montre que les exceptions visibles par l appelant', () => {
    create();
    create({ vulnId: 'CVE-2024-0003', repoName: null, packageName: null });
    expect(listWaiverViews(fx.db, NOW, (repo) => repo === null).map((view) => view.repo)).toEqual([null]);
    expect(listWaiverViews(fx.db, NOW, (repo) => repo === fx.repoName).map((view) => view.repo)).toEqual([fx.repoName]);
  });
});
