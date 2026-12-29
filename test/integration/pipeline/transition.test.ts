import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findPackageById } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { transitionPackage } from '#pipeline/transition.js';
import type { TransitionInput } from '#pipeline/transition.types.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Transition d'état en base (docs/04 §1) : l'état courant est relu dans la transaction, la table pure
// décide, la mise à jour est conditionnelle et l'entrée d'audit est écrite dans la même transaction
// (invariant 9). Une transition interdite ne change rien et n'écrit aucune entrée.

const NOW = 1_767_000_000_000;
let signer: TestSigner;
let fx: PublishFixture;
const UPLOADER = uploader('compte-ci', 'token:01KDH0000000000000000000T1');

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, {
    id: UPLOADER.userId,
    username: 'ci',
    passwordHash: 'scrypt$x' as PasswordHash,
    now: NOW,
  });
});
afterEach(() => fx.close());

async function receivedPackage(): Promise<string> {
  const bytes = buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Version: '1.0' } });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

function transition(input: Omit<TransitionInput, 'actor' | 'now'>): string {
  const recorder = new SqliteAuditLog(fx.db);
  return tx(fx.db, (t) => transitionPackage(t, recorder, { actor: 'system', now: NOW, ...input }));
}

function stateEvents(): Array<{ target: string; details: string }> {
  return fx.db
    .prepare("SELECT target, details FROM audit_event WHERE action = 'pkg.state' ORDER BY seq")
    .all() as Array<{ target: string; details: string }>;
}

async function codeOf(action: () => unknown): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

describe('transitionPackage', () => {
  it('applique une transition permise et l audite dans la même transaction', async () => {
    const id = await receivedPackage();
    expect(transition({ packageId: id, event: 'start_validation' })).toBe('validating');
    expect(findPackageById(fx.db, id)?.state).toBe('validating');
    const events = stateEvents();
    expect(events).toHaveLength(1);
    expect(events[0]?.target).toBe(id);
    expect(JSON.parse(events[0]?.details ?? '{}')).toMatchObject({
      from: 'received',
      to: 'validating',
      event: 'start_validation',
    });
  });

  it('refuse une transition interdite sans rien changer ni auditer', async () => {
    const id = await receivedPackage();
    expect(await codeOf(() => transition({ packageId: id, event: 'policy_allow' }))).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('received');
    expect(stateEvents()).toEqual([]);
  });

  it('refuse un paquet inconnu', async () => {
    expect(await codeOf(() => transition({ packageId: 'inconnu', event: 'start_validation' }))).toBe('PKG_NOT_FOUND');
  });

  it('une même transition ne se joue qu une fois (approbation traitable deux fois, S7)', async () => {
    const id = await receivedPackage();
    transition({ packageId: id, event: 'start_validation' });
    expect(await codeOf(() => transition({ packageId: id, event: 'start_validation' }))).toBe('PKG_STATE_CONFLICT');
  });

  it('un rejet pour malware ne se lève pas', async () => {
    const id = await receivedPackage();
    transition({ packageId: id, event: 'start_validation' });
    transition({ packageId: id, event: 'start_scanning' });
    transition({ packageId: id, event: 'malware_found' });
    const lift = () => transition({ packageId: id, event: 'lift_block', rejection: 'malware' });
    expect(await codeOf(lift)).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('rejected');
  });

  it('enregistre les détails fournis sans écraser from, to et event', async () => {
    const id = await receivedPackage();
    transition({ packageId: id, event: 'start_validation', details: { from: 'falsifié', job: 'j1' } });
    expect(JSON.parse(stateEvents()[0]?.details ?? '{}')).toMatchObject({ from: 'received', job: 'j1' });
  });
});
