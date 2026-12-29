import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findPackageById } from '#db/repos/packages.js';
import { insertScanRun } from '#db/repos/scans.js';
import type { ScannerName } from '#db/repos/scans.types.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { ingestPackage } from '#pipeline/ingest.js';
import type { PipelineEvent } from '#pipeline/state.types.js';
import { transitionPackage } from '#pipeline/transition.js';
import type { DecisionInput } from '#pipeline/transition.types.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Transition d'état en base (docs/04 §1) : état et cause du rejet relus dans la transaction, décision
// insérée par la transition (4 yeux), verdict de politique subordonné aux trois analyses de la validation
// en cours, audit dans la même transaction (invariant 9). Une transition refusée n'écrit rien.

const T0 = 1_767_000_000_000;
let signer: TestSigner;
let fx: PublishFixture;
let clock = T0;
// Identifiant de jeton factice, assemblé à l'exécution : jamais de littéral `token:<identifiant>`
// qu'un détecteur de secrets prendrait pour un jeton.
const CI_TOKEN_ID = '01KDH0000000000000000000T1';
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${CI_TOKEN_ID}`);
const REVIEWER = '01KDH0000000000000000000RV';
const REASON = 'justification suffisamment longue pour le trigger';

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  clock = T0;
  fx = await createPublishFixture(signer);
  for (const [id, username] of [
    [UPLOADER.userId, 'ci'],
    [REVIEWER, 'revue'],
  ] as const) {
    createLocalAccount(fx.db, { id, username, passwordHash: 'scrypt$x' as PasswordHash, now: T0 });
  }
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

const deps = () => ({
  recorder: new SqliteAuditLog(fx.db),
  newId: createIdGenerator({ now: () => new Date(clock) }, new FakeRandom('transition')),
});

function transition(
  packageId: string,
  event: PipelineEvent,
  extra: { decision?: DecisionInput; details?: Record<string, unknown> } = {},
): string {
  clock += 1000;
  // Une décision humaine est prise par le compte authentifié lui-même ; le pipeline agit en `system`.
  const actor = extra.decision?.decidedBy || 'system';
  return tx(fx.db, (t) => transitionPackage(t, deps(), { packageId, event, actor, now: clock, ...extra }));
}

function scanned(
  packageId: string,
  scanners: readonly ScannerName[] = ['format', 'clamav', 'grype'],
  status: 'pass' | 'fail' = 'pass',
): void {
  clock += 1000;
  tx(fx.db, (t) => {
    for (const scanner of scanners) {
      insertScanRun(t, {
        id: `scan-${scanner}-${clock}`,
        packageId,
        scanner,
        scannerVersion: null,
        dbVersion: null,
        status,
        summary: {},
        startedAt: clock,
        finishedAt: clock,
      });
    }
  });
}

const policy = (verdict: DecisionInput['verdict']): { decision: DecisionInput } => ({
  decision: { verdict, ruleId: 'regle-test', reason: 'politique' },
});
const human = (verdict: DecisionInput['verdict'], decidedBy = REVIEWER, reason = REASON) => ({
  decision: { verdict, decidedBy, reason },
});

/** Paquet en état scanning, les trois analyses réussies. */
async function scannedPackage(): Promise<string> {
  const id = await receivedPackage();
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  scanned(id);
  return id;
}

function stateEvents(): Array<Record<string, unknown>> {
  const rows = fx.db.prepare("SELECT details FROM audit_event WHERE action = 'pkg.state' ORDER BY seq").all();
  return rows.map((row) => JSON.parse((row as { details: string }).details) as Record<string, unknown>);
}

function decisions(id: string): unknown[] {
  return fx.db.prepare('SELECT verdict, source, actor FROM decision WHERE package_id = ? ORDER BY created_at').all(id);
}

async function codeOf(action: () => unknown): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

describe('transitionPackage : états et audit', () => {
  it('applique une transition permise, note le début de validation et l audite', async () => {
    const id = await receivedPackage();
    expect(transition(id, 'start_validation')).toBe('validating');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'validating', validationStartedAt: clock });
    expect(stateEvents()).toEqual([
      expect.objectContaining({ from: 'received', to: 'validating', event: 'start_validation' }),
    ]);
  });

  it('refuse une transition interdite sans rien changer ni auditer', async () => {
    const id = await receivedPackage();
    expect(await codeOf(() => transition(id, 'start_scanning'))).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('received');
    expect(stateEvents()).toEqual([]);
  });

  it('refuse un paquet inconnu', async () => {
    expect(await codeOf(() => transition('inconnu', 'start_validation'))).toBe('PKG_NOT_FOUND');
  });

  it('une même transition ne se joue qu une fois (S7)', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    expect(await codeOf(() => transition(id, 'start_validation'))).toBe('PKG_STATE_CONFLICT');
  });

  it('les détails fournis ne remplacent ni from, ni to, ni event, ni la cause', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation', {
      details: { from: 'x', to: 'approved', event: 'human_allow', rejection: 'policy', job: 'j1' },
    });
    expect(stateEvents()[0]).toMatchObject({
      from: 'received',
      to: 'validating',
      event: 'start_validation',
      rejection: null,
      job: 'j1',
    });
  });
});

describe('transitionPackage : cause du rejet', () => {
  it('un rejet pour malware est enregistré comme tel et ne se lève pas', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    transition(id, 'start_scanning');
    transition(id, 'malware_found');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'malware' });
    expect(await codeOf(() => transition(id, 'lift_block', human('review')))).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('rejected');
  });

  it('un rejet de format ne se lève pas', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    transition(id, 'reject_format');
    expect(findPackageById(fx.db, id)?.rejection).toBe('format');
    expect(await codeOf(() => transition(id, 'lift_block', human('review')))).toBe('PKG_STATE_CONFLICT');
  });

  it('un blocage de politique se lève par une décision humaine, et la cause disparaît', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_block', policy('block'));
    expect(findPackageById(fx.db, id)?.rejection).toBe('policy');
    expect(transition(id, 'lift_block', human('review'))).toBe('pending_review');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'pending_review', rejection: null });
  });

  it('la cause est conservée à la suppression', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    transition(id, 'start_scanning');
    transition(id, 'malware_found');
    transition(id, 'delete');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'deleted', rejection: 'malware' });
  });
});

describe('transitionPackage : décisions et analyses', () => {
  it('approuve par la politique après les trois analyses, avec sa décision', async () => {
    const id = await scannedPackage();
    expect(transition(id, 'policy_allow', policy('allow'))).toBe('approved');
    expect(decisions(id)).toEqual([{ verdict: 'allow', source: 'policy', actor: null }]);
  });

  it.each([
    ['sans analyse antivirus', ['format', 'grype']],
    ['sans analyse CVE', ['format', 'clamav']],
    ['sans validation de format', ['clamav', 'grype']],
  ] as const)('refuse un verdict de politique %s', async (_label, scanners) => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    transition(id, 'start_scanning');
    scanned(id, scanners);
    expect(await codeOf(() => transition(id, 'policy_allow', policy('allow')))).toBe('PKG_STATE_CONFLICT');
    expect(await codeOf(() => transition(id, 'policy_review', policy('review')))).toBe('PKG_STATE_CONFLICT');
    expect(decisions(id)).toEqual([]);
  });

  it('les analyses d une tentative précédente ne comptent pas après une reprise', async () => {
    const id = await scannedPackage();
    transition(id, 'fail');
    transition(id, 'retry');
    transition(id, 'start_scanning');
    expect(await codeOf(() => transition(id, 'policy_allow', policy('allow')))).toBe('PKG_STATE_CONFLICT');
  });

  it.each([
    ['sans décision', {}],
    ['avec un verdict incohérent', policy('review')],
    ['avec une décision humaine', human('allow')],
  ] as const)('refuse un verdict de politique %s', async (_label, extra) => {
    const id = await scannedPackage();
    expect(await codeOf(() => transition(id, 'policy_allow', extra))).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('scanning');
  });

  it('refuse une décision sur un événement sans verdict', async () => {
    const id = await receivedPackage();
    transition(id, 'start_validation');
    expect(await codeOf(() => transition(id, 'start_scanning', policy('allow')))).toBe('PKG_STATE_CONFLICT');
    expect(findPackageById(fx.db, id)?.state).toBe('validating');
  });

  it('le déposant ne peut pas approuver son propre paquet (4 yeux), rien n est écrit', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    const before = stateEvents().length;
    expect(await codeOf(() => transition(id, 'human_allow', human('allow', UPLOADER.userId)))).toBe('REVIEW_FOUR_EYES');
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
    expect(stateEvents()).toHaveLength(before);
  });

  it('une décision humaine sans justification suffisante est refusée', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    expect(await codeOf(() => transition(id, 'human_allow', human('allow', REVIEWER, 'trop court')))).toBe(
      'REVIEW_REASON_REQUIRED',
    );
  });

  it('un second compte approuve après revue', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    expect(transition(id, 'human_allow', human('allow'))).toBe('approved');
    expect(decisions(id)).toEqual([
      { verdict: 'review', source: 'policy', actor: null },
      { verdict: 'allow', source: 'human', actor: REVIEWER },
    ]);
  });

  it('refuse un verdict de politique si une analyse a aussi échoué dans la tentative', async () => {
    const id = await scannedPackage();
    scanned(id, ['clamav'], 'fail');
    expect(await codeOf(() => transition(id, 'policy_allow', policy('allow')))).toBe('PKG_STATE_CONFLICT');
  });
});

describe('transitionPackage : auteur des décisions humaines', () => {
  it.each([
    ['un identifiant de jeton', UPLOADER.actor],
    ['une chaîne vide', ''],
    ['un compte inexistant', '01KDH00000000000000000INCONNU'],
  ])('refuse une décision humaine dont l auteur est %s', async (_label, decidedBy) => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    expect(await codeOf(() => transition(id, 'human_allow', human('allow', decidedBy)))).toBe('REVIEW_ACTOR_INVALID');
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });

  it('refuse une décision dont l acteur authentifié n est pas l auteur', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    const usurped = () =>
      tx(fx.db, (t) =>
        transitionPackage(t, deps(), {
          packageId: id,
          event: 'human_allow',
          actor: UPLOADER.actor,
          now: clock + 1000,
          ...human('allow'),
        }),
      );
    expect(await codeOf(usurped)).toBe('REVIEW_ACTOR_INVALID');
  });

  it('refuse une décision humaine d un compte désactivé', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    fx.db.prepare('UPDATE account SET disabled = 1 WHERE id = ?').run(REVIEWER);
    expect(await codeOf(() => transition(id, 'human_allow', human('allow')))).toBe('REVIEW_ACTOR_INVALID');
  });

  it('le déposant ne peut pas lever le blocage de son propre paquet (4 yeux)', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_block', policy('block'));
    expect(await codeOf(() => transition(id, 'lift_block', human('review', UPLOADER.userId)))).toBe('REVIEW_FOUR_EYES');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'policy' });
  });
});

describe('transitionPackage : après publication', () => {
  async function approvedPackage(): Promise<string> {
    const id = await scannedPackage();
    transition(id, 'policy_allow', policy('allow'));
    return id;
  }

  it('un malware détecté après publication mène au rejet définitif', async () => {
    const id = await approvedPackage();
    expect(transition(id, 'malware_found')).toBe('rejected');
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'malware' });
    expect(await codeOf(() => transition(id, 'lift_block', human('review')))).toBe('PKG_STATE_CONFLICT');
    expect(await codeOf(() => transition(id, 'human_allow', human('allow')))).toBe('PKG_STATE_CONFLICT');
  });

  it('un malware détecté pendant la revue mène au rejet définitif', async () => {
    const id = await scannedPackage();
    transition(id, 'policy_review', policy('review'));
    expect(transition(id, 'malware_found')).toBe('rejected');
    expect(findPackageById(fx.db, id)?.rejection).toBe('malware');
  });

  it.each(['review', 'block'] as const)('le re-matching retire un paquet publié (verdict %s)', async (verdict) => {
    const id = await approvedPackage();
    expect(transition(id, 'rematch_retire', policy(verdict))).toBe('pending_review');
  });

  it.each([
    ['sans décision', {}],
    ['avec une décision humaine', human('review')],
    ['avec un verdict allow', policy('allow')],
  ])('refuse un retrait %s', async (_label, extra) => {
    const id = await approvedPackage();
    expect(await codeOf(() => transition(id, 'rematch_retire', extra))).not.toBe('aucune erreur');
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });
});
