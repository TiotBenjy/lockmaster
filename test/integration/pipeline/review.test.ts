import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listJobs } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { insertScanRun } from '#db/repos/scans.js';
import type { ScannerName } from '#db/repos/scans.types.js';
import { putSetting } from '#db/repos/settings.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { decidePackage, packageRepository, reportOverdueReviews, reviewQueue } from '#pipeline/review.js';
import type { ReviewDecisionInput } from '#pipeline/review.types.js';
import type { PipelineEvent } from '#pipeline/state.types.js';
import { transitionPackage } from '#pipeline/transition.js';
import type { DecisionInput } from '#pipeline/transition.types.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// File de revue et décisions humaines (docs/04 §4) : liste des paquets en revue avec constats, règles,
// scripts et échéance ; décision justifiée, 4 yeux vérifiés avant la base (et par elle), exception créée
// dans la même transaction, entrée dans le canal d'entrée et publication mise en file à l'approbation.
// Une décision refusée n'écrit rien.

const T0 = 1_767_000_000_000;
const HOUR = 3600 * 1000;
let signer: TestSigner;
let fx: PublishFixture;
let clock = T0;
const CI_TOKEN_ID = '01KDH0000000000000000000T1';
const REVIEWER_TOKEN_ID = '01KDH0000000000000000000T2';
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${CI_TOKEN_ID}`);
const REVIEWER = '01KDH0000000000000000000RV';
const REASON = 'risque accepté après lecture du correctif amont';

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
  // Jetons d'API des deux comptes : l'acteur d'audit d'une décision par l'API est `token:<id>`.
  const insert = fx.db.prepare(
    `INSERT INTO api_token (id, user_id, name, token_hash, prefix, scopes, created_at, expires_at)
     VALUES (?, ?, 'test', ?, 'lkm_', '[]', ?, ?)`,
  );
  insert.run(CI_TOKEN_ID, UPLOADER.userId, 'a'.repeat(64), T0, T0 + 1000 * HOUR);
  insert.run(REVIEWER_TOKEN_ID, REVIEWER, 'b'.repeat(64), T0, T0 + 1000 * HOUR);
});
afterEach(() => fx.close());

const ids = () => createIdGenerator({ now: () => new Date(clock) }, new FakeRandom('review'));
const deps = () => ({ db: fx.db, recorder: new SqliteAuditLog(fx.db), newId: ids() });

let packageCounter = 0;
async function receivedPackage(): Promise<string> {
  packageCounter++;
  const control = { ...DEFAULT_CONTROL, Package: `acme-app${packageCounter}`, Version: '1.0' };
  const bytes = buildDeb({ control });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

function transition(packageId: string, event: PipelineEvent, decision?: DecisionInput): void {
  clock += 1000;
  tx(fx.db, (t) =>
    transitionPackage(
      t,
      { recorder: new SqliteAuditLog(fx.db), newId: ids() },
      {
        packageId,
        event,
        actor: 'system',
        now: clock,
        ...(decision === undefined ? {} : { decision }),
      },
    ),
  );
}

function scan(packageId: string, scanner: ScannerName, summary: Record<string, unknown> = {}): string {
  clock += 1000;
  const id = `scan-${scanner}-${clock}`;
  tx(fx.db, (t) =>
    insertScanRun(t, {
      id,
      packageId,
      scanner,
      scannerVersion: null,
      dbVersion: null,
      status: 'pass',
      summary,
      startedAt: clock,
      finishedAt: clock,
    }),
  );
  return id;
}

function addFinding(scanRunId: string, packageId: string, vulnId: string, severity: string, inKev = 0): void {
  fx.db
    .prepare(
      `INSERT INTO finding (scan_run_id, package_id, vuln_id, severity, cvss, epss, epss_percentile, in_kev, first_seen)
       VALUES (?, ?, ?, ?, 7.5, 0.5, 0.97, ?, ?)`,
    )
    .run(scanRunId, packageId, vulnId, severity, inKev, clock);
}

/** Paquet mené en revue par la politique, avec un constat de la sévérité donnée. */
async function pendingPackage(severity = 'high'): Promise<string> {
  const id = await receivedPackage();
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  scan(id, 'format', { maintainerScripts: ['postinst'] });
  scan(id, 'clamav');
  const grype = scan(id, 'grype');
  addFinding(grype, id, 'CVE-2024-0001', severity);
  transition(id, 'policy_review', { verdict: 'review', ruleId: 'high', reason: 'politique' });
  return id;
}

async function blockedByPolicy(): Promise<string> {
  const id = await receivedPackage();
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  for (const scanner of ['format', 'clamav', 'grype'] as const) scan(id, scanner);
  transition(id, 'policy_block', { verdict: 'block', ruleId: 'kev', reason: 'politique' });
  return id;
}

async function rejectedForMalware(): Promise<string> {
  const id = await receivedPackage();
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  transition(id, 'malware_found');
  return id;
}

function decision(packageId: string, patch: Partial<ReviewDecisionInput> = {}): ReviewDecisionInput {
  clock += 1000;
  return {
    packageId,
    verdict: 'allow',
    reason: REASON,
    author: { accountId: REVIEWER, actor: `token:${REVIEWER_TOKEN_ID}`, ip: '192.0.2.10' },
    now: clock,
    ...patch,
  };
}

const asUploader = { accountId: UPLOADER.userId, actor: `token:${CI_TOKEN_ID}`, ip: '192.0.2.20' };

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

function count(table: 'decision' | 'waiver' | 'audit_event' | 'channel_entry'): number {
  return (fx.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
}

function snapshot() {
  return {
    decision: count('decision'),
    waiver: count('waiver'),
    audit: count('audit_event'),
    entries: count('channel_entry'),
  };
}

describe('file de revue', () => {
  it('liste les paquets en revue avec constats, règles, scripts et échéance', async () => {
    const id = await pendingPackage();
    scan(id, 'policy', { triggered: [{ ruleId: 'high', vulnIds: ['CVE-2024-0001'] }] });
    const [item] = reviewQueue(fx.db, { now: clock, sort: 'age', canSee: () => true });
    expect(item).toMatchObject({
      id,
      repo: fx.repoName,
      maxSeverity: 'high',
      maintainerScripts: ['postinst'],
      rules: [{ ruleId: 'high', vulnIds: ['CVE-2024-0001'] }],
      overdue: false,
    });
    expect(item?.findings).toEqual([
      expect.objectContaining({ vulnId: 'CVE-2024-0001', severity: 'high', epssPercentile: 0.97, inKev: false }),
    ]);
    // Politique par défaut : 72 h depuis l'entrée dans la file.
    expect(item?.slaDueAt).toBe((item?.enteredReviewAt ?? 0) + 72 * HOUR);
  });

  it('ne montre que les dépôts que l appelant peut voir', async () => {
    await pendingPackage();
    expect(reviewQueue(fx.db, { now: clock, sort: 'age', canSee: () => false })).toEqual([]);
    expect(reviewQueue(fx.db, { now: clock, sort: 'age', repo: 'autre', canSee: () => true })).toEqual([]);
  });

  it('trie par sévérité puis ancienneté sur demande', async () => {
    const older = await pendingPackage('medium');
    const critical = await pendingPackage('critical');
    const byAge = reviewQueue(fx.db, { now: clock, sort: 'age', canSee: () => true }).map((item) => item.id);
    const bySeverity = reviewQueue(fx.db, { now: clock, sort: 'severity', canSee: () => true }).map((item) => item.id);
    expect(byAge).toEqual([older, critical]);
    expect(bySeverity).toEqual([critical, older]);
  });

  it('signale les revues en retard sur le SLA', async () => {
    const id = await pendingPackage();
    const logged: unknown[] = [];
    const logger = { ...testDeps().logger, warn: (entry: unknown) => logged.push(entry) } as never;
    expect(reportOverdueReviews(fx.db, logger, clock)).toBe(0);
    expect(reportOverdueReviews(fx.db, logger, clock + 73 * HOUR)).toBe(1);
    expect(logged).toEqual([expect.objectContaining({ event: 'review.sla_exceeded', packageId: id })]);
  });

  it('donne le dépôt d un paquet pour la portée de la route, undefined pour un paquet inconnu', async () => {
    const id = await pendingPackage();
    expect(packageRepository(fx.db, id)).toBe(fx.repoName);
    expect(packageRepository(fx.db, 'inconnu')).toBeUndefined();
  });
});

describe('décision humaine', () => {
  it('approuve par un second compte : canal d entrée, publication en file, décision et audit', async () => {
    const id = await pendingPackage();
    const result = decidePackage(deps(), decision(id));
    expect(result).toMatchObject({ state: 'approved', channel: expect.any(String), waiverId: null });
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    const entries = fx.db.prepare('SELECT channel_id FROM channel_entry WHERE package_id = ?').all(id);
    expect(entries).toHaveLength(1);
    expect(listJobs(fx.db, 'publish')).toHaveLength(1);
    const human = fx.db.prepare("SELECT verdict, actor, reason FROM decision WHERE source = 'human'").all();
    expect(human).toEqual([{ verdict: 'allow', actor: REVIEWER, reason: REASON }]);
    const audit = fx.db
      .prepare("SELECT actor, details FROM audit_event WHERE action = 'pkg.state' ORDER BY seq DESC")
      .get() as {
      actor: string;
      details: string;
    };
    expect(audit.actor).toBe(`token:${REVIEWER_TOKEN_ID}`);
    expect(JSON.parse(audit.details)).toMatchObject({ event: 'human_allow', to: 'approved', channel: result.channel });
  });

  it('4 yeux : le déposant, même par son jeton, ne peut pas approuver ; rien n est écrit', async () => {
    const id = await pendingPackage();
    const before = snapshot();
    expect(codeOf(() => decidePackage(deps(), decision(id, { author: asUploader })))).toBe('REVIEW_FOUR_EYES');
    expect(snapshot()).toEqual(before);
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });

  it('4 yeux : le trigger SQL refuse aussi, si le contrôle applicatif est contourné', async () => {
    const id = await pendingPackage();
    clock += 1000;
    const insert = () =>
      fx.db
        .prepare(
          "INSERT INTO decision (id, package_id, verdict, source, actor, reason, created_at) VALUES ('d1', ?, 'allow', 'human', ?, ?, ?)",
        )
        .run(id, UPLOADER.userId, REASON, clock);
    expect(insert).toThrow(/four-eyes/);
  });

  it('le déposant peut bloquer son propre paquet', async () => {
    const id = await pendingPackage();
    expect(decidePackage(deps(), decision(id, { verdict: 'block', author: asUploader })).state).toBe('rejected');
    expect(findPackageById(fx.db, id)?.rejection).toBe('human');
  });

  it('un instance mono-utilisateur peut autoriser l auto-approbation par le réglage audité', async () => {
    const id = await pendingPackage();
    putSetting(fx.db, { key: 'review.allow_self_approval', value: '1', actor: null, now: clock });
    expect(decidePackage(deps(), decision(id, { author: asUploader })).state).toBe('approved');
  });

  it('refuse une justification trop courte, sans rien écrire', async () => {
    const id = await pendingPackage();
    const before = snapshot();
    expect(codeOf(() => decidePackage(deps(), decision(id, { reason: '  trop court   ' })))).toBe(
      'REVIEW_REASON_REQUIRED',
    );
    expect(snapshot()).toEqual(before);
  });

  it('lève un blocage de politique par un second compte : retour en revue', async () => {
    const id = await blockedByPolicy();
    expect(decidePackage(deps(), decision(id)).state).toBe('pending_review');
    const human = fx.db.prepare("SELECT verdict FROM decision WHERE source = 'human'").all();
    expect(human).toEqual([{ verdict: 'review' }]);
  });

  it('4 yeux sur la levée de blocage', async () => {
    const id = await blockedByPolicy();
    expect(codeOf(() => decidePackage(deps(), decision(id, { author: asUploader })))).toBe('REVIEW_FOUR_EYES');
  });

  it('jamais de décision sur un rejet pour malware ni sur un paquet hors revue', async () => {
    const malware = await rejectedForMalware();
    expect(codeOf(() => decidePackage(deps(), decision(malware)))).toBe('REVIEW_NOT_DECIDABLE');
    const blocked = await blockedByPolicy();
    expect(codeOf(() => decidePackage(deps(), decision(blocked, { verdict: 'block' })))).toBe('REVIEW_NOT_DECIDABLE');
    const received = await receivedPackage();
    expect(codeOf(() => decidePackage(deps(), decision(received)))).toBe('REVIEW_NOT_DECIDABLE');
    expect(codeOf(() => decidePackage(deps(), decision('inconnu')))).toBe('PKG_NOT_FOUND');
  });

  it('crée l exception demandée dans la même transaction, pour ce paquet et ce dépôt', async () => {
    const id = await pendingPackage();
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: clock + 30 * 24 * HOUR };
    const result = decidePackage(deps(), decision(id, { waiver }));
    const row = fx.db
      .prepare('SELECT vuln_id, package_name, repo_id, created_by FROM waiver WHERE id = ?')
      .get(result.waiverId);
    expect(row).toMatchObject({
      vuln_id: 'CVE-2024-0001',
      created_by: REVIEWER,
      package_name: expect.stringMatching(/^acme-app/),
    });
    const actions = fx.db.prepare('SELECT action FROM audit_event ORDER BY seq DESC LIMIT 2').all();
    expect(actions).toEqual(expect.arrayContaining([{ action: 'waiver.create' }, { action: 'pkg.state' }]));
  });

  it('4 yeux : le déposant ne joint pas d exception, même à un blocage ; rien n est écrit', async () => {
    const id = await pendingPackage();
    const before = snapshot();
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: clock + 30 * 24 * HOUR };
    const attempt = decision(id, { verdict: 'block', author: asUploader, waiver });
    expect(codeOf(() => decidePackage(deps(), attempt))).toBe('REVIEW_FOUR_EYES');
    expect(snapshot()).toEqual(before);
  });

  it('une exception ne se joint qu à un verdict allow', async () => {
    const id = await pendingPackage();
    const before = snapshot();
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: clock + 30 * 24 * HOUR };
    expect(codeOf(() => decidePackage(deps(), decision(id, { verdict: 'block', waiver })))).toBe('WAIVER_INVALID');
    expect(snapshot()).toEqual(before);
  });

  it('une exception invalide annule la décision entière', async () => {
    const id = await pendingPackage();
    const before = snapshot();
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: clock + 400 * 24 * HOUR };
    expect(codeOf(() => decidePackage(deps(), decision(id, { waiver })))).toBe('WAIVER_INVALID');
    expect(snapshot()).toEqual(before);
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });

  it('une décision ne se joue qu une fois', async () => {
    const id = await pendingPackage();
    decidePackage(deps(), decision(id));
    expect(codeOf(() => decidePackage(deps(), decision(id)))).toBe('REVIEW_NOT_DECIDABLE');
  });
});
