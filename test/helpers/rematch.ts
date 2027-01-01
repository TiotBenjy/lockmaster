import { afterAll, afterEach, beforeAll, beforeEach, expect } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import type { Tx } from '#db/tx.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { ingestPackage } from '#pipeline/ingest.js';
import type {
  RematchDeps,
  RematchEscalation,
  RematchFailure,
  RematchRetireRequest,
  RematchRetirer,
} from '#pipeline/rematch.types.js';
import { decidePackage } from '#pipeline/review.js';
import { runPipeline } from '#pipeline/run.js';
import { transitionPackage } from '#pipeline/transition.js';
import { FakeRandom } from '#test/fakes/random.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Socle des tests du re-matching (docs/04 §5) : paquets approuvés par le vrai pipeline, réanalysés par le faux
// Grype avec une base qui change. `fx` et `vulns` sont des liaisons vivantes, recréées par useRematchFixture.

export const HOUR = 3600 * 1000;
export const CI_TOKEN_ID = '01KDH0000000000000000000T1';
export const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${CI_TOKEN_ID}`);
export const REVIEWER = '01KDH0000000000000000000RV';
export const SECURITY = '01KDH0000000000000000000SC';
export const KEV_CVE = 'CVE-2027-0001';
export const REASON = 'risque accepté après lecture du correctif amont';

let signer: TestSigner;
export let fx: PublishFixture;
export let vulns: FakeVulnScanner;
/** Décalage de l'horloge du re-matching : chaque passage a lieu après l'admission et après le précédent. */
let offset = 0;

/** Base, signataire de test, faux Grype, comptes et catalogue KEV chargé, recréés pour chaque test. */
export function useRematchFixture(): void {
  beforeAll(async () => {
    signer = await startTestSigner({ now: () => new Date() });
  });
  afterAll(() => signer.stop());
  beforeEach(async () => {
    fx = await createPublishFixture(signer);
    vulns = new FakeVulnScanner();
    offset = 0;
    for (const [id, username] of [
      [UPLOADER.userId, 'ci'],
      [REVIEWER, 'revue'],
      [SECURITY, 'secu'],
    ] as const) {
      createLocalAccount(fx.db, { id, username, passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
    }
    // Catalogue KEV chargé : la règle `kev` (block) rend un verdict certain.
    fx.db.prepare("INSERT INTO feed_state (name, version, fetched_at) VALUES ('kev', '1', ?)").run(Date.now());
    fx.db.prepare('INSERT INTO kev (cve_id) VALUES (?)').run(KEV_CVE);
  });
  afterEach(() => fx.close());
}

export function control(name: string): Record<string, string> {
  const { Provides: _p, Conflicts: _c, Breaks: _b, Replaces: _r, ...rest } = DEFAULT_CONTROL;
  return { ...rest, Package: name, Source: name, Version: '1.0' };
}

export async function receive(name: string): Promise<string> {
  const bytes = buildDeb({ control: control(name) });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

export const systemIds = () => createIdGenerator({ now: () => new Date() }, new FakeRandom('rematch-test'));

/** Supprime un paquet auxiliaire : seul le paquet étudié reste approuvé. */
export function deletePackage(id: string): void {
  tx(fx.db, (t) =>
    transitionPackage(
      t,
      { recorder: new SqliteAuditLog(fx.db), newId: systemIds() },
      { packageId: id, event: 'delete', actor: 'system', now: Date.now() },
    ),
  );
}

/** Paquet approuvé par la politique (`allow`) : nom déjà connu, aucune CVE à l'admission. */
export async function approvedByPolicy(name = 'acme-app'): Promise<string> {
  const helper = await fx.addPackage(name, '0.9');
  const id = await receive(name);
  expect(await runPipeline(pipelineDeps(fx, { vulns }), id)).toMatchObject({ status: 'approved' });
  deletePackage(helper);
  return id;
}

/** Paquet approuvé par un humain après une revue (`new-name`). */
export async function approvedAfterReview(name = 'acme-new'): Promise<string> {
  const id = await receive(name);
  expect(await runPipeline(pipelineDeps(fx, { vulns }), id)).toEqual({ status: 'pending_review' });
  const author = { accountId: REVIEWER, actor: REVIEWER, ip: null };
  const deps = { db: fx.db, recorder: new SqliteAuditLog(fx.db), newId: systemIds() };
  decidePackage(deps, { packageId: id, verdict: 'allow', reason: REASON, author, now: Date.now() });
  return id;
}

export function declareKevCve(name: string): void {
  vulns.declare({ name, version: '1.0' }, [
    { vulnId: KEV_CVE, severity: 'low', cvss: 3.1, fixState: 'not-fixed', fixVersions: [] },
  ]);
}

export function declareCritical(name: string): void {
  vulns.declare({ name, version: '1.0' }, [
    { vulnId: 'CVE-2027-0002', severity: 'critical', cvss: 9.8, fixState: 'not-fixed', fixVersions: [] },
  ]);
}

export interface TestRematch extends RematchDeps {
  readonly escalations: RematchEscalation[];
  readonly failures: RematchFailure[];
  readonly logs: ReturnType<typeof testDeps>['logs'];
}

export function rematchDeps(patch: Partial<RematchDeps> = {}): TestRematch {
  offset += HOUR;
  const clock = { now: () => new Date(Date.now() + offset) };
  const escalations: RematchEscalation[] = [];
  const failures: RematchFailure[] = [];
  const { logger, logs } = testDeps();
  return {
    db: fx.db,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: createIdGenerator(clock, new FakeRandom('rematch')),
    logger,
    vulns,
    observer: {
      escalated: (escalation) => escalations.push(escalation),
      failed: (failure) => failures.push(failure),
    },
    notifyJobs: () => undefined,
    escalations,
    failures,
    logs,
    ...patch,
  };
}

/** Retrait par la seule transition `rematch_retire` (la purge des cibles relève de publish/). */
export class TransitionRetirer implements RematchRetirer {
  readonly requests: RematchRetireRequest[] = [];
  failure: Error | undefined;

  retire(t: Tx, request: RematchRetireRequest): void {
    this.requests.push(request);
    if (this.failure !== undefined) throw this.failure;
    const deps = { recorder: new SqliteAuditLog(fx.db), newId: systemIds() };
    const input = { packageId: request.packageId, now: request.now, decision: request.decision };
    transitionPackage(t, deps, { ...input, event: 'rematch_retire', actor: 'system' });
  }
}

export function decisions(id: string): { verdict: string; source: string; rule_id: string | null }[] {
  const query = 'SELECT verdict, source, rule_id FROM decision WHERE package_id = ? ORDER BY created_at, id';
  return fx.db.prepare(query).all(id) as { verdict: string; source: string; rule_id: string | null }[];
}

export function verdicts(id: string): string[] {
  return decisions(id).map((decision) => decision.verdict);
}

export function audits(action: string): Record<string, unknown>[] {
  const rows = fx.db.prepare('SELECT details FROM audit_event WHERE action = ? ORDER BY seq').all(action) as {
    details: string;
  }[];
  return rows.map((row) => JSON.parse(row.details) as Record<string, unknown>);
}

/** Lignes écrites par une analyse et une décision : ce qu'un passage sans changement ne doit pas toucher. */
export function written(): { scans: number; findings: number; decisions: number } {
  const countOf = (table: string) => (fx.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
  return { scans: countOf('scan_run'), findings: countOf('finding'), decisions: countOf('decision') };
}
