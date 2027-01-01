import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { AuditRecorder } from '#audit/types.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findPackageById } from '#db/repos/packages.js';
import { activateGeneration, referencedPackagePaths } from '#db/repos/publication.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { JobRunner } from '#jobs/runner.js';
import { transitionPackage } from '#pipeline/transition.js';
import { PUBLISH_JOB_KIND, publishJobHandler } from '#publish/job.js';
import { retirePackage } from '#publish/retire.js';
import type { RetireRequest } from '#publish/retire.types.js';
import { RETIRE_JOB_KIND, removeRetiredFiles, retireJobHandler } from '#publish/retire-job.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import type { PublishTarget } from '#publish/targets/types.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Retrait d'un paquet publié (docs/04 §5, S11, ADR-0003) : l'état change d'abord, avec l'audit `pkg.retire`
// dans la même transaction, le paquet quitte ses canaux, les générations qui le contenaient sont purgées
// et la publication de chaque canal est mise en file ; le job `publish.retire` supprime ensuite le fichier
// sur chaque cible. Un échec de cible est visible et le job se rejoue.

let signer: TestSigner;
let fx: PublishFixture;
let roots: string[] = [];
const newId = createIdGenerator({ now: () => new Date() }, new FakeRandom('retrait'));
const POOL = (repo: string, name: string) => `apt/${repo}/pool/main/a/${name}/${name}_1.0-1_amd64.deb`;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => {
  fx.close();
  for (const root of roots) rmSync(root, { recursive: true, force: true });
  roots = [];
});

function localTarget(): { target: LocalTarget; root: string } {
  const root = mkdtempSync(join(tmpdir(), 'lockmaster-retire-'));
  roots.push(root);
  return { target: new LocalTarget({ name: 'local', root }), root };
}

const cve = (packageId: string): RetireRequest => ({
  packageId,
  cause: 'cve',
  actor: 'system',
  now: Date.now(),
  decision: { verdict: 'review', ruleId: 'critical', reason: 're-matching : verdict aggravé' },
});

const malware = (packageId: string): RetireRequest => ({
  packageId,
  cause: 'malware',
  actor: 'system',
  now: Date.now(),
});

function retire(request: RetireRequest, recorder: AuditRecorder = new SqliteAuditLog(fx.db)) {
  return tx(fx.db, (t) => retirePackage(t, { recorder, newId }, request));
}

function auditOf(packageId: string): { action: string; details: Record<string, unknown> }[] {
  const rows = fx.db
    .prepare("SELECT action, details FROM audit_event WHERE target = ? AND action LIKE 'pkg.%' ORDER BY seq")
    .all(packageId) as { action: string; details: string }[];
  return rows.map((row) => ({ action: row.action, details: JSON.parse(row.details) as Record<string, unknown> }));
}

function queuedJobs(): { kind: string; dedupe_key: string }[] {
  return fx.db.prepare("SELECT kind, dedupe_key FROM job WHERE state = 'queued' ORDER BY kind, dedupe_key").all() as {
    kind: string;
    dedupe_key: string;
  }[];
}

function generationStates(): { number: number; state: string }[] {
  return fx.db.prepare('SELECT number, state FROM generation ORDER BY number').all() as {
    number: number;
    state: string;
  }[];
}

function channelEntries(packageId: string): number {
  const row = fx.db.prepare('SELECT count(*) AS n FROM channel_entry WHERE package_id = ?').get(packageId) as {
    n: number;
  };
  return row.n;
}

function runner(deps: PublishDeps): JobRunner {
  const handlers = {
    [PUBLISH_JOB_KIND]: publishJobHandler(deps, newId),
    [RETIRE_JOB_KIND]: retireJobHandler(deps, newId),
  };
  return new JobRunner({ db: fx.db, clock: { now: () => new Date() }, logger: deps.logger, handlers });
}

async function publishedPackage(targets: PublishTarget[], name = 'acme-outil'): Promise<string> {
  const id = await fx.addPackage(name, '1.0-1');
  await publishChannel(fx.deps(targets), fx.repoName, 'stable');
  return id;
}

describe('retirePackage : changement d état', () => {
  it('retrait CVE : pending_review, hors des canaux, génération purgée, publication et nettoyage en file', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);

    const outcome = retire(cve(id));

    expect(outcome).toEqual({ status: 'retired', state: 'pending_review', channels: ['stable'], purged: 1 });
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
    expect(channelEntries(id)).toBe(0);
    expect(generationStates()).toEqual([{ number: 1, state: 'purged' }]);
    expect(queuedJobs()).toEqual([
      { kind: PUBLISH_JOB_KIND, dedupe_key: `publish:${fx.repoName}:stable` },
      { kind: RETIRE_JOB_KIND, dedupe_key: `retire:${id}` },
    ]);
    // Décision qui a approuvé le paquet (fixture : politique allow), puis celle du retrait.
    const decisions = fx.db.prepare(
      'SELECT verdict, source, rule_id FROM decision WHERE package_id = ? ORDER BY rowid',
    );
    expect(decisions.all(id)).toEqual([
      { verdict: 'allow', source: 'policy', rule_id: 'default' },
      { verdict: 'review', source: 'policy', rule_id: 'critical' },
    ]);
    expect(auditOf(id).map((entry) => entry.action)).toEqual(['pkg.state', 'pkg.retire']);
    expect(auditOf(id)[1]?.details).toEqual({
      cause: 'cve',
      from: 'approved',
      to: 'pending_review',
      channels: ['stable'],
      generations: [{ channel: 'stable', number: 1 }],
    });
  });

  it('retrait malware : rejected de cause malware, jamais pending_review', async () => {
    const id = await publishedPackage([new MemoryTarget('memoire')]);

    const outcome = retire(malware(id));

    expect(outcome.state).toBe('rejected');
    const record = findPackageById(fx.db, id);
    expect(record?.state).toBe('rejected');
    expect(record?.rejection).toBe('malware');
    // Seule reste la décision qui a approuvé le paquet : le retrait pour malware n'en ajoute aucune.
    const decisions = fx.db.prepare('SELECT verdict, source FROM decision WHERE package_id = ?');
    expect(decisions.all(id)).toEqual([{ verdict: 'allow', source: 'policy' }]);
  });

  it('retire le paquet de chaque canal où il est publié', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);
    tx(fx.db, (t) =>
      t
        .prepare('INSERT INTO channel_entry (channel_id, package_id, added_at) VALUES (?, ?, ?)')
        .run(fx.channel('testing').id, id, Date.now()),
    );
    await publishChannel(fx.deps([target]), fx.repoName, 'testing');

    const outcome = retire(cve(id));

    expect(outcome.channels).toEqual(['stable', 'testing']);
    expect(outcome.purged).toBe(2);
    expect(channelEntries(id)).toBe(0);
    expect(queuedJobs().map((job) => job.dedupe_key)).toEqual([
      `publish:${fx.repoName}:stable`,
      `publish:${fx.repoName}:testing`,
      `retire:${id}`,
    ]);
  });

  it.each([
    ['en revue sans avoir été publié', 'pending_review'],
    ['rejeté par la politique', 'rejected'],
    ['reçu', 'received'],
  ] as const)('refuse un paquet %s, sans rien écrire', async (_case, state) => {
    const id = await fx.addPackage('acme-outil', '1.0-1', { state: state === 'rejected' ? 'received' : state });
    if (state === 'rejected') {
      tx(fx.db, (t) =>
        t.prepare("UPDATE package_version SET state = 'rejected', rejection = 'policy' WHERE id = ?").run(id),
      );
    }

    expect(() => retire(cve(id))).toThrow(expect.objectContaining({ code: 'PKG_STATE_CONFLICT' }));
    expect(findPackageById(fx.db, id)?.state).toBe(state);
    expect(auditOf(id)).toEqual([]);
    expect(queuedJobs()).toEqual([]);
  });

  it('refuse un paquet inconnu', () => {
    expect(() => retire(cve('inconnu'))).toThrow(expect.objectContaining({ code: 'PKG_NOT_FOUND' }));
  });

  it('un second retrait ne change rien et le signale', async () => {
    const id = await publishedPackage([new MemoryTarget('memoire')]);
    retire(cve(id));

    const again = retire(cve(id));

    expect(again).toEqual({ status: 'already_retired', state: 'pending_review', channels: [], purged: 0 });
    expect(auditOf(id).filter((entry) => entry.action === 'pkg.retire')).toHaveLength(1);
    // Décision d'approbation de la fixture et décision du premier retrait, pas de nouvelle.
    expect(fx.db.prepare('SELECT count(*) AS n FROM decision WHERE package_id = ?').get(id)).toEqual({ n: 2 });
  });

  it('un malware découvert sur un paquet déjà retiré pour CVE le rejette définitivement', async () => {
    const id = await publishedPackage([new MemoryTarget('memoire')]);
    retire(cve(id));

    expect(retire(malware(id)).state).toBe('rejected');
    expect(findPackageById(fx.db, id)?.rejection).toBe('malware');
    expect(retire(malware(id)).status).toBe('already_retired');
  });

  it('état, retrait des canaux et audit vont ensemble : un audit en échec annule tout', async () => {
    const id = await publishedPackage([new MemoryTarget('memoire')]);
    const real = new SqliteAuditLog(fx.db);
    const failing: AuditRecorder = {
      record(t, entry) {
        if (entry.action === 'pkg.retire') throw new Error('audit indisponible');
        return real.record(t, entry);
      },
    };

    expect(() => retire(cve(id), failing)).toThrow('audit indisponible');
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(channelEntries(id)).toBe(1);
    expect(generationStates()).toEqual([{ number: 1, state: 'active' }]);
    expect(queuedJobs()).toEqual([]);
    expect(auditOf(id)).toEqual([]);
  });
});

describe('retrait : publication et cibles', () => {
  it('la nouvelle génération ne contient plus le paquet et son fichier est supprimé de la cible locale', async () => {
    const { target, root } = localTarget();
    const id = await publishedPackage([target]);
    await fx.addPackage('acme-reste', '1.0-1');
    const path = POOL(fx.repoName, 'acme-outil');
    expect(existsSync(join(root, 'public', path))).toBe(true);

    retire(cve(id));
    const deps = fx.deps([target]);
    await runner(deps).drain();

    expect(existsSync(join(root, 'public', path))).toBe(false);
    const packages = await target.readPublic(`apt/${fx.repoName}/dists/stable/main/binary-amd64/Packages`);
    const index = new TextDecoder().decode(packages ?? new Uint8Array());
    expect(index).toContain('Package: acme-reste');
    expect(index).not.toContain('acme-outil');
    const targetFiles = fx.db.prepare('SELECT path FROM target_file WHERE path = ?').all(path);
    expect(targetFiles).toEqual([]);
    const jobs = fx.db
      .prepare('SELECT kind, state FROM job WHERE kind IN (?, ?) ORDER BY kind')
      .all(PUBLISH_JOB_KIND, RETIRE_JOB_KIND);
    expect(jobs).toEqual([
      { kind: PUBLISH_JOB_KIND, state: 'succeeded' },
      { kind: RETIRE_JOB_KIND, state: 'succeeded' },
    ]);
    expect(generationStates()).toEqual([
      { number: 1, state: 'purged' },
      { number: 2, state: 'active' },
    ]);
  });

  it('publie une génération vide quand le paquet retiré était le seul du canal', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);
    retire(malware(id));

    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');

    expect(result.targets).toEqual([{ target: 'memoire', status: 'active', number: 2 }]);
    expect([...target.public.keys()].some((key) => key.includes('acme-outil_'))).toBe(false);
  });

  it('supprime le fichier sur chaque cible même si la publication n a pas encore eu lieu', async () => {
    const first = new MemoryTarget('une');
    const second = new MemoryTarget('deux');
    const id = await publishedPackage([first, second]);
    const path = POOL(fx.repoName, 'acme-outil');
    retire(cve(id));

    const result = await removeRetiredFiles(fx.deps([first, second]), newId, id);

    expect(result).toEqual({ paths: [path], targets: ['une', 'deux'] });
    expect(first.public.has(path)).toBe(false);
    expect(second.public.has(path)).toBe(false);
    const actions = fx.db.prepare("SELECT action FROM audit_event WHERE action = 'publish.target.retire'").all();
    expect(actions).toHaveLength(2);
  });

  it('un échec de cible est visible (erreur typée, audit, journal) et le job se rejoue', async () => {
    const broken = new MemoryTarget('distante');
    const healthy = new MemoryTarget('locale');
    const id = await publishedPackage([broken, healthy]);
    const path = POOL(fx.repoName, 'acme-outil');
    retire(cve(id));
    const { logger, logs } = testDeps();
    const deps = fx.deps([broken, healthy], { logger });
    broken.failNext = 'remove';

    const error = await removeRetiredFiles(deps, newId, id).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(LockmasterError);
    expect((error as LockmasterError).code).toBe('RETIRE_TARGET_FAILED');
    expect(broken.public.has(path)).toBe(true);
    expect(healthy.public.has(path)).toBe(false);
    expect(logs.lines).toContainEqual(
      expect.objectContaining({
        event: 'publish.retire.target_failed',
        target: 'distante',
        code: 'TARGET_UNAVAILABLE',
      }),
    );
    const failure = fx.db.prepare("SELECT details FROM audit_event WHERE action = 'publish.retire.failed'").get() as {
      details: string;
    };
    expect(JSON.parse(failure.details)).toEqual({ target: 'distante', package: id, code: 'TARGET_UNAVAILABLE' });

    await runner(deps).drain();
    const job = fx.db.prepare('SELECT state, attempts, error FROM job WHERE kind = ?').get(RETIRE_JOB_KIND);
    expect(job).toEqual({ state: 'succeeded', attempts: 1, error: null });
    expect(broken.public.has(path)).toBe(false);
  });

  it('le job enregistre le code d échec et reste en file pour être rejoué', async () => {
    const broken = new MemoryTarget('distante');
    const id = await publishedPackage([broken]);
    retire(cve(id));
    broken.failNext = 'remove';
    const deps = fx.deps([broken]);
    const handlers = { [RETIRE_JOB_KIND]: retireJobHandler(deps, newId) };
    const jobs = new JobRunner({ db: fx.db, clock: { now: () => new Date() }, logger: deps.logger, handlers });

    await jobs.drain();

    const job = fx.db.prepare('SELECT state, attempts, error FROM job WHERE kind = ?').get(RETIRE_JOB_KIND);
    expect(job).toEqual({ state: 'queued', attempts: 1, error: 'RETIRE_TARGET_FAILED' });
  });

  it('ne supprime rien si le paquet a été approuvé de nouveau entre-temps', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);
    const path = POOL(fx.repoName, 'acme-outil');
    retire(cve(id));
    const reviewer = '01KDH0000000000000000000RV';
    createLocalAccount(fx.db, { id: reviewer, username: 'revue', passwordHash: 'scrypt$x' as PasswordHash, now: 1 });
    tx(fx.db, (t) =>
      transitionPackage(
        t,
        { recorder: new SqliteAuditLog(fx.db), newId },
        {
          packageId: id,
          event: 'human_allow',
          actor: reviewer,
          now: Date.now(),
          decision: { verdict: 'allow', decidedBy: reviewer, reason: 'correctif vérifié à la main, risque accepté' },
        },
      ),
    );

    const result = await removeRetiredFiles(fx.deps([target]), newId, id);

    expect(result).toEqual({ paths: [], targets: [] });
    expect(target.public.has(path)).toBe(true);
  });

  it('refuse de supprimer un chemin enregistré qui n est pas un fichier de paquet', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);
    retire(cve(id));
    tx(fx.db, (t) => t.prepare('UPDATE generation_entry SET path = ? WHERE number = 1').run(`apt/${fx.repoName}`));

    const error = await removeRetiredFiles(fx.deps([target]), newId, id).catch((caught: unknown) => caught);

    expect((error as LockmasterError).code).toBe('PUBLISHED_PATH_INVALID');
    expect(target.public.has(`apt/${fx.repoName}/pool/main/a/acme-outil/acme-outil_1.0-1_amd64.deb`)).toBe(true);
  });
});

describe('retrait : générations et snapshots purgés (ADR-0003)', () => {
  it('une génération purgée, et un snapshot qui l épingle, ne retiennent plus le fichier', async () => {
    const target = new MemoryTarget('memoire');
    const id = await publishedPackage([target]);
    const path = POOL(fx.repoName, 'acme-outil');
    tx(fx.db, (t) =>
      t
        .prepare(
          "INSERT INTO snapshot (id, channel_id, number, name, created_by, created_at) VALUES ('s1', ?, 1, 'avant', 'cli:test', 1)",
        )
        .run(fx.channel().id),
    );
    expect(referencedPackagePaths(fx.db, 'memoire').has(path)).toBe(true);

    retire(cve(id));

    expect(referencedPackagePaths(fx.db, 'memoire').has(path)).toBe(false);
  });

  it('une activation tardive ne rend pas vie à une génération purgée', async () => {
    const id = await publishedPackage([new MemoryTarget('memoire')]);
    retire(cve(id));

    tx(fx.db, (t) => activateGeneration(t, fx.channel().id, 1));

    expect(generationStates()).toEqual([{ number: 1, state: 'purged' }]);
  });
});
