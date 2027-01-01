import { mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { createIdGenerator } from '#domain/id.js';
import { RESYNC_JOB_KIND, VERIFY_JOB_KIND, verifyJobHandler } from '#publish/job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { verifyTarget } from '#publish/verify.js';
import type { TargetProblem, VerifyDeps } from '#publish/verify.types.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Racine servie remplacée par un tiers (lien ou fichier) : LocalTarget refuse de la parcourir. L'écart est
// signalé pour cette racine, et il ne doit pas masquer les autres (fichier d'état, autres racines, private/).

let signer: TestSigner;
let fx: PublishFixture;
let root: string;
let target: LocalTarget;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  root = mkdtempSync(join(tmpdir(), 'lockmaster-roots-'));
  target = new LocalTarget({ name: 'local', root });
  await fx.addPackage('acme-outil', '1.0-1');
  await publishChannel(fx.deps([], { targets: [target] }), fx.repoName, 'stable');
});
afterEach(() => {
  fx.close();
  rmSync(root, { recursive: true, force: true });
});

const endpoint = { name: 'local', kind: 'local' as const, publicUrl: 'http://depot.test/', verify: false };

function verifyDeps(): VerifyDeps {
  return {
    db: fx.db,
    transaction: fx.deps([]).transaction,
    recorder: new SqliteAuditLog(fx.db),
    clock: { now: () => new Date() },
    logger: testDeps().logger,
    stagingDir: fx.stagingDir,
    probe: { get: async () => null },
    actor: 'system',
  };
}

async function problems(): Promise<TargetProblem[]> {
  return (await verifyTarget(verifyDeps(), target, endpoint)).problems;
}

const publicPath = (path: string) => join(root, 'public', path);

/** Le contenu d'origine est gardé ailleurs : nginx, lui, continuerait de servir à travers le lien. */
function moveAside(path: string): string {
  const moved = join(root, 'ailleurs');
  renameSync(publicPath(path), moved);
  return moved;
}

const replacements: [string, (path: string) => void][] = [
  ['un lien', (path) => symlinkSync(moveAside(path), publicPath(path))],
  [
    'un fichier',
    (path) => {
      moveAside(path);
      writeFileSync(publicPath(path), 'x');
    },
  ],
];

describe('racine servie remplacée', () => {
  it('part d une cible conforme', async () => {
    expect(await problems()).toEqual([]);
  });

  it.each(replacements)('signale la racine publiée devenue %s, et tous les autres écarts', async (_kind, replace) => {
    replace('apt');
    writeFileSync(join(root, '.lockmaster-target.json'), '{}');
    writeFileSync(join(root, 'private/intrus'), 'x');
    mkdirSync(publicPath('rpm'));
    symlinkSync('../../private/intrus', publicPath('rpm/fuite'));
    expect(await problems()).toEqual([
      { kind: 'state', path: '.lockmaster-target.json' },
      { kind: 'unexpected-entry', path: 'apt' },
      { kind: 'unexpected-entry', path: 'rpm/fuite' },
      { kind: 'private', path: null },
    ]);
  });

  it('signale une racine sans génération, et garde le contrôle des liens de la racine publiée', async () => {
    symlinkSync('../private', publicPath('snapshots'));
    rmSync(publicPath(`apt/${fx.repoName}/dists/stable`));
    expect(await problems()).toEqual([
      { kind: 'link', path: `apt/${fx.repoName}/dists/stable` },
      { kind: 'unexpected-entry', path: 'snapshots' },
    ]);
  });

  it('signale un lien de génération remplacé par un dossier, sans masquer les autres écarts', async () => {
    const suite = `apt/${fx.repoName}/dists/stable`;
    rmSync(publicPath(suite));
    mkdirSync(publicPath(suite));
    writeFileSync(join(root, 'private/intrus'), 'x');
    expect(await problems()).toEqual([
      { kind: 'unexpected-entry', path: suite },
      { kind: 'private', path: null },
    ]);
  });
});

describe('fichier d état et zone privée remplacés', () => {
  const STATE = '.lockmaster-target.json';
  const stateProblem = { kind: 'state', path: STATE };
  const privateProblem = { kind: 'private', path: null };
  const leak = { kind: 'unexpected-entry', path: 'rpm/fuite' };

  /** Autre écart, qui doit rester signalé. */
  function plantLeak(): void {
    mkdirSync(publicPath('rpm'));
    symlinkSync('../../private/x', publicPath('rpm/fuite'));
  }

  it('signale un lien à la place du fichier d état, et les autres écarts', async () => {
    plantLeak();
    // Même contenu qu'attendu : c'est bien le lien qui est signalé.
    renameSync(join(root, STATE), join(root, 'copie.json'));
    symlinkSync('copie.json', join(root, STATE));
    writeFileSync(join(root, 'private/intrus'), 'x');
    expect(await problems()).toEqual([stateProblem, leak, privateProblem]);
  });

  it('signale un dossier à la place du fichier d état, et les autres écarts', async () => {
    plantLeak();
    rmSync(join(root, STATE));
    mkdirSync(join(root, STATE));
    expect(await problems()).toEqual([stateProblem, leak]);
  });

  it('signale un lien posé dans private/, et les autres écarts', async () => {
    plantLeak();
    writeFileSync(join(root, STATE), '{}');
    symlinkSync('/etc/hostname', join(root, 'private/fuite'));
    expect(await problems()).toEqual([stateProblem, leak, privateProblem]);
  });

  it('est réparé par une resynchronisation', async () => {
    rmSync(join(root, STATE));
    symlinkSync('/etc/hostname', join(root, STATE));
    symlinkSync('/etc/hostname', join(root, 'private/fuite'));
    expect(await problems()).toEqual([stateProblem, privateProblem]);
    await resyncTarget(fx.deps([], { targets: [target] }), 'local', fx.repoName, 'stable');
    expect(await problems()).toEqual([]);
  });
});

describe('zone absente', () => {
  const unavailable = [{ kind: 'unavailable', path: null }];

  it('déclare indisponible un volume non monté (racine vide), sans rien réparer sous le point de montage', async () => {
    for (const name of readdirSync(root)) rmSync(join(root, name), { recursive: true });
    expect(await problems()).toEqual(unavailable);

    // nginx ne sert plus rien non plus : l'écart `http`, réparable ailleurs, ne doit pas relancer l'envoi.
    const publish = fx.deps([], { targets: [target] });
    const endpoints = [{ ...endpoint, verify: true }];
    const newId = createIdGenerator({ now: () => new Date() }, new FakeRandom('racine-vide'));
    const verify = verifyJobHandler({ publish, verify: verifyDeps(), endpoints, newId });
    const job = { id: 'job', kind: VERIFY_JOB_KIND, payload: { target: 'local' }, state: 'running' as const };
    const details = { attempts: 1, runAfter: 0, error: null, dedupeKey: null };
    await verify({ ...job, ...details }, new AbortController().signal);
    expect(listJobs(fx.db, RESYNC_JOB_KIND)).toEqual([]);
    expect(readdirSync(root)).toEqual([]);
  });

  it.each(['public', 'private'])('déclare indisponible une cible sans %s/', async (zone) => {
    rmSync(join(root, zone), { recursive: true });
    expect(await problems()).toEqual(unavailable);
  });

  it('signale comme écart une zone remplacée par un lien ou un fichier', async () => {
    renameSync(join(root, 'private'), join(root, 'ailleurs'));
    symlinkSync('ailleurs', join(root, 'private'));
    expect(await problems()).toEqual([{ kind: 'private', path: null }]);
    rmSync(join(root, 'private'));
    writeFileSync(join(root, 'private'), 'x');
    expect(await problems()).toEqual([{ kind: 'private', path: null }]);
  });
});
