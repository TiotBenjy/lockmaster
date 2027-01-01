import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { GeneratedOpenPgpKey } from '#crypto/openpgp.js';
import type { PasswordHash } from '#crypto/password.js';
import type { Db } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findIndexCosts, recordIndexCosts } from '#db/repos/index-costs.js';
import { listJobs } from '#db/repos/jobs.js';
import { addChannelEntry, findPackageById } from '#db/repos/packages.js';
import { listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { putSetting } from '#db/repos/settings.js';
import { tx } from '#db/tx.js';
import type { ContentInventory } from '#domain/content-inventory.js';
import type { IndexCosts } from '#domain/index-budget.types.js';
import type { ParsedPackage } from '#domain/package.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { parsePolicy } from '#domain/policy-schema.js';
import { enqueueIndexCosts, INDEX_COST_JOB_KIND, indexCostJobHandler } from '#pipeline/index-cost-job.js';
import { decidePackage, reviewQueue } from '#pipeline/review.js';
import { runPipeline } from '#pipeline/run.js';
import type { PackageAnalyzer } from '#pipeline/sandbox/types.js';
import { retirePackage } from '#publish/retire.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import { addParsedPackage, apkPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { advancePackage, createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { generateRpmKey, ResignFixture } from '#test/helpers/resign.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Budgets d'un canal (docs/04 §3.1) à chaque voie d'entrée : politique, approbation humaine, fin d'une re-signature.

const MIB = 1024 * 1024;
const RPM_LIMIT = 512 * MIB;
const OTHER_ARTIFACT = 'e'.repeat(64);
const REVIEWER = '01KDH0000000000000000000RV';
const withDirectory: ContentInventory = { ...PLAIN_CONTENT, writesDirectoryLine: true };
const withoutDirectory: ContentInventory = { ...PLAIN_CONTENT, writesDirectoryLine: false };

let signer: TestSigner;
let rpmKey: GeneratedOpenPgpKey;
let fx: PublishFixture;
beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
  rpmKey = await generateRpmKey();
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  allowReviews(fx.db);
});
afterEach(() => fx.close());

/** Compte de revue ; les paquets de ces tests n'ont pas de déposant. */
function allowReviews(db: Db): void {
  const now = Date.now();
  createLocalAccount(db, { id: REVIEWER, username: 'revue', passwordHash: 'scrypt$x' as PasswordHash, now });
  putSetting(db, { key: 'review.allow_self_approval', value: '1', actor: null, now });
}

const record = (db: Db, packageId: string, costs: IndexCosts) => tx(db, (t) => recordIndexCosts(t, packageId, costs));

/** Paquet déjà dans le canal d'entrée, avec ces coûts, ou sans coût enregistré. */
function addListed(db: Db, repo: RepositoryRecord, parsed: ParsedPackage, costs?: IndexCosts): string {
  const id = addParsedPackage(db, repo, parsed, 'approved');
  if (costs !== undefined) record(db, id, costs);
  const [channel] = listChannels(db, repo.id);
  if (channel === undefined) throw new Error('canal absent');
  tx(db, (t) => addChannelEntry(t, channel.id, id, null, Date.now()));
  return id;
}

let counter = 0;
const newId = () => `budget-${String(++counter).padStart(4, '0')}`;

function approve(db: Db, packageId: string) {
  const deps = { db, recorder: new SqliteAuditLog(db), newId };
  const author = { accountId: REVIEWER, actor: REVIEWER, ip: null };
  const reason = 'vérifié avec l équipe qui publie ce paquet';
  // Décision postérieure à l'entrée en revue, comme l'exige la base.
  return decidePackage(deps, { packageId, verdict: 'allow', reason, author, now: Date.now() + 1000 });
}

const stateOf = (db: Db, packageId: string) => findPackageById(db, packageId)?.state;
const code = (value: string) => expect.objectContaining({ code: value });

function analysisDeps(parsed: ParsedPackage, inventory: ContentInventory) {
  const analyzer: PackageAnalyzer = {
    parse: async () => parsed,
    inspect: async () => ({ streams: ['data'], inventory }),
  };
  // Le contenu envoyé à l'antivirus est indifférent ici : n'importe quel fichier lisible convient.
  const deps = pipelineDeps(fx, { analyzer, blobs: { filePath: () => import.meta.filename } });
  const scan = deps.vulns.scan.bind(deps.vulns);
  // Sans rapport avec le budget, une distribution en fin de vie mettrait déjà le paquet en revue.
  deps.vulns.scan = async (sbom, signal) => ({ ...(await scan(sbom, signal)), distroEndOfLife: false });
  return deps;
}

async function analyze(repo: RepositoryRecord, parsed: ParsedPackage, inventory = withDirectory) {
  const id = addParsedPackage(fx.db, repo, parsed);
  const outcome = await runPipeline(analysisDeps(parsed, inventory), id);
  return { id, outcome };
}

const apkVersion = (version: string, name = 'acme-app') =>
  apkPackage([], { pkgname: name, pkgver: version, size: '42' });
const FULL = { 'apk-resolution': 0, 'apk-directoryless': 1 } as const;

/** Canal dont les seize noms sans dossier sont pris ; `acme-app` y est connu par une version à dossier. */
async function fullApkRepository(): Promise<{ repo: RepositoryRecord; listed: string[] }> {
  const repo = insertFormatRepository(fx.db, 'apk');
  const known = { 'apk-resolution': 0, 'apk-directoryless': 0 };
  addListed(fx.db, repo, await apkVersion('0.1-r0'), known);
  const listed: string[] = [];
  for (let index = 0; index < 16; index++) {
    listed.push(addListed(fx.db, repo, await apkVersion('1.0-r0', `acme-${index}`), FULL));
  }
  return { repo, listed };
}

describe('approbation par la politique', () => {
  it('réserve son identifiant : aucune règle de la politique ne peut le reprendre', () => {
    const withRule = (id: string) => ({ ...DEFAULT_POLICY, rules: [{ id, when: { in_kev: true }, verdict: 'allow' }] });
    expect(() => parsePolicy(withRule('autre'))).not.toThrow();
    expect(() => parsePolicy(withRule('channel-budget'))).toThrow(code('POLICY_INVALID'));
  });

  it('enregistre les coûts d un paquet et l admet quand il tient dans le canal', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    addListed(fx.db, repo, await apkVersion('0.1-r0'), { 'apk-resolution': 0, 'apk-directoryless': 0 });
    const { id, outcome } = await analyze(repo, await apkVersion('1.0-r0'), withoutDirectory);
    expect(outcome).toEqual({ status: 'approved', channel: 'stable' });
    expect(findIndexCosts(fx.db, id)).toEqual(FULL);
  });

  it('met en revue, avec son motif, le paquet qui ferait déborder le canal', async () => {
    const { repo } = await fullApkRepository();
    const { id, outcome } = await analyze(repo, await apkVersion('1.0-r0'), withoutDirectory);
    expect(outcome).toEqual({ status: 'pending_review' });
    expect(stateOf(fx.db, id)).toBe('pending_review');
    expect(findIndexCosts(fx.db, id)).toEqual(FULL);
    const decision = fx.db
      .prepare('SELECT verdict, source, rule_id, reason FROM decision WHERE package_id = ?')
      .all(id);
    expect(decision).toEqual([
      {
        verdict: 'review',
        source: 'policy',
        rule_id: 'channel-budget',
        reason: expect.stringContaining('canal stable plein pour x86_64 : 16 + 1 dépasse 16'),
      },
    ]);
    const [item] = reviewQueue(fx.db, { now: Date.now(), sort: 'age', canSee: () => true });
    expect(item?.rules).toEqual([{ ruleId: 'channel-budget', vulnIds: [], vulnCount: 0 }]);
    expect(listJobs(fx.db, 'publish')).toEqual([]);
  });

  it('recalcule le coût des paquets déjà au canal, au lieu de bloquer le suivant', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    const old = addListed(fx.db, repo, await apkVersion('0.1-r0'));
    const { outcome } = await analyze(repo, await apkVersion('1.0-r0'), withoutDirectory);
    expect(outcome).toEqual({ status: 'approved', channel: 'stable' });
    expect(findIndexCosts(fx.db, old)).toEqual(FULL);
  });

  it('recalcule sur place quand le job de recalcul est dû mais attend encore son tour', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    const old = addListed(fx.db, repo, await apkVersion('0.1-r0'));
    const due = Date.now() - 1000;
    tx(fx.db, (t) => enqueueIndexCosts(t, { id: 'recalcul', repoId: repo.id, now: due, createdBy: null }));
    // Sixième tentative : il n'a plus sa priorité et passerait après toutes les analyses dues.
    fx.db.prepare("UPDATE job SET attempts = 5 WHERE id = 'recalcul'").run();
    const { outcome } = await analyze(repo, await apkVersion('1.0-r0'), withoutDirectory);
    expect(outcome).toEqual({ status: 'approved', channel: 'stable' });
    expect(findIndexCosts(fx.db, old)).toEqual(FULL);
  });

  it('met en revue quand un coût du canal reste inconnu', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    addListed(fx.db, repo, await apkVersion('0.1-r0'));
    const parsed = await apkVersion('1.0-r0');
    const id = addParsedPackage(fx.db, repo, parsed);
    const deps = analysisDeps(parsed, withoutDirectory);
    let inspections = 0;
    const analyzer: PackageAnalyzer = {
      ...deps.analyzer,
      inspect: async () => {
        inspections++;
        if (inspections > 1) throw new Error('blob illisible');
        return { streams: ['data'], inventory: withoutDirectory };
      },
    };
    expect(await runPipeline({ ...deps, analyzer }, id)).toEqual({ status: 'pending_review' });
    expect(() => approve(fx.db, id)).toThrow(code('INDEX_COST_UNKNOWN'));
    expect(stateOf(fx.db, id)).toBe('pending_review');

    // Le rejeu revient au job : l'envoi suivant ne relit que son propre fichier.
    expect(listJobs(fx.db, INDEX_COST_JOB_KIND)).toMatchObject([{ state: 'queued', payload: { repoId: repo.id } }]);
    inspections = 0;
    const next = addParsedPackage(fx.db, repo, await apkVersion('1.1-r0'));
    await runPipeline({ ...deps, analyzer: { ...analyzer, parse: async () => apkVersion('1.1-r0') } }, next);
    expect(inspections).toBe(1);
  });

  it('n évalue aucun budget pour un deb', async () => {
    const id = await fx.addPackage('acme-app', '1.0', { state: 'pending_review' });
    expect(approve(fx.db, id)).toMatchObject({ state: 'approved' });
    expect(findIndexCosts(fx.db, id)).toEqual({});
  });
});

describe('retrait', () => {
  it.each([
    ['plein', FULL],
    ['à coût inconnu', undefined],
  ])('sort un paquet d un canal %s', async (_label, costs) => {
    const repo = insertFormatRepository(fx.db, 'apk');
    const ids: string[] = [];
    for (let index = 0; index < 17; index++) {
      ids.push(addListed(fx.db, repo, await apkVersion('1.0-r0', `acme-${index}`), costs));
    }
    const [packageId = ''] = ids;
    const deps = { recorder: new SqliteAuditLog(fx.db), newId };
    const decision = { verdict: 'block' as const, reason: 'CVE bloquante', ruleId: 'kev' };
    const request = { packageId, cause: 'cve' as const, actor: 'system', now: Date.now(), decision };
    tx(fx.db, (t) => retirePackage(t, deps, request));
    expect(stateOf(fx.db, packageId)).toBe('pending_review');
    expect(fx.db.prepare('SELECT count(*) FROM channel_entry').pluck().get()).toBe(16);
  });
});

describe('approbation humaine', () => {
  it('est refusée tant que le canal est plein, puis acceptée une fois la place faite', async () => {
    const { repo, listed } = await fullApkRepository();
    const { id } = await analyze(repo, await apkVersion('1.0-r0'), withoutDirectory);
    expect(() => approve(fx.db, id)).toThrow(code('CHANNEL_BUDGET_EXCEEDED'));
    expect(stateOf(fx.db, id)).toBe('pending_review');
    fx.db.prepare('DELETE FROM channel_entry WHERE package_id = ?').run(listed[0]);
    expect(approve(fx.db, id)).toMatchObject({ state: 'approved', channel: 'stable' });
  });

  it('demande le recalcul d un coût manquant, et passe ensuite', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    const old = addListed(fx.db, repo, await apkVersion('0.1-r0'));
    const parsed = await apkVersion('1.0-r0');
    const id = addParsedPackage(fx.db, repo, parsed, 'pending_review');
    expect(() => approve(fx.db, id)).toThrow(code('INDEX_COST_UNKNOWN'));
    expect(() => approve(fx.db, id)).toThrow(code('INDEX_COST_UNKNOWN'));
    const jobs = listJobs(fx.db, INDEX_COST_JOB_KIND);
    expect(jobs).toHaveLength(1);
    const [job] = jobs;
    if (job === undefined) throw new Error('job absent');
    await indexCostJobHandler(analysisDeps(parsed, withoutDirectory))(job, new AbortController().signal);
    expect(findIndexCosts(fx.db, old)).toEqual(FULL);
    expect(approve(fx.db, id)).toMatchObject({ state: 'approved' });
  });

  it('le recalcul continue après un paquet illisible, puis échoue pour être rejoué', async () => {
    const repo = insertFormatRepository(fx.db, 'apk');
    const ids = [await apkVersion('0.1-r0'), await apkVersion('0.2-r0')].map((pkg) => addListed(fx.db, repo, pkg));
    const deps = analysisDeps(await apkVersion('0.1-r0'), withDirectory);
    let isFirst = true;
    const inspect: PackageAnalyzer['inspect'] = async (...args) => {
      if (!isFirst) return deps.analyzer.inspect(...args);
      isFirst = false;
      throw new Error('blob illisible');
    };
    const handler = indexCostJobHandler({ ...deps, analyzer: { ...deps.analyzer, inspect } });
    const job = { payload: { repoId: repo.id } } as unknown as Parameters<typeof handler>[0];
    await expect(handler(job, new AbortController().signal)).rejects.toThrow(code('INDEX_COST_UNKNOWN'));
    expect(ids.map((id) => Object.keys(findIndexCosts(fx.db, id)).length).sort()).toEqual([0, 2]);
  });
});

describe('re-signature d un RPM', () => {
  let resign: ResignFixture;
  beforeEach(() => {
    resign = new ResignFixture(rpmKey);
    allowReviews(resign.db);
  });
  afterEach(() => resign.close());

  const waiting = async (version: string) =>
    addParsedPackage(resign.db, resign.repo, await rpmPackage({ version }), 'pending_review');
  const bytes = (count: number): IndexCosts => ({ 'rpm-index-bytes': count });

  it('compte à l approbation les paquets approuvés qui attendent encore leur re-signature', async () => {
    const [first, second, third] = [await waiting('1.0'), await waiting('1.1'), await waiting('1.2')];
    record(resign.db, first, bytes(300 * MIB));
    record(resign.db, second, bytes(213 * MIB));
    record(resign.db, third, bytes(212 * MIB));
    expect(approve(resign.db, first)).toMatchObject({ state: 'approved' });
    expect(() => approve(resign.db, second)).toThrow(code('CHANNEL_BUDGET_EXCEEDED'));
    expect(approve(resign.db, third)).toMatchObject({ state: 'approved' });
  });

  it('renvoie en revue sans rien signer le paquet qui ne tient plus dans le canal', async () => {
    const { id } = await resign.approve();
    record(resign.db, id, bytes(1000));
    addOtherListed(RPM_LIMIT - 999);
    expect(await resign.runJob(id)).toBeNull();
    expect(stateOf(resign.db, id)).toBe('pending_review');
    expect(resign.published()).toEqual([OTHER_ARTIFACT]);
    expect(resign.audits('pkg.state').at(-1)).toMatchObject({ to: 'pending_review', resign: 'channel_full' });
    expect(resign.signer.signatures).toBe(0);
  });

  it('contrôle encore le canal dans la transaction finale : il a pu se remplir pendant la signature', async () => {
    const { id } = await resign.approve();
    record(resign.db, id, bytes(1000));
    resign.signer.before = () => addOtherListed(RPM_LIMIT - 999);
    expect(await resign.runJob(id)).toBeNull();
    expect(stateOf(resign.db, id)).toBe('pending_review');
    expect(resign.published()).toEqual([OTHER_ARTIFACT]);
    // Blob de l'essai non retenu : supprimé.
    expect(resign.resignature(id)).toMatchObject({ candidate: null, completedAt: null });
  });

  it('attend sans rien signer, à chaque essai, tant que le coût d un voisin est incalculable', async () => {
    const { id } = await resign.approve();
    // Métadonnées vides : aucun coût ne s'en déduit.
    addOtherListed();
    expect(await resign.runJob(id)).toBe('INDEX_COST_UNKNOWN');
    expect(await resign.runJob(id)).toBe('INDEX_COST_UNKNOWN');
    expect(resign.signer.signatures).toBe(0);
    expect(stateOf(resign.db, id)).toBe('approved');
    expect(resign.jobs(INDEX_COST_JOB_KIND)).toHaveLength(1);
    // Une seule lecture du voisin : les essais suivants la laissent au job de recalcul.
    expect(resign.logs.lines.filter((line) => line['event'] === 'index_cost.failed')).toHaveLength(1);
  });

  it('entre, et garde le coût du fichier reçu, quand il tient exactement', async () => {
    const { id } = await resign.approve();
    record(resign.db, id, bytes(1000));
    addOtherListed(RPM_LIMIT - 1000);
    expect(await resign.runJob(id)).toBeNull();
    expect(stateOf(resign.db, id)).toBe('approved');
    expect(resign.published()).toHaveLength(2);
    expect(findIndexCosts(resign.db, id)).toEqual(bytes(1000));
  });

  it('laisse approuver un RPM de coût inconnu : la fin de sa re-signature le calcule et juge alors', async () => {
    const id = await waiting('1.0');
    addOtherListed(RPM_LIMIT);
    expect(approve(resign.db, id)).toMatchObject({ state: 'approved' });
    expect(resign.published()).toEqual([OTHER_ARTIFACT]);
  });

  it('calcule avant d entrer le coût d un paquet approuvé sans lui', async () => {
    const { id } = await resign.approve();
    expect(await resign.runJob(id)).toBeNull();
    expect(resign.published()).toHaveLength(1);
    expect(findIndexCosts(resign.db, id)['rpm-index-bytes']).toBeGreaterThan(500);
  });

  /** Paquet du canal, entré sans re-signature : la base refuserait cette ligne, dont seul le coût compte ici. */
  function addOtherListed(cost?: number): void {
    const db = resign.db;
    db.prepare(
      `INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES (?, 'a', 'b', 'c', 1, 'rpm', 0)`,
    ).run(OTHER_ARTIFACT);
    db.prepare(
      `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, created_at, updated_at)
       VALUES ('voisin', ?, ?, 'acme-voisin', '1-1', 'x86_64', '{}', 'received', 'upload', 0, 0)`,
    ).run(resign.repo.id, OTHER_ARTIFACT);
    tx(db, (t) => advancePackage(t, 'voisin', 'approved', Date.now()));
    if (cost !== undefined) record(db, 'voisin', bytes(cost));
    db.exec('DROP TRIGGER channel_entry_resigned');
    db.prepare(
      "INSERT INTO channel_entry (channel_id, package_id, added_at) VALUES ('canal-interne', 'voisin', 0)",
    ).run();
  }
});
