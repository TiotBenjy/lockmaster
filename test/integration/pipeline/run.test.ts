import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listJobs } from '#db/repos/jobs.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import { findPackageById } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { latestFindings } from '#db/repos/review.js';
import { LockmasterError } from '#domain/errors.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { reviewQueue } from '#pipeline/review.js';
import { isPermanentFailure, pipelineJobHandler, runPipeline } from '#pipeline/run.js';
import type { AnalysisTarget, PackageAnalyzer } from '#pipeline/sandbox/types.js';
import { canTransition } from '#pipeline/state.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { TEST_MARKER } from '#test/helpers/malware-samples.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Orchestration du pipeline (docs/04 §1, §2) : validation, antivirus de chaque flux, analyse CVE, politique,
// décision enregistrée avec sa règle dans la transaction de la transition. Échec d'un analyseur -> error
// (fail closed), reprise depuis la validation ; worker tué -> error ; reprise d'un passage interrompu.

let signer: TestSigner;
let fx: PublishFixture;
const CI_TOKEN_ID = '01KDH0000000000000000000T1';
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${CI_TOKEN_ID}`);

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, { id: UPLOADER.userId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
});
afterEach(() => fx.close());

/** Paquet sans relation vers un autre nom ni script : seules les règles visées par le test se déclenchent. */
function control(fields: Record<string, string> = {}): Record<string, string> {
  const { Provides: _p, Conflicts: _c, Breaks: _b, Replaces: _r, ...rest } = DEFAULT_CONTROL;
  return { ...rest, Package: 'acme-app', Source: 'acme-app', Version: '1.0', ...fields };
}

async function receive(bytes: Uint8Array): Promise<string> {
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

/** Nom déjà approuvé dans le dépôt : la règle `new-name` ne se déclenche pas. */
async function receiveKnown(fields: Record<string, string> = {}): Promise<string> {
  await fx.addPackage('acme-app', '0.9');
  return receive(buildDeb({ control: control(fields) }));
}

function state(id: string): string | undefined {
  return findPackageById(fx.db, id)?.state;
}

function scanRuns(id: string): { scanner: string; status: string }[] {
  return fx.db.prepare('SELECT scanner, status FROM scan_run WHERE package_id = ? ORDER BY rowid').all(id) as {
    scanner: string;
    status: string;
  }[];
}

function decisions(id: string): { verdict: string; rule_id: string | null }[] {
  return fx.db.prepare('SELECT verdict, rule_id FROM decision WHERE package_id = ?').all(id) as {
    verdict: string;
    rule_id: string | null;
  }[];
}

function pipelineJob(id: string, packageId: string): JobRecord {
  const base = { state: 'running', attempts: 1, runAfter: 0, error: null, dedupeKey: null } as const;
  return { id, kind: 'pipeline.run', payload: { packageId }, ...base };
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

describe('chemins de décision', () => {
  it('approuve un paquet propre, l ajoute au canal d entrée et met sa publication en file', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    expect(await runPipeline(deps, id)).toEqual({ status: 'approved', channel: 'stable' });
    expect(state(id)).toBe('approved');
    expect(scanRuns(id).map((run) => `${run.scanner}:${run.status}`)).toEqual([
      'format:pass',
      'clamav:pass',
      'grype:pass',
      'policy:pass',
    ]);
    expect(decisions(id)).toEqual([{ verdict: 'allow', rule_id: 'default' }]);
    expect(publishablePackages(fx.db, fx.channel('stable').id).map((pkg) => pkg.id)).toContain(id);
    expect(listJobs(fx.db, 'publish')).toHaveLength(1);
    expect(deps.notified()).toBe(1);
  });

  it('analyse le fichier brut puis chaque flux interne décompressé, une session par flux (SEC-01)', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    await runPipeline(deps, id);
    expect(deps.malware.scanned).toHaveLength(3);
  });

  it('envoie en revue un nom nouveau (new-name)', async () => {
    const id = await receive(buildDeb({ control: control() }));
    expect(await runPipeline(pipelineDeps(fx), id)).toEqual({ status: 'pending_review' });
    expect(state(id)).toBe('pending_review');
    expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'new-name' }]);
  });

  it('envoie en revue un paquet avec scripts mainteneur', async () => {
    await fx.addPackage('acme-app', '0.9');
    const bytes = buildDeb({ control: control(), controlFiles: { postinst: '#!/bin/sh\nexit 0\n' } });
    const id = await receive(bytes);
    await runPipeline(pipelineDeps(fx), id);
    expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'maintainer-scripts' }]);
  });

  it('bloque un paquet avec une CVE critique corrigeable et enregistre les constats', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    deps.vulns.declare({ name: 'acme-app', version: '1.0' }, [
      { vulnId: 'CVE-2026-0001', severity: 'critical', cvss: 9.8, fixState: 'fixed', fixVersions: ['1.1'] },
    ]);
    expect(await runPipeline(deps, id)).toEqual({ status: 'rejected', cause: 'policy' });
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'policy' });
    expect(decisions(id)).toEqual([{ verdict: 'block', rule_id: 'critical-fixable' }]);
    const findings = fx.db.prepare('SELECT vuln_id, severity, in_kev FROM finding WHERE package_id = ?').all(id);
    expect(findings).toEqual([{ vuln_id: 'CVE-2026-0001', severity: 'critical', in_kev: null }]);
  });

  it('bloque une CVE du catalogue KEV chargé, enrichie depuis la base locale', async () => {
    fx.db.prepare("INSERT INTO feed_state (name, version, fetched_at) VALUES ('kev', '1', ?)").run(Date.now());
    fx.db.prepare("INSERT INTO kev (cve_id) VALUES ('CVE-2026-0002')").run();
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    deps.vulns.declare({ name: 'acme-app', version: '1.0' }, [
      { vulnId: 'CVE-2026-0002', severity: 'low', cvss: 3.1, fixState: 'not-fixed', fixVersions: [] },
    ]);
    await runPipeline(deps, id);
    expect(decisions(id)).toEqual([{ verdict: 'block', rule_id: 'kev' }]);
    expect(fx.db.prepare('SELECT in_kev FROM finding WHERE package_id = ?').get(id)).toEqual({ in_kev: 1 });
  });

  it('garde inconnue l appartenance à KEV d un catalogue jamais chargé, en base comme à la relecture', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    deps.vulns.declare({ name: 'acme-app', version: '1.0' }, [
      { vulnId: 'CVE-2026-0005', severity: 'low', cvss: 3.1, fixState: 'not-fixed', fixVersions: [] },
    ]);
    expect(await runPipeline(deps, id)).toEqual({ status: 'pending_review' });
    expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'kev' }]);
    expect(fx.db.prepare('SELECT in_kev FROM finding WHERE package_id = ?').get(id)).toEqual({ in_kev: null });
    expect(latestFindings(fx.db, id)).toEqual([expect.objectContaining({ vulnId: 'CVE-2026-0005', inKev: null })]);
  });

  it.each([{ Essential: 'yes' }, { ESSENTIAL: 'yes' }, { essential: 'Yes' }, { protected: 'yes' }])(
    'lit Essential et Protected sans casse, comme dpkg : %o -> revue',
    async (fields) => {
      const id = await receiveKnown(fields);
      expect(await runPipeline(pipelineDeps(fx), id)).toEqual({ status: 'pending_review' });
      expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'essential' }]);
    },
  );

  it('borne les vulnérabilités listées par règle sans faire disparaître les autres règles de la revue', async () => {
    const bytes = buildDeb({ control: control(), controlFiles: { postinst: '#!/bin/sh\nexit 0\n' } });
    await fx.addPackage('acme-app', '0.9');
    const id = await receive(bytes);
    const deps = pipelineDeps(fx);
    const findings = Array.from({ length: 1500 }, (_, index) => ({
      vulnId: `CVE-2026-${String(10_000 + index)}`,
      severity: 'low' as const,
      cvss: 3.1,
      fixState: 'not-fixed' as const,
      fixVersions: [],
    }));
    deps.vulns.declare({ name: 'acme-app', version: '1.0' }, findings);
    expect(await runPipeline(deps, id)).toEqual({ status: 'pending_review' });
    const [item] = reviewQueue(fx.db, { now: Date.now(), sort: 'age', canSee: () => true });
    const rules = item?.rules ?? [];
    expect(rules.map((rule) => rule.ruleId).sort()).toEqual(['kev', 'maintainer-scripts']);
    const kev = rules.find((rule) => rule.ruleId === 'kev');
    expect(kev?.vulnIds).toHaveLength(1000);
    expect(kev?.vulnCount).toBe(1500);
  });

  it('signale un résumé de politique illisible au lieu de rendre une liste de règles vide', async () => {
    const id = await receiveKnown({ Essential: 'yes' });
    await runPipeline(pipelineDeps(fx), id);
    fx.db
      .prepare('UPDATE scan_run SET summary = \'{"triggered":"x"}\' WHERE package_id = ? AND scanner = \'policy\'')
      .run(id);
    const [item] = reviewQueue(fx.db, { now: Date.now(), sort: 'age', canSee: () => true });
    expect(item?.rules).toBeNull();
  });

  it('applique la politique globale enregistrée en base plutôt que la politique par défaut', async () => {
    const document = { ...DEFAULT_POLICY, defaults: { verdict: 'review' }, rules: [] };
    fx.db
      .prepare("INSERT INTO policy (id, name, document, version, updated_at) VALUES ('p1', 'global', ?, 1, 0)")
      .run(JSON.stringify(document));
    const id = await receiveKnown();
    await runPipeline(pipelineDeps(fx), id);
    expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'default' }]);
  });
});

describe('antivirus', () => {
  it('rejette un paquet dont un flux interne porte le motif, sans levée possible', async () => {
    await fx.addPackage('acme-app', '0.9');
    const bytes = buildDeb({
      control: control(),
      dataFiles: [{ path: './usr/share/acme/piege', data: `avant ${TEST_MARKER} après` }],
    });
    const id = await receive(bytes);
    expect(await runPipeline(pipelineDeps(fx), id)).toEqual({ status: 'rejected', cause: 'malware' });
    const record = findPackageById(fx.db, id);
    expect(record).toMatchObject({ state: 'rejected', rejection: 'malware' });
    expect(canTransition('rejected', 'lift_block', 'malware')).toBe(false);
    expect(scanRuns(id).at(-1)).toEqual({ scanner: 'clamav', status: 'fail' });
    expect(listJobs(fx.db, 'publish')).toEqual([]);
  });

  it('refuse toute analyse tant que les limites de clamd ne sont pas vérifiées', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx, { clamavReady: () => false });
    expect(await codeOf(() => runPipeline(deps, id))).toBe('CLAMAV_LIMITS_UNVERIFIED');
    expect(state(id)).toBe('error');
  });

  it('ne conclut pas « propre » quand l antivirus tombe pendant l analyse (canari en échec, SEC-14)', async () => {
    const id = await receiveKnown();
    let ready = true;
    const deps = pipelineDeps(fx, { clamavReady: () => ready });
    const scan = deps.malware.scan.bind(deps.malware);
    deps.malware.scan = async (data, signal) => {
      const verdict = await scan(data, signal);
      ready = false;
      return verdict;
    };
    expect(await codeOf(() => runPipeline(deps, id))).toBe('CLAMAV_LIMITS_UNVERIFIED');
    expect(state(id)).toBe('error');
    expect(scanRuns(id).at(-1)).toEqual({ scanner: 'clamav', status: 'error' });
    expect(listJobs(fx.db, 'publish')).toEqual([]);
  });

  it('ne conclut pas « propre » quand l antivirus tombe puis revient pendant l analyse (SEC-14)', async () => {
    const id = await receiveKnown();
    let epoch = 1;
    const deps = pipelineDeps(fx, { clamavEpoch: () => epoch });
    const scan = deps.malware.scan.bind(deps.malware);
    deps.malware.scan = async (data, signal) => {
      const verdict = await scan(data, signal);
      // Canari en échec puis rétabli : l'antivirus est de nouveau prêt, mais dans une autre époque.
      epoch = 2;
      return verdict;
    };
    expect(await codeOf(() => runPipeline(deps, id))).toBe('CLAMAV_LIMITS_UNVERIFIED');
    expect(state(id)).toBe('error');
    expect(listJobs(fx.db, 'publish')).toEqual([]);
  });
});

describe('échecs et reprises (fail closed)', () => {
  it('met le paquet en error si l antivirus est indisponible, puis repart de la validation', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    const unavailable = new LockmasterError('CLAMAV_UNAVAILABLE', 'clamd injoignable');
    deps.malware.scan = async () => {
      throw unavailable;
    };
    expect(await codeOf(() => runPipeline(deps, id))).toBe('CLAMAV_UNAVAILABLE');
    expect(state(id)).toBe('error');
    expect(scanRuns(id).at(-1)).toEqual({ scanner: 'clamav', status: 'error' });
    expect(isPermanentFailure(unavailable)).toBe(false);

    const retry = pipelineDeps(fx);
    expect(await runPipeline(retry, id)).toEqual({ status: 'approved', channel: 'stable' });
    const actions = fx.db
      .prepare(
        "SELECT json_extract(details, '$.event') AS event FROM audit_event WHERE action = 'pkg.state' AND target = ?",
      )
      .all(id)
      .map((row) => (row as { event: string }).event);
    expect(actions).toEqual(['start_validation', 'start_scanning', 'fail', 'retry', 'start_scanning', 'policy_allow']);
  });

  it('enregistre un délai de l analyse CVE comme timeout et laisse la file rejouer le job', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    deps.vulns.failure = new LockmasterError('GRYPE_TIMEOUT', 'grype trop long');
    const handler = pipelineJobHandler(deps);
    const job = pipelineJob('job-1', id);
    expect(await codeOf(() => handler(job, new AbortController().signal))).toBe('GRYPE_TIMEOUT');
    expect(state(id)).toBe('error');
    expect(scanRuns(id).at(-1)).toEqual({ scanner: 'grype', status: 'timeout' });
  });

  it('met le paquet en error quand son worker d analyse est tué, sans rejouer le job', async () => {
    const id = await receiveKnown();
    const killed: PackageAnalyzer = {
      parse: async () => {
        throw new LockmasterError('ANALYSIS_CRASHED', 'worker terminé');
      },
      inspect: async () => {
        throw new LockmasterError('ANALYSIS_CRASHED', 'worker terminé');
      },
    };
    const handler = pipelineJobHandler(pipelineDeps(fx, { analyzer: killed }));
    const job = pipelineJob('job-2', id);
    await handler(job, new AbortController().signal);
    expect(state(id)).toBe('error');
    expect(scanRuns(id)).toEqual([{ scanner: 'format', status: 'error' }]);
  });

  it('met le paquet en error quand le worker meurt pendant la lecture des flux internes', async () => {
    const id = await receiveKnown();
    const inner = new InProcessAnalyzer();
    const dying: PackageAnalyzer = {
      parse: (target: AnalysisTarget) => inner.parse(target),
      inspect: async () => {
        throw new LockmasterError('ANALYSIS_TIMEOUT', 'boucle');
      },
    };
    expect(await codeOf(() => runPipeline(pipelineDeps(fx, { analyzer: dying }), id))).toBe('ANALYSIS_TIMEOUT');
    expect(state(id)).toBe('error');
  });

  it('met en error, sans rejouer le job, un paquet qui vise trop de noms', async () => {
    const provides = Array.from({ length: 10_001 }, (_, index) => `n${index}`).join(',');
    const id = await receiveKnown({ Provides: provides });
    const handler = pipelineJobHandler(pipelineDeps(fx));
    await handler(pipelineJob('job-3', id), new AbortController().signal);
    expect(state(id)).toBe('error');
    expect(scanRuns(id).at(-1)).toEqual({ scanner: 'policy', status: 'error' });
  });

  it('reprend un passage interrompu par un redémarrage (état scanning) depuis la validation', async () => {
    const id = await receiveKnown();
    fx.db.prepare("UPDATE package_version SET state = 'validating', validation_started_at = 1 WHERE id = ?").run(id);
    fx.db.prepare("UPDATE package_version SET state = 'scanning' WHERE id = ?").run(id);
    expect(await runPipeline(pipelineDeps(fx), id)).toEqual({ status: 'approved', channel: 'stable' });
  });

  it('ne fait rien pour un paquet déjà décidé (job idempotent)', async () => {
    const id = await receiveKnown();
    await runPipeline(pipelineDeps(fx), id);
    const runs = scanRuns(id).length;
    expect(await runPipeline(pipelineDeps(fx), id)).toEqual({ status: 'skipped', state: 'approved' });
    expect(scanRuns(id)).toHaveLength(runs);
  });

  it('rejette un format invalide au moment de la validation', async () => {
    const id = await receiveKnown();
    const invalid: PackageAnalyzer = {
      parse: async () => {
        const { FormatError } = await import('#formats/common/errors.js');
        throw new FormatError('FORMAT_INVALID', 'format relu invalide');
      },
      inspect: async () => {
        throw new Error('jamais appelé');
      },
    };
    expect(await runPipeline(pipelineDeps(fx, { analyzer: invalid }), id)).toEqual({
      status: 'rejected',
      cause: 'format',
    });
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'format' });
  });
});

describe('faits relus en base et dans l analyse CVE', () => {
  const REVIEWER = '01KDH0000000000000000000RV';
  const HIGH = { vulnId: 'CVE-2026-0003', severity: 'critical', cvss: 9.1, fixState: 'fixed', fixVersions: ['2'] };

  function waiverBy(createdBy: string): void {
    fx.db
      .prepare(
        "INSERT INTO waiver (id, vuln_id, package_name, repo_id, reason, created_by, expires_at) VALUES (?, 'CVE-2026-0003', 'acme-app', NULL, 'exception motivée', ?, ?)",
      )
      .run(`w-${createdBy}`, createdBy, Date.now() + 86_400_000);
  }

  async function criticalPackage(): Promise<{ id: string; deps: ReturnType<typeof pipelineDeps> }> {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    deps.vulns.declare({ name: 'acme-app', version: '1.0' }, [HIGH as Parameters<typeof deps.vulns.declare>[1][0]]);
    return { id, deps };
  }

  beforeEach(() => {
    createLocalAccount(fx.db, { id: REVIEWER, username: 'revue', passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
  });

  it('ignore le waiver créé par le déposant du paquet (4 yeux)', async () => {
    waiverBy(UPLOADER.userId);
    const { id, deps } = await criticalPackage();
    await runPipeline(deps, id);
    expect(decisions(id)).toEqual([{ verdict: 'block', rule_id: 'critical-fixable' }]);
  });

  it('applique le waiver créé par un autre compte', async () => {
    waiverBy(REVIEWER);
    const { id, deps } = await criticalPackage();
    expect(await runPipeline(deps, id)).toEqual({ status: 'approved', channel: 'stable' });
  });

  it('applique le waiver du déposant quand review.allow_self_approval vaut 1', async () => {
    fx.db.prepare("INSERT INTO setting (key, value, updated_at) VALUES ('review.allow_self_approval', '1', 0)").run();
    waiverBy(UPLOADER.userId);
    const { id, deps } = await criticalPackage();
    expect(await runPipeline(deps, id)).toEqual({ status: 'approved', channel: 'stable' });
  });

  it('envoie en revue un paquet d une distribution en fin de vie selon l analyse CVE (distro-eol)', async () => {
    const id = await receiveKnown();
    const deps = pipelineDeps(fx);
    const scan = deps.vulns.scan.bind(deps.vulns);
    deps.vulns.scan = async (sbom, signal) => ({ ...(await scan(sbom, signal)), distroEndOfLife: true });
    expect(await runPipeline(deps, id)).toEqual({ status: 'pending_review' });
    expect(decisions(id)).toEqual([{ verdict: 'review', rule_id: 'distro-eol' }]);
  });
});
