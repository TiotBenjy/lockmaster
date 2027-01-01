import { describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { AuditRecorder } from '#audit/types.js';
import { rematchRetirement } from '#cli/commands/serve-rematch.js';
import { findPackageById } from '#db/repos/packages.js';
import { latestFindings } from '#db/repos/review.js';
import { insertWaiver } from '#db/repos/waivers.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { JobRunner } from '#jobs/runner.js';
import { runRematch } from '#pipeline/rematch.js';
import type { RematchRetirement, RematchRetirer } from '#pipeline/rematch.types.js';
import { listRematchEscalations, listRematchFailures } from '#pipeline/rematch-report.js';
import { decidePackage } from '#pipeline/review.js';
import { transitionPackage } from '#pipeline/transition.js';
import { PUBLISH_JOB_KIND, publishJobHandler } from '#publish/job.js';
import { RETIRE_JOB_KIND, retireJobHandler } from '#publish/retire-job.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import type { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testDeps } from '#test/helpers/deps.js';
import {
  approvedAfterReview,
  approvedByPolicy,
  audits,
  decisions,
  declareCritical,
  declareKevCve,
  fx,
  HOUR,
  KEV_CVE,
  REASON,
  REVIEWER,
  rematchDeps,
  SECURITY,
  systemIds,
  TransitionRetirer,
  UPLOADER,
  useRematchFixture,
  verdicts,
  vulns,
  written,
} from '#test/helpers/rematch.js';

// Re-matching quotidien (docs/04 §5) : paquets approuvés par le vrai pipeline, réanalysés par le faux Grype
// avec une base qui change. Aggravation notifiée (paquet toujours publié) ou retrait, décision et audit dans
// la transaction, idempotence, waivers, échec d'analyse signalé sans changement d'état.

useRematchFixture();

describe('aggravation notifiée (option notify, défaut)', () => {
  it('nouvelle CVE bloquante : décision, audit et notification, paquet toujours publié', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const deps = rematchDeps();

    const summary = await runRematch(deps);

    expect(summary).toMatchObject({ checked: 1, escalated: 1, changed: 0, retired: 0, failed: 0 });
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(decisions(id)).toEqual([
      { verdict: 'allow', source: 'policy', rule_id: 'default' },
      { verdict: 'block', source: 'policy', rule_id: 'kev' },
    ]);
    expect(latestFindings(fx.db, id)).toEqual([expect.objectContaining({ vulnId: KEV_CVE, inKev: true })]);
    const [audit] = audits('pkg.rematch_escalated');
    expect(audit).toMatchObject({ from: 'allow', to: 'block', action: 'notify', rule: 'kev' });
    expect(audit?.['rules']).toEqual([{ ruleId: 'kev', vulnIds: [KEV_CVE], vulnCount: 1 }]);
    expect(deps.escalations).toEqual([
      expect.objectContaining({ packageId: id, name: 'acme-app', from: 'allow', to: 'block', action: 'notify' }),
    ]);
    expect(deps.logs.lines).toContainEqual(expect.objectContaining({ event: 'cve.rematch.escalated', packageId: id }));
    expect(audits('cve.rematch')).toEqual([expect.objectContaining({ checked: 1, escalated: 1, failed: 0 })]);
  });

  it('expose l aggravation dans la lecture des nouveaux CVE bloquants du catalogue publié', async () => {
    const id = await approvedByPolicy();
    await approvedByPolicy('acme-other');
    declareKevCve('acme-app');
    await runRematch(rematchDeps());

    expect(listRematchEscalations(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([
      expect.objectContaining({
        packageId: id,
        repo: fx.repoName,
        name: 'acme-app',
        version: '1.0',
        verdict: 'block',
        unaccepted: [{ ruleId: 'kev', vulnIds: [KEV_CVE], vulnCount: 1 }],
      }),
    ]);
    expect(listRematchEscalations(fx.db, { canSee: () => false, limit: 100 }).items).toEqual([]);
  });

  it('idempotent : un second passage sans changement n écrit ni décision, ni analyse, ni notification', async () => {
    await approvedByPolicy();
    declareKevCve('acme-app');
    await runRematch(rematchDeps());
    const before = written();

    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ checked: 1, escalated: 0, changed: 0 });

    expect(written()).toEqual(before);
    expect(audits('pkg.rematch_escalated')).toHaveLength(1);
    expect(deps.escalations).toEqual([]);
  });

  it('une aggravation de plus (review -> block) est notifiée à nouveau', async () => {
    const id = await approvedByPolicy();
    declareCritical('acme-app');
    await runRematch(rematchDeps());
    declareKevCve('acme-app');

    const deps = rematchDeps();
    await runRematch(deps);

    expect(verdicts(id)).toEqual(['allow', 'review', 'block']);
    expect(deps.escalations).toEqual([expect.objectContaining({ from: 'review', to: 'block' })]);
  });

  it('CVE disparue : décision adoucie enregistrée, aucun retour automatique ni notification', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    await runRematch(rematchDeps());
    vulns.declare({ name: 'acme-app', version: '1.0' }, []);

    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ changed: 1, escalated: 0 });

    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(verdicts(id)).toEqual(['allow', 'block', 'allow']);
    expect(audits('pkg.rematch_verdict')).toEqual([expect.objectContaining({ from: 'block', to: 'allow' })]);
    expect(deps.escalations).toEqual([]);
    expect(latestFindings(fx.db, id)).toEqual([]);
    expect(listRematchEscalations(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([]);
  });

  it('un waiver créé par le déposant ne neutralise rien (4 yeux)', async () => {
    await approvedByPolicy();
    declareKevCve('acme-app');
    tx(fx.db, (t) =>
      insertWaiver(t, {
        id: 'waiver-self',
        vulnId: KEV_CVE,
        packageName: 'acme-app',
        repoId: null,
        reason: REASON,
        createdBy: UPLOADER.userId,
        expiresAt: Date.now() + 30 * 24 * HOUR,
      }),
    );
    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 1 });
  });

  it('borne l audit d une aggravation aux identifiants longs et nombreux, puis reste stable', async () => {
    await approvedByPolicy();
    const ids = Array.from({ length: 40 }, (_, index) => `CVE-2027-${String(1000 + index)}-${'x'.repeat(110)}`);
    for (const vulnId of ids) fx.db.prepare('INSERT INTO kev (cve_id) VALUES (?)').run(vulnId);
    const findings = ids.map((vulnId) => ({
      vulnId,
      severity: 'low' as const,
      cvss: 3.1,
      fixState: 'not-fixed' as const,
      fixVersions: [],
    }));
    vulns.declare({ name: 'acme-app', version: '1.0' }, findings);
    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 1, failed: 0 });
    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 0, changed: 0, failed: 0 });
  });

  it('un waiver actif d un autre compte que le déposant neutralise la nouvelle CVE', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    tx(fx.db, (t) =>
      insertWaiver(t, {
        id: 'waiver-1',
        vulnId: KEV_CVE,
        packageName: 'acme-app',
        repoId: null,
        reason: REASON,
        createdBy: SECURITY,
        expiresAt: Date.now() + 30 * 24 * HOUR,
      }),
    );

    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ escalated: 0, changed: 0 });
    expect(decisions(id)).toHaveLength(1);
    expect(deps.escalations).toEqual([]);
  });
});

describe('paquet approuvé par un humain après une revue', () => {
  it('rejoue les règles intégrées de l admission : sans nouvelle CVE, rien ne change', async () => {
    const id = await approvedAfterReview();
    const before = written();
    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ escalated: 0, changed: 0 });
    expect(deps.escalations).toEqual([]);
    expect(verdicts(id)).toEqual(['review', 'allow']);
    expect(listRematchEscalations(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([]);
    expect(written().decisions).toBe(before.decisions);
  });

  it('une nouvelle CVE de niveau review l aggrave, au même verdict que l approbation', async () => {
    const id = await approvedAfterReview();
    declareCritical('acme-new');
    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ escalated: 1 });
    expect(deps.escalations).toEqual([
      expect.objectContaining({
        from: 'review',
        to: 'review',
        unaccepted: [{ ruleId: 'critical', vulnIds: ['CVE-2027-0002'], vulnCount: 1 }],
      }),
    ]);
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(listRematchEscalations(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([
      expect.objectContaining({
        packageId: id,
        verdict: 'review',
        unaccepted: [{ ruleId: 'critical', vulnIds: ['CVE-2027-0002'], vulnCount: 1 }],
      }),
    ]);
    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 0 });
  });

  it('block l aggrave', async () => {
    await approvedAfterReview();
    declareKevCve('acme-new');
    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ escalated: 1 });
    expect(deps.escalations).toEqual([expect.objectContaining({ from: 'review', to: 'block' })]);
  });
});

describe('échec de l analyse', () => {
  it('laisse l état inchangé, signale l échec et poursuit avec les autres paquets', async () => {
    const failing = await approvedByPolicy();
    const other = await approvedByPolicy('acme-other');
    declareKevCve('acme-app');
    declareKevCve('acme-other');
    vulns.failFor({ name: 'acme-app', version: '1.0' }, new LockmasterError('GRYPE_TIMEOUT', 'délai'));
    const before = decisions(failing);

    const deps = rematchDeps();
    const summary = await runRematch(deps);

    expect(summary).toMatchObject({ checked: 2, escalated: 1, failed: 1 });
    expect(summary.failures).toEqual([{ packageId: failing, code: 'GRYPE_TIMEOUT' }]);
    expect(findPackageById(fx.db, failing)?.state).toBe('approved');
    expect(decisions(failing)).toEqual(before);
    expect(findPackageById(fx.db, other)?.state).toBe('approved');
    expect(deps.logs.lines).toContainEqual(
      expect.objectContaining({ event: 'cve.rematch.failed', packageId: failing, code: 'GRYPE_TIMEOUT' }),
    );
    expect(audits('cve.rematch')).toEqual([
      expect.objectContaining({ failed: 1, failures: [{ packageId: failing, code: 'GRYPE_TIMEOUT' }] }),
    ]);
  });

  it('un échec propre au paquet est audité et signalé une fois par série, et listé jusqu à la reprise', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    vulns.failFor({ name: 'acme-app', version: '1.0' }, new LockmasterError('GRYPE_BAD_OUTPUT', 'sortie'));
    const first = rematchDeps();
    await runRematch(first);
    const second = rematchDeps();
    await runRematch(second);

    expect(audits('pkg.rematch_failed')).toEqual([{ code: 'GRYPE_BAD_OUTPUT' }]);
    expect(first.failures).toEqual([expect.objectContaining({ packageId: id, code: 'GRYPE_BAD_OUTPUT' })]);
    expect(second.failures).toEqual([]);
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(listRematchFailures(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([
      expect.objectContaining({ packageId: id, repo: fx.repoName, code: 'GRYPE_BAD_OUTPUT' }),
    ]);
    expect(listRematchFailures(fx.db, { canSee: () => false, limit: 100 }).items).toEqual([]);

    vulns.failFor({ name: 'acme-app', version: '1.0' }, undefined);
    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 1, failed: 0 });
    expect(audits('pkg.rematch_recovered')).toHaveLength(1);
    expect(listRematchFailures(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([]);
  });

  it('une panne de l analyseur commune à tous les paquets n est pas auditée paquet par paquet', async () => {
    await approvedByPolicy();
    vulns.failure = new LockmasterError('GRYPE_UNAVAILABLE', 'absent');
    const deps = rematchDeps();
    expect(await runRematch(deps)).toMatchObject({ failed: 1 });
    vulns.failure = undefined;
    expect(audits('pkg.rematch_failed')).toEqual([]);
    expect(deps.failures).toEqual([]);
    expect(listRematchFailures(fx.db, { canSee: () => true, limit: 100 }).items).toEqual([]);
  });

  it('rejouable : le passage suivant traite le paquet une fois l analyseur rétabli', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    vulns.failFor({ name: 'acme-app', version: '1.0' }, new LockmasterError('GRYPE_UNAVAILABLE', 'absent'));
    await runRematch(rematchDeps());
    vulns.failFor({ name: 'acme-app', version: '1.0' }, undefined);

    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 1, failed: 0 });
    expect(verdicts(id)).toEqual(['allow', 'block']);
  });
});

describe('option retire', () => {
  function retirement(retirer: RematchRetirer): RematchRetirement {
    return { actionFor: (_policy, repoName) => (repoName === fx.repoName ? 'retire' : 'notify'), retirer };
  }

  it('confie le retrait au RematchRetirer avec la décision aggravée, dans la transaction', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const retirer = new TransitionRetirer();
    const deps = rematchDeps({ retirement: retirement(retirer) });

    expect(await runRematch(deps)).toMatchObject({ escalated: 1, retired: 1 });

    expect(retirer.requests).toEqual([
      expect.objectContaining({
        packageId: id,
        decision: expect.objectContaining({ verdict: 'block', ruleId: 'kev' }),
      }),
    ]);
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
    expect(verdicts(id)).toEqual(['allow', 'block']);
    expect(audits('pkg.rematch_escalated')).toEqual([expect.objectContaining({ action: 'retire' })]);
    expect(deps.escalations).toEqual([expect.objectContaining({ action: 'retire' })]);
  });

  it('un paquet retiré n est plus réanalysé : pas de retour automatique en publication', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    await runRematch(rematchDeps({ retirement: retirement(new TransitionRetirer()) }));
    vulns.declare({ name: 'acme-app', version: '1.0' }, []);

    expect(await runRematch(rematchDeps())).toMatchObject({ checked: 0 });
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });

  it('de bout en bout : on_rematch = retire, paquet en revue, absent de la génération suivante', async () => {
    const policy = { ...DEFAULT_POLICY, overrides: { repos: { [fx.repoName]: { on_rematch: 'retire' } } } };
    fx.db
      .prepare("INSERT INTO policy (id, name, document, version, updated_at) VALUES ('p1', 'global', ?, 1, 0)")
      .run(JSON.stringify(policy));
    const target = new MemoryTarget('memoire');
    const publishDeps = fx.deps([target]);
    const ids = systemIds();
    const handlers = {
      [PUBLISH_JOB_KIND]: publishJobHandler(publishDeps, ids),
      [RETIRE_JOB_KIND]: retireJobHandler(publishDeps, ids),
    };
    // Les jobs du re-matching sont datés de son horloge, en avance d'une heure par passage (rematchDeps).
    const clock = { now: () => new Date(Date.now() + 24 * HOUR) };
    const jobs = new JobRunner({ db: fx.db, clock, logger: testDeps().logger, handlers });
    const id = await approvedByPolicy();
    await jobs.drain();
    const channel = fx.db
      .prepare(
        'SELECT c.name FROM channel c JOIN repository r ON r.id = c.repo_id WHERE r.name = ? AND c.promote_from IS NULL',
      )
      .pluck()
      .get(fx.repoName) as string;
    const index = async () => {
      const bytes = await target.readPublic(`apt/${fx.repoName}/dists/${channel}/main/binary-amd64/Packages`);
      return new TextDecoder().decode(bytes ?? new Uint8Array());
    };
    expect(await index()).toContain('Package: acme-app');

    declareKevCve('acme-app');
    const recorder = new SqliteAuditLog(fx.db);
    const deps = rematchDeps({ recorder, retirement: rematchRetirement({ recorder, newId: ids }) });
    expect(await runRematch(deps)).toMatchObject({ escalated: 1, retired: 1 });

    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
    const queued = fx.db
      .prepare("SELECT kind FROM job WHERE state = 'queued' AND kind IN (?, ?) ORDER BY kind")
      .pluck()
      .all(PUBLISH_JOB_KIND, RETIRE_JOB_KIND);
    expect(queued).toEqual([PUBLISH_JOB_KIND, RETIRE_JOB_KIND]);
    expect(audits('pkg.retire')).toEqual([expect.objectContaining({ cause: 'cve', to: 'pending_review' })]);
    await jobs.drain();
    expect(await index()).not.toContain('acme-app');
  });

  it('une aggravation présumée (catalogue KEV périmé) est notifiée, jamais retirée', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    fx.db.prepare("UPDATE feed_state SET fetched_at = 0 WHERE name = 'kev'").run();
    const retirer = new TransitionRetirer();
    const deps = rematchDeps({ retirement: retirement(retirer) });

    expect(await runRematch(deps)).toMatchObject({ escalated: 1, retired: 0 });

    expect(retirer.requests).toEqual([]);
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
    expect(deps.escalations).toEqual([expect.objectContaining({ action: 'notify', to: 'review' })]);
  });

  it('un retrait en échec n écrit rien et sera repris au passage suivant', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const retirer = new TransitionRetirer();
    retirer.failure = new LockmasterError('PUBLISH_FAILED', 'échec');
    const before = written();

    const summary = await runRematch(rematchDeps({ retirement: retirement(retirer) }));

    expect(summary).toMatchObject({ failed: 1, retired: 0, escalated: 0 });
    expect(written()).toEqual(before);
    expect(audits('pkg.rematch_escalated')).toEqual([]);
    retirer.failure = undefined;
    expect(await runRematch(rematchDeps({ retirement: retirement(retirer) }))).toMatchObject({ retired: 1 });
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });
});

describe('concurrence', () => {
  it('un paquet retiré puis réapprouvé pendant l analyse n est pas touché', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const reapprove = () => {
      const deps = { recorder: new SqliteAuditLog(fx.db), newId: systemIds() };
      const decision = { verdict: 'review' as const, ruleId: 'kev', reason: 'retrait manuel' };
      tx(fx.db, (t) =>
        transitionPackage(t, deps, {
          packageId: id,
          event: 'rematch_retire',
          actor: 'system',
          now: Date.now(),
          decision,
        }),
      );
      const author = { accountId: REVIEWER, actor: REVIEWER, ip: null };
      decidePackage(
        { db: fx.db, ...deps },
        { packageId: id, verdict: 'allow', reason: REASON, author, now: Date.now() },
      );
    };
    const racing = {
      scan: async (sbom: Parameters<FakeVulnScanner['scan']>[0], signal?: AbortSignal) => {
        reapprove();
        return vulns.scan(sbom, signal);
      },
      dbStatus: (signal?: AbortSignal) => vulns.dbStatus(signal),
    };
    const before = written();

    expect(await runRematch(rematchDeps({ vulns: racing }))).toMatchObject({ skipped: 1, escalated: 0 });

    expect(written().scans).toBe(before.scans);
    expect(audits('pkg.rematch_escalated')).toEqual([]);
  });
});

describe('audit dans la transaction (invariant 9)', () => {
  it('un audit refusé annule constats, analyses et décision', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const real = new SqliteAuditLog(fx.db);
    const recorder: AuditRecorder = {
      record(t, event) {
        if (event.action === 'pkg.rematch_escalated') throw new Error('audit indisponible');
        return real.record(t, event);
      },
    };
    const before = written();

    expect(await runRematch(rematchDeps({ recorder }))).toMatchObject({ failed: 1, escalated: 0 });

    expect(written()).toEqual(before);
    expect(decisions(id)).toHaveLength(1);
  });
});

describe('arrêt du processus', () => {
  it('un passage annulé s arrête sans bilan : le job sera repris au démarrage suivant', async () => {
    await approvedByPolicy();
    declareKevCve('acme-app');
    const before = written();

    await expect(runRematch(rematchDeps(), AbortSignal.abort())).rejects.toMatchObject({ code: 'REMATCH_ABORTED' });

    expect(written()).toEqual(before);
    expect(audits('cve.rematch')).toEqual([]);
  });
});
