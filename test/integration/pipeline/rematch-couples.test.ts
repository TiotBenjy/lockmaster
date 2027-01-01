import { describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { findPackageById } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { PolicyDocument } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { runRematch } from '#pipeline/rematch.js';
import type { RematchRetirement } from '#pipeline/rematch.types.js';
import { listRematchFailures } from '#pipeline/rematch-report.js';
import { transitionPackage } from '#pipeline/transition.js';
import {
  approvedAfterReview,
  approvedByPolicy,
  declareKevCve,
  fx,
  KEV_CVE,
  rematchDeps,
  systemIds,
  TransitionRetirer,
  useRematchFixture,
  vulns,
} from '#test/helpers/rematch.js';

// Re-matching, couples règle-vulnérabilité (docs/04 §5) : un couple n'est accepté que s'il était enregistré à
// un verdict au moins aussi sévère et sans passer de présumé à certain ; la certitude se juge couple par
// couple ; l'ensemble complet des couples est comparé ; un retrait exige un motif certain hors fin de vie, et
// reste plafonné par passage.

useRematchFixture();

function setPolicy(policy: PolicyDocument): void {
  fx.db
    .prepare(
      "INSERT INTO policy (id, name, document, version, updated_at) VALUES ('p1', 'global', ?, 1, 0) ON CONFLICT(name) DO UPDATE SET document = excluded.document",
    )
    .run(JSON.stringify(policy));
}

const setKevFreshness = (fetchedAt: number) =>
  fx.db.prepare("UPDATE feed_state SET fetched_at = ? WHERE name = 'kev'").run(fetchedAt);

function lowFinding(vulnId: string) {
  return { vulnId, severity: 'low' as const, cvss: 3.1, fixState: 'not-fixed' as const, fixVersions: [] };
}

function retirement(retirer: TransitionRetirer): RematchRetirement {
  return { actionFor: () => 'retire', retirer };
}

describe('verdict et certitude des couples acceptés', () => {
  it('KEV périmé à l approbation puis confirmé : aggravation notifiée', async () => {
    declareKevCve('acme-new');
    setKevFreshness(0);
    await approvedAfterReview();
    setKevFreshness(Date.now());
    const deps = rematchDeps();

    expect(await runRematch(deps)).toMatchObject({ escalated: 1 });
    expect(deps.escalations).toEqual([
      expect.objectContaining({ to: 'block', unaccepted: [{ ruleId: 'kev', vulnIds: [KEV_CVE], vulnCount: 1 }] }),
    ]);
  });

  it('KEV périmé à l approbation puis confirmé : retrait sous retire', async () => {
    declareKevCve('acme-new');
    setKevFreshness(0);
    const id = await approvedAfterReview();
    setKevFreshness(Date.now());
    const retirer = new TransitionRetirer();

    expect(await runRematch(rematchDeps({ retirement: retirement(retirer) }))).toMatchObject({ retired: 1 });
    expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
  });

  it('déjà notifié sur un flux périmé, puis confirmé : la confirmation est notifiée', async () => {
    await approvedByPolicy();
    declareKevCve('acme-app');
    setKevFreshness(0);
    const presumed = rematchDeps();
    expect(await runRematch(presumed)).toMatchObject({ escalated: 1 });
    expect(presumed.escalations).toEqual([expect.objectContaining({ to: 'review' })]);
    setKevFreshness(Date.now());
    const confirmed = rematchDeps();

    expect(await runRematch(confirmed)).toMatchObject({ escalated: 1 });
    expect(confirmed.escalations).toEqual([expect.objectContaining({ from: 'review', to: 'block' })]);
  });

  it('règle durcie sous le même identifiant (warn -> block) : aggravation', async () => {
    const rule = (verdict: 'warn' | 'block') => ({ id: 'low-sev', when: { severity: ['low' as const] }, verdict });
    setPolicy({ ...DEFAULT_POLICY, rules: [rule('warn')] });
    vulns.declare({ name: 'acme-app', version: '1.0' }, [
      { vulnId: 'CVE-2027-0003', severity: 'low', cvss: 3.1, fixState: 'not-fixed', fixVersions: [] },
    ]);
    await approvedByPolicy();
    setPolicy({ ...DEFAULT_POLICY, rules: [rule('block')] });

    expect(await runRematch(rematchDeps())).toMatchObject({ escalated: 1 });
  });
  it('règle durcie sous le même identifiant (review -> block), fait certain : aggravation', async () => {
    const rule = (verdict: 'review' | 'block') => ({ id: 'low-sev', when: { severity: ['low' as const] }, verdict });
    setPolicy({ ...DEFAULT_POLICY, rules: [rule('review')] });
    vulns.declare({ name: 'acme-new', version: '1.0' }, [lowFinding('CVE-2027-0003')]);
    await approvedAfterReview();
    setPolicy({ ...DEFAULT_POLICY, rules: [rule('block')] });
    const deps = rematchDeps();

    expect(await runRematch(deps)).toMatchObject({ escalated: 1 });
    expect(deps.escalations).toEqual([expect.objectContaining({ from: 'review', to: 'block' })]);
  });

  it('règle de revue présumée (EPSS périmé) à l approbation, puis certaine : confirmation notifiée', async () => {
    setPolicy({ ...DEFAULT_POLICY, rules: [{ id: 'exploited', when: { epss_gte: 0.5 }, verdict: 'review' }] });
    fx.db.prepare("INSERT INTO feed_state (name, version, fetched_at) VALUES ('epss', '1', 0)").run();
    fx.db.prepare("INSERT INTO epss (cve_id, score, percentile) VALUES ('CVE-2027-0010', 0.9, 0.99)").run();
    vulns.declare({ name: 'acme-new', version: '1.0' }, [lowFinding('CVE-2027-0010')]);
    await approvedAfterReview();
    fx.db.prepare("UPDATE feed_state SET fetched_at = ? WHERE name = 'epss'").run(Date.now());
    const deps = rematchDeps();

    expect(await runRematch(deps)).toMatchObject({ escalated: 1 });
    expect(deps.escalations).toEqual([
      expect.objectContaining({
        to: 'review',
        unaccepted: [{ ruleId: 'exploited', vulnIds: ['CVE-2027-0010'], vulnCount: 1 }],
      }),
    ]);
  });
});

describe('certitude par couple', () => {
  it('règle certaine par une CVE acceptée, nouvelle CVE à fait inconnu : notifiée, jamais retirée', async () => {
    setPolicy({ ...DEFAULT_POLICY, rules: [{ id: 'exploited', when: { epss_gte: 0.5 }, verdict: 'review' }] });
    fx.db.prepare("INSERT INTO feed_state (name, version, fetched_at) VALUES ('epss', '1', ?)").run(Date.now());
    fx.db.prepare("INSERT INTO epss (cve_id, score, percentile) VALUES ('CVE-2027-0010', 0.9, 0.99)").run();
    const finding = (vulnId: string) => ({
      vulnId,
      severity: 'low' as const,
      cvss: 3.1,
      fixState: 'not-fixed' as const,
      fixVersions: [],
    });
    vulns.declare({ name: 'acme-new', version: '1.0' }, [finding('CVE-2027-0010')]);
    const id = await approvedAfterReview();
    vulns.declare({ name: 'acme-new', version: '1.0' }, [finding('CVE-2027-0010'), finding('CVE-2027-0011')]);
    const retirer = new TransitionRetirer();
    const deps = rematchDeps({ retirement: retirement(retirer) });

    expect(await runRematch(deps)).toMatchObject({ escalated: 1, retired: 0 });
    expect(deps.escalations).toEqual([
      expect.objectContaining({
        action: 'notify',
        unaccepted: [{ ruleId: 'exploited', vulnIds: ['CVE-2027-0011'], vulnCount: 1 }],
      }),
    ]);
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });
});

describe('ensemble complet des couples', () => {
  it('plus de 1000 CVE sous une règle acceptée : ni retrait ni nouvelle notification', async () => {
    const findings = Array.from({ length: 1001 }, (_, index) => ({
      vulnId: `CVE-2027-${String(10_000 + index)}`,
      severity: 'critical' as const,
      cvss: 9.8,
      fixState: 'not-fixed' as const,
      fixVersions: [],
    }));
    vulns.declare({ name: 'acme-new', version: '1.0' }, findings);
    const id = await approvedAfterReview();
    const retirer = new TransitionRetirer();

    for (let pass = 0; pass < 2; pass++) {
      expect(await runRematch(rematchDeps({ retirement: retirement(retirer) }))).toMatchObject({
        escalated: 0,
        retired: 0,
      });
    }
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });
});

describe('retrait borné', () => {
  it('fin de vie de la distribution déclarée par la base : notifiée, jamais retirée', async () => {
    const id = await approvedByPolicy();
    vulns.endOfLife = true;
    const retirer = new TransitionRetirer();
    const deps = rematchDeps({ retirement: retirement(retirer) });

    expect(await runRematch(deps)).toMatchObject({ escalated: 1, retired: 0 });
    expect(deps.escalations).toEqual([expect.objectContaining({ action: 'notify' })]);
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });

  it('fin de vie sur deux passages : une seule notification par paquet, toujours listée, jamais retirée', async () => {
    const first = await approvedByPolicy('acme-app');
    const second = await approvedByPolicy('acme-other');
    vulns.endOfLife = true;
    const retirer = new TransitionRetirer();
    const passes = [rematchDeps({ retirement: retirement(retirer) }), rematchDeps({ retirement: retirement(retirer) })];

    for (const deps of passes) await runRematch(deps);

    const notified = passes.map((deps) => deps.escalations.map((escalation) => escalation.packageId).sort());
    expect(notified).toEqual([[first, second].sort(), []]);
    expect(fx.db.prepare('SELECT count(*) AS n FROM rematch_escalation').get()).toEqual({ n: 2 });
    expect([first, second].map((id) => findPackageById(fx.db, id)?.state)).toEqual(['approved', 'approved']);
  });

  it('au-delà du plafond de retraits du passage, le job cesse de retirer et notifie', async () => {
    const first = await approvedByPolicy('acme-app');
    const second = await approvedByPolicy('acme-other');
    declareKevCve('acme-app');
    declareKevCve('acme-other');
    const retirer = new TransitionRetirer();
    const deps = rematchDeps({ retirement: retirement(retirer), maxRetirementsPerDay: 1 });

    expect(await runRematch(deps)).toMatchObject({ escalated: 2, retired: 1, retireCapped: 1 });
    const states = [first, second].map((id) => findPackageById(fx.db, id)?.state).sort();
    expect(states).toEqual(['approved', 'pending_review']);
    expect(deps.escalations.map((escalation) => escalation.action).sort()).toEqual(['notify', 'retire']);
    expect(deps.logs.lines).toContainEqual(expect.objectContaining({ event: 'cve.rematch.retire_capped' }));
  });
});

describe('garde d horloge et observateur', () => {
  it('un passage daté exactement de l approbation n écrit rien', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const updatedAt = findPackageById(fx.db, id)?.updatedAt ?? 0;

    const summary = await runRematch(rematchDeps({ clock: { now: () => new Date(updatedAt) } }));

    expect(summary).toMatchObject({ skipped: 1, escalated: 0 });
  });

  it('une exception de l observateur après validation n est pas un échec du paquet', async () => {
    await approvedByPolicy();
    declareKevCve('acme-app');
    const throwing = () => {
      throw new Error('observateur en panne');
    };
    const deps = rematchDeps({ observer: { escalated: throwing, failed: throwing } });

    expect(await runRematch(deps)).toMatchObject({ escalated: 1, failed: 0 });
    expect(deps.logs.lines).toContainEqual(expect.objectContaining({ event: 'cve.rematch.observer_failed' }));
  });
});

describe('séries d échecs', () => {
  it('fermée quand le paquet n est plus approuvé', async () => {
    const id = await approvedByPolicy();
    vulns.failFor({ name: 'acme-app', version: '1.0' }, new LockmasterError('GRYPE_BAD_OUTPUT', 'sortie'));
    await runRematch(rematchDeps());
    expect(listRematchFailures(fx.db, { canSee: () => true, limit: 10 }).items).toHaveLength(1);
    const decision = { verdict: 'review' as const, ruleId: 'kev', reason: 'retrait manuel' };
    tx(fx.db, (t) =>
      transitionPackage(
        t,
        { recorder: new SqliteAuditLog(fx.db), newId: systemIds() },
        { packageId: id, event: 'rematch_retire', actor: 'system', now: Date.now(), decision },
      ),
    );

    await runRematch(rematchDeps());

    expect(fx.db.prepare('SELECT count(*) AS n FROM rematch_failure').get()).toEqual({ n: 0 });
    const closed = fx.db
      .prepare("SELECT details FROM audit_event WHERE action = 'pkg.rematch_recovered' AND target = ?")
      .all(id) as { details: string }[];
    expect(closed.map((row) => JSON.parse(row.details))).toEqual([{ reason: 'not_approved' }]);
  });
});
