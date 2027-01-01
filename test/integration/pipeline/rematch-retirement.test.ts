import { describe, expect, it } from 'vitest';
import { findPackageById } from '#db/repos/packages.js';
import { LockmasterError } from '#domain/errors.js';
import { runRematch } from '#pipeline/rematch.js';
import type { RematchRetirement } from '#pipeline/rematch.types.js';
import { listRematchEscalations } from '#pipeline/rematch-report.js';
import {
  approvedAfterReview,
  approvedByPolicy,
  declareKevCve,
  fx,
  HOUR,
  rematchDeps,
  TransitionRetirer,
  useRematchFixture,
} from '#test/helpers/rematch.js';

// Plafond des retraits automatiques du re-matching (docs/04 §5) : compté sur 24 heures glissantes en base,
// il tient quels que soient le nombre de passages, leurs rejeux et les redémarrages.

useRematchFixture();

function retirement(): RematchRetirement {
  return { actionFor: () => 'retire', retirer: new TransitionRetirer() };
}

const states = (ids: readonly string[]) => ids.map((id) => findPackageById(fx.db, id)?.state).sort();

async function twoKevPackages(): Promise<string[]> {
  const ids = [await approvedByPolicy('acme-app'), await approvedByPolicy('acme-other')];
  declareKevCve('acme-app');
  declareKevCve('acme-other');
  return ids;
}

describe('plafond sur 24 heures glissantes', () => {
  it('deux passages consécutifs avec un plafond de 1 : un seul retrait', async () => {
    const ids = await twoKevPackages();

    const first = await runRematch(rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 1 }));
    const second = await runRematch(rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 1 }));

    expect([first.retired, second.retired]).toEqual([1, 0]);
    expect(states(ids)).toEqual(['approved', 'pending_review']);
  });

  it('un passage rejoué après une interruption ne repart pas de zéro', async () => {
    const ids = await twoKevPackages();
    const abort = new AbortController();
    const interrupted = rematchDeps({
      retirement: retirement(),
      maxRetirementsPerDay: 1,
      observer: { escalated: () => abort.abort(), failed: () => undefined },
    });
    await expect(runRematch(interrupted, abort.signal)).rejects.toBeInstanceOf(LockmasterError);

    const replay = await runRematch(rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 1 }));

    expect(replay.retired).toBe(0);
    expect(states(ids)).toEqual(['approved', 'pending_review']);
  });

  it('les retraits reprennent une fois la fenêtre de 24 heures passée', async () => {
    const ids = await twoKevPackages();
    await runRematch(rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 1 }));
    const later = Date.now() + 30 * HOUR;

    const next = rematchDeps({
      retirement: retirement(),
      maxRetirementsPerDay: 1,
      clock: { now: () => new Date(later) },
    });

    expect(await runRematch(next)).toMatchObject({ retired: 1 });
    expect(states(ids)).toEqual(['pending_review', 'pending_review']);
  });
});

describe('aggravation retenue par le plafond', () => {
  it('deux passages plafonnés : une seule notification', async () => {
    const id = await approvedByPolicy();
    declareKevCve('acme-app');
    const firstPass = rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 0 });
    const secondPass = rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 0 });
    const reported = () => listRematchEscalations(fx.db, { canSee: () => true, limit: 100 }).items;

    await runRematch(firstPass);
    // Retenu par le plafond, le paquet reste publié : le rapport le montre jusqu'à son retrait.
    expect(reported()).toEqual([expect.objectContaining({ packageId: id, verdict: 'block' })]);
    await runRematch(secondPass);

    expect([firstPass.escalations.length, secondPass.escalations.length]).toEqual([1, 0]);
    expect(reported()).toEqual([expect.objectContaining({ packageId: id, verdict: 'block' })]);
    const audited = fx.db.prepare("SELECT count(*) AS n FROM audit_event WHERE action = 'pkg.rematch_escalated'").get();
    expect(audited).toEqual({ n: 1 });
  });
});

describe('paquets approuvés avant la migration 0008', () => {
  it('évaluation acceptée sans couples enregistrés : notifiée, retraits bornés par le plafond', async () => {
    const ids = [await approvedAfterReview('acme-new'), await approvedAfterReview('acme-newer')];
    // Une base mise à niveau n'a aucune ligne policy_match pour les évaluations antérieures.
    fx.db.prepare('DELETE FROM policy_match').run();
    const deps = rematchDeps({ retirement: retirement(), maxRetirementsPerDay: 1 });

    expect(await runRematch(deps)).toMatchObject({ escalated: 2, retired: 1, retireCapped: 1 });
    expect(states(ids)).toEqual(['approved', 'pending_review']);
  });
});
