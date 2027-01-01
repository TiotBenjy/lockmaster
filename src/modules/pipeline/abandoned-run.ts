import { findPackageById } from '#db/repos/packages.js';
import type { JobAbandonHandler } from '#jobs/types.js';
import { payloadSchema } from './run.js';
import { transitionPackage } from './transition.js';
import type { TransitionDeps } from './transition.types.js';

/**
 * Passe en `error` le paquet dont l'analyse est abandonnée en cours de route, après trop d'arrêts brutaux du processus
 * (docs/01 §4) : aucun job ne le reprendrait, et il resterait affiché en cours d'analyse. Un échec ordinaire a déjà
 * écrit cet état.
 */
export function failAbandonedRun(deps: TransitionDeps): JobAbandonHandler {
  return (t, job, code, now) => {
    const payload = payloadSchema.safeParse(job.payload);
    if (!payload.success) return;
    const { packageId } = payload.data;
    const state = findPackageById(t, packageId)?.state;
    const isLeftRunning = state === 'validating' || state === 'scanning';
    if (!isLeftRunning) return;
    const details = { job: job.id, code };
    transitionPackage(t, deps, { packageId, event: 'fail', actor: 'system', now, details });
  };
}
