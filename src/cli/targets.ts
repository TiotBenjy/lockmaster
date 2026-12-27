import type { PublishTarget as TargetConfig } from '#config/schema.js';
import { LockmasterError } from '#domain/errors.js';
import { LocalTarget } from '#publish/targets/local.js';
import type { PublishTarget } from '#publish/targets/types.js';
import type { TargetEndpoint } from '#publish/verify.types.js';

// Cibles de publication construites depuis `[[publish.targets]]` (serve et commandes `targets`).

/** Implémentations des cibles ; une cible rsync (M9) empêche le démarrage. */
export function publishTargets(targets: readonly TargetConfig[]): PublishTarget[] {
  return targets.map((target) => {
    if (target.kind !== 'local') {
      throw new LockmasterError('CONFIG_INVALID', `cible ${target.name} : le type rsync n'est pas encore disponible`);
    }
    return new LocalTarget({ name: target.name, root: target.path });
  });
}

export function targetEndpoints(targets: readonly TargetConfig[]): TargetEndpoint[] {
  return targets.map((target) => ({
    name: target.name,
    kind: target.kind,
    publicUrl: target.public_url,
    verify: target.verify,
  }));
}
