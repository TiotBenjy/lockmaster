import { rematchActionForRepository } from '#domain/policy-repository.js';
import type { RematchRetirement } from '#pipeline/rematch.types.js';
import { retirePackage } from '#publish/retire.js';
import type { RetireDeps } from '#publish/retire.types.js';

// Option `retire` du re-matching pour `serve` (docs/04 §5) : conduite lue dans la politique de chaque dépôt
// (`overrides.repos.<dépôt>.on_rematch`), retrait par retirePackage dans la transaction du job. La suppression
// des fichiers et la nouvelle génération suivent par les jobs `publish.retire` et `publish`.

export function rematchRetirement(deps: RetireDeps): RematchRetirement {
  return {
    actionFor: rematchActionForRepository,
    retirer: {
      retire(t, request) {
        retirePackage(t, deps, { ...request, cause: 'cve', actor: 'system' });
      },
    },
  };
}
