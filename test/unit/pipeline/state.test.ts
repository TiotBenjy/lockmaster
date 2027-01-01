import { describe, expect, it } from 'vitest';
import type { PackageState } from '#db/repos/packages.types.js';
import { canTransition, nextState, PIPELINE_EVENTS } from '#pipeline/state.js';
import type { PipelineEvent, RejectionKind } from '#pipeline/state.types.js';

// Table de vérité de la machine à états (docs/04 §1, docs/10 §Pipeline) : chaque couple (état, événement)
// est vérifié, les transitions permises sont écrites ici à la main, indépendamment de l'implémentation.

const STATES: readonly PackageState[] = [
  'received',
  'validating',
  'scanning',
  'pending_review',
  'approved',
  'rejected',
  'error',
  'deleted',
];

const ALLOWED: ReadonlyArray<readonly [PackageState, PipelineEvent, PackageState]> = [
  ['received', 'start_validation', 'validating'],
  ['error', 'retry', 'validating'],
  ['validating', 'reject_format', 'rejected'],
  ['validating', 'fail', 'error'],
  ['validating', 'start_scanning', 'scanning'],
  ['scanning', 'fail', 'error'],
  ['scanning', 'malware_found', 'rejected'],
  ['pending_review', 'malware_found', 'rejected'],
  ['approved', 'malware_found', 'rejected'],
  ['scanning', 'policy_allow', 'approved'],
  ['scanning', 'policy_review', 'pending_review'],
  ['scanning', 'policy_block', 'rejected'],
  ['pending_review', 'human_allow', 'approved'],
  ['pending_review', 'human_block', 'rejected'],
  ['approved', 'rematch_retire', 'pending_review'],
  ['approved', 'resign_failed', 'error'],
  ['approved', 'delete', 'deleted'],
  ['rejected', 'delete', 'deleted'],
  ['pending_review', 'delete', 'deleted'],
  ['error', 'delete', 'deleted'],
];

function expected(from: PackageState, event: PipelineEvent): PackageState | null {
  const found = ALLOWED.find(([source, name]) => source === from && name === event);
  if (found === undefined) return null;
  return found[2];
}

const cells = STATES.flatMap((from) =>
  PIPELINE_EVENTS.filter((event) => event !== 'lift_block').map((event) => [from, event] as const),
);

describe('machine à états des paquets', () => {
  it.each(cells)('%s + %s', (from, event) => {
    expect(nextState(from, event)).toBe(expected(from, event));
    expect(canTransition(from, event)).toBe(expected(from, event) !== null);
  });

  it('la liste des événements est celle de la table', () => {
    const names = new Set([...ALLOWED.map(([, event]) => event), 'lift_block']);
    expect([...PIPELINE_EVENTS].sort()).toEqual([...names].sort());
  });

  describe('levée de blocage (rejected -> pending_review)', () => {
    it.each([
      ['policy', 'pending_review'],
      ['human', 'pending_review'],
      ['malware', null],
      ['format', null],
    ] as const)('rejet %s -> %s', (rejection: RejectionKind, to) => {
      expect(nextState('rejected', 'lift_block', rejection)).toBe(to);
    });

    it('sans cause de rejet connue, refusée (fail closed)', () => {
      expect(nextState('rejected', 'lift_block')).toBeNull();
    });

    it.each(STATES.filter((state) => state !== 'rejected'))('depuis %s, refusée', (from) => {
      expect(nextState(from, 'lift_block', 'policy')).toBeNull();
    });
  });

  it('aucune transition ne quitte deleted', () => {
    for (const event of PIPELINE_EVENTS) expect(nextState('deleted', event, 'policy')).toBeNull();
  });

  it('aucun chemin ne mène à approved sans passer par scanning ou une décision humaine', () => {
    const intoApproved = ALLOWED.filter(([, , to]) => to === 'approved').map(([from]) => from);
    expect(intoApproved.sort()).toEqual(['pending_review', 'scanning']);
    for (const from of STATES) {
      for (const event of PIPELINE_EVENTS) {
        if (nextState(from, event, 'policy') === 'approved') expect(['scanning', 'pending_review']).toContain(from);
      }
    }
  });
});
