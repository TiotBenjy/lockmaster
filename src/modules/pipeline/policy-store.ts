import type { Db } from '#db/connection.js';
import { findPolicyDocument } from '#db/repos/policies.js';
import type { PolicyDocument } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { parsePolicy } from '#domain/policy-schema.js';

// Politique en vigueur (docs/04 §3) : le document `global` de la table policy, validé par zod à chaque
// lecture, ou la politique par défaut tant qu'aucun n'a été enregistré. Un document illisible lève une
// erreur (POLICY_INVALID) : jamais de retour silencieux à une politique plus laxiste.

export const GLOBAL_POLICY_NAME = 'global';

export function currentPolicy(db: Db): PolicyDocument {
  const raw = findPolicyDocument(db, GLOBAL_POLICY_NAME);
  if (raw === undefined) return DEFAULT_POLICY;
  return parsePolicy(JSON.parse(raw) as unknown);
}
