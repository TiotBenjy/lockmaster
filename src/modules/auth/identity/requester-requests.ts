import { closeAccessRequest, pendingRequestsOf } from '#db/repos/access-requests.js';
import type { AccessRequestRecord } from '#db/repos/access-requests.types.js';
import type { AuditStep } from './identity.types.js';
import { recordChange } from './identity-audit.js';

// Clôture des demandes à 4 yeux que personne ne décidera (SEC-18).

/** Clôture sans décideur : demande expirée, ou devenue sans objet (état visé ou demandeur changé). */
export function closeWithoutDecision(step: AuditStep, request: AccessRequestRecord, state: 'expired' | 'stale'): void {
  const decision = { state, decidedBy: null, decidedAt: step.now, reason: null };
  closeAccessRequest(step.t, request.id, decision);
  recordChange(step, state === 'expired' ? 'access.expire' : 'access.stale', request.id, {});
}

/**
 * Clôt les demandes en attente d'un compte dont le mot de passe change, qui est désactivé ou qui perd admin : celui
 * qui les a ouvertes n'avait peut-être pas le droit d'être là. À appeler dans la transaction du changement.
 */
export function closeRequestsOf(step: AuditStep, accountId: string): void {
  for (const request of pendingRequestsOf(step.t, accountId)) {
    // La demande en cours d'application est close par celui qui l'applique.
    if (request.id !== step.requestId) closeWithoutDecision(step, request, 'stale');
  }
}
