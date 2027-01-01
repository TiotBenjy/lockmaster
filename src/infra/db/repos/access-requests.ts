import { LockmasterError } from '#domain/errors.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type {
  AccessRequestDecision,
  AccessRequestRecord,
  AccessRequestState,
  NewAccessRequest,
} from './access-requests.types.js';

// Demandes à 4 yeux sur les droits d'accès (docs/05 access_request, SEC-18). Les contraintes et triggers de la
// table refusent une décision contraire aux 4 yeux, même si le service se trompait.

const requests = qb
  .selectFrom('access_request')
  .select([
    'id',
    'change',
    'summary',
    'state_digest as stateDigest',
    'mode',
    'requested_by as requestedBy',
    'requested_at as requestedAt',
    'apply_after as applyAfter',
    'expires_at as expiresAt',
    'state',
    'decided_by as decidedBy',
    'decided_at as decidedAt',
    'reason',
  ]);

export function insertAccessRequest(t: Tx, request: NewAccessRequest): void {
  const row = {
    id: request.id,
    change: request.change,
    summary: request.summary,
    state_digest: request.stateDigest,
    mode: request.mode,
    requested_by: request.requestedBy,
    requested_at: request.requestedAt,
    apply_after: request.applyAfter,
    expires_at: request.expiresAt,
    state: 'pending' as const,
    decided_by: null,
    decided_at: null,
    reason: null,
  };
  run(t, qb.insertInto('access_request').values(row));
}

export function findAccessRequest(db: Db, id: string): AccessRequestRecord | undefined {
  return first(db, requests.where('id', '=', id));
}

export function findPendingChange(db: Db, change: string): AccessRequestRecord | undefined {
  return first(db, requests.where('change', '=', change).where('state', '=', 'pending'));
}

/** Demandes dans cet état, de la plus récente à la plus ancienne. */
export function listAccessRequests(db: Db, state: AccessRequestState, limit: number): AccessRequestRecord[] {
  const query = requests.where('state', '=', state).orderBy('requested_at', 'desc').orderBy('id', 'desc').limit(limit);
  return all(db, query);
}

/** Demandes en attente à traiter sans décideur : expirées, ou différées dont le délai est passé. */
export function dueAccessRequests(db: Db, now: number): AccessRequestRecord[] {
  const query = requests
    .where('state', '=', 'pending')
    .where((eb) => eb.or([eb('expires_at', '<=', now), eb('apply_after', '<=', now)]))
    .orderBy('requested_at')
    .orderBy('id');
  return all(db, query);
}

export function pendingRequestsOf(db: Db, requestedBy: string): AccessRequestRecord[] {
  return all(db, requests.where('requested_by', '=', requestedBy).where('state', '=', 'pending').orderBy('id'));
}

/** Clôt une demande en attente ; lève ACCESS_REQUEST_CLOSED si elle ne l'est plus. */
export function closeAccessRequest(t: Tx, id: string, decision: AccessRequestDecision): void {
  const values = {
    state: decision.state,
    decided_by: decision.decidedBy,
    decided_at: decision.decidedAt,
    reason: decision.reason,
  };
  const query = qb.updateTable('access_request').set(values).where('id', '=', id).where('state', '=', 'pending');
  if (run(t, query).changes !== 1) throw new LockmasterError('ACCESS_REQUEST_CLOSED', 'demande déjà traitée');
}
