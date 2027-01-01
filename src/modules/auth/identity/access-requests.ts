import type { Db } from '#db/connection.js';
import {
  closeAccessRequest,
  dueAccessRequests,
  findAccessRequest,
  findPendingChange,
  insertAccessRequest,
} from '#db/repos/access-requests.js';
import type { AccessRequestRecord } from '#db/repos/access-requests.types.js';
import { findAccountById } from '#db/repos/accounts.js';
import { listAdmins } from '#db/repos/group-admin.js';
import type { AdminHolder } from '#db/repos/group-admin.types.js';
import { type Tx, tx } from '#db/tx.js';
import { neutralAuditText } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import type { ChangeTarget } from './access-change.js';
import { needsFourEyes, parseChange, readTarget, serializeChange, stateDigest, summarize } from './access-change.js';
import type { AccessChange } from './access-change.types.js';
import { applyChange, assertApplicable } from './apply-change.js';
import type {
  AccessRequestSummary,
  AccessRequestView,
  ChangeOutcome,
  IdentityCaller,
  IdentityDeps,
  IdentityStep,
} from './identity.types.js';
import { recordChange, stepOf } from './identity-audit.js';
import { closeWithoutDecision } from './requester-requests.js';
import { canAdminister, requireAdminOrHost, requireAdminSession, requireApprover } from './session-guard.js';

// Demandes à 4 yeux sur les droits d'accès (SEC-18). Rien ne s'applique avant l'approbation d'un autre admin. Seul
// admin de l'instance : la demande s'applique d'elle-même après 24 heures. À l'application, l'état visé doit être
// exactement celui de la demande (stateDigest), et le demandeur toujours admin ; sinon la demande est périmée.

const HOUR_MS = 3600 * 1000;
const DELAY_MS = 24 * HOUR_MS;
const LIFETIME_MS = 7 * 24 * HOUR_MS;
const MAX_BENEFICIARIES = 200;

const fail = (code: string, message: string) => new LockmasterError(code, message);

export function viewRequest(record: AccessRequestRecord): AccessRequestView {
  const { change, summary, stateDigest: _digest, ...rest } = record;
  return { ...rest, change: parseChange(change), summary: JSON.parse(summary) as AccessRequestSummary };
}

/**
 * Admins qui comptent pour savoir si l'instance n'en a qu'un. Celui que l'application a désactivé compte encore :
 * sinon, désactiver l'autre admin suffirait à se passer de son approbation. Seul l'hôte le retire du compte.
 */
function countedAdmins(db: Db): AdminHolder[] {
  return listAdmins(db).filter((admin) => !(admin.disabled && admin.disabledByHost));
}

/** Vrai si l'instance n'a pas d'autre admin que `accountId`. */
function isAlone(db: Db, accountId: string): boolean {
  return countedAdmins(db).every((admin) => admin.id === accountId);
}

/** Un approbateur lit chaque bénéficiaire : une liste trop longue pour être relue se découpe en groupes. */
function assertReviewable(target: ChangeTarget): void {
  if (target.members.length <= MAX_BENEFICIARIES) return;
  throw fail(
    'ACCESS_TOO_MANY_MEMBERS',
    `plus de ${MAX_BENEFICIARIES} comptes touchés : à répartir en plusieurs groupes`,
  );
}

/** Une seule demande en attente par changement ; celle qui a expiré sans être encore close laisse la place. */
function assertNotPending(step: IdentityStep, change: string): void {
  const pending = findPendingChange(step.t, change);
  if (pending === undefined) return;
  if (pending.expiresAt > step.now) throw fail('ACCESS_REQUEST_EXISTS', 'une demande identique est en attente');
  closeWithoutDecision(step, pending, 'expired');
}

function openRequest(
  step: IdentityStep,
  requestedBy: string,
  change: AccessChange,
  target: ChangeTarget,
): AccessRequestView {
  const { t, deps, now } = step;
  const text = serializeChange(change);
  assertReviewable(target);
  assertNotPending(step, text);
  const mode = isAlone(t, requestedBy) ? 'delay' : 'approval';
  const request = {
    id: deps.newId(),
    change: text,
    summary: JSON.stringify(summarize(t, target)),
    stateDigest: stateDigest(t, change, target),
    mode,
    requestedBy,
    requestedAt: now,
    applyAfter: mode === 'delay' ? now + DELAY_MS : null,
    expiresAt: now + LIFETIME_MS,
  } as const;
  insertAccessRequest(t, request);
  recordChange(step, 'access.request', request.id, { change, mode, applyAfter: request.applyAfter });
  return viewRequest({ ...request, state: 'pending', decidedBy: null, decidedAt: null, reason: null });
}

/** Applique un changement ordinaire ; ouvre une demande pour un changement soumis aux 4 yeux. */
export function submitChange(deps: IdentityDeps, caller: IdentityCaller, change: AccessChange): ChangeOutcome {
  const outcome = tx(deps.db, (t): ChangeOutcome => {
    requireAdminOrHost(t, deps, caller);
    const step = stepOf(t, deps, caller);
    const target = readTarget(t, change);
    assertApplicable(t, change, target);
    // L'hôte rend son accès à un admin que l'autre a écarté ; il ne donne aucun rôle.
    const isHostEnabling = caller.kind === 'cli' && change.kind === 'account.enable';
    if (isHostEnabling || !needsFourEyes(t, change, target)) {
      applyChange(step, change, target);
      return { status: 'applied' };
    }
    const { accountId } = requireAdminSession(t, deps, caller);
    return { status: 'pending', request: openRequest(step, accountId, change, target) };
  });
  if (outcome.status === 'pending') logOpened(deps, outcome.request);
  return outcome;
}

/** En attendant les notifications de M8, le journal est le seul canal qui sort de l'application. */
function logOpened({ logger }: IdentityDeps, request: AccessRequestView): void {
  const { id: requestId, requestedBy, applyAfter } = request;
  const fields = { requestId, requestedBy, kind: request.change.kind };
  if (request.mode === 'approval') {
    logger.info({ event: 'access.request_opened', ...fields }, 'access change awaits another administrator');
    return;
  }
  logger.warn(
    { event: 'access.request_delayed', ...fields, applyAfter },
    'sole administrator: access change will apply after the delay',
  );
}

function requirePending(t: Tx, requestId: string): AccessRequestRecord {
  const request = findAccessRequest(t, requestId);
  if (request === undefined) throw fail('ACCESS_REQUEST_NOT_FOUND', 'demande inconnue');
  if (request.state !== 'pending') throw fail('ACCESS_REQUEST_CLOSED', 'demande déjà traitée');
  return request;
}

/** Vrai si tout est resté comme au moment de la demande. */
function readUnchangedTarget(t: Tx, request: AccessRequestRecord, change: AccessChange): ChangeTarget | null {
  const requester = findAccountById(t, request.requestedBy);
  const isStillAdmin = requester?.disabled === false && canAdminister(t, requester.id);
  if (!isStillAdmin) return null;
  try {
    const target = readTarget(t, change);
    assertApplicable(t, change, target);
    // Un groupe d'annuaire a pu grossir depuis la demande : ses membres ne sont pas dans l'empreinte.
    assertReviewable(target);
    return stateDigest(t, change, target) === request.stateDigest ? target : null;
  } catch (error) {
    if (error instanceof LockmasterError) return null;
    throw error;
  }
}

/** Applique la demande et la clôt ; rend faux, demande close comme périmée, si l'état visé a changé. */
function applyRequest(step: IdentityStep, request: AccessRequestRecord, decidedBy: string | null): boolean {
  const change = parseChange(request.change);
  const target = readUnchangedTarget(step.t, request, change);
  if (target === null) {
    closeWithoutDecision(step, request, 'stale');
    return false;
  }
  applyChange({ ...step, requestId: request.id }, change, target);
  closeAccessRequest(step.t, request.id, { state: 'applied', decidedBy, decidedAt: step.now, reason: null });
  const action = decidedBy === null ? 'access.apply_delayed' : 'access.approve';
  recordChange(step, action, request.id, { requestedBy: request.requestedBy });
  return true;
}

export function approveRequest(deps: IdentityDeps, caller: IdentityCaller, requestId: string): void {
  const isApplied = tx(deps.db, (t) => {
    requireAdminSession(t, deps, caller);
    const request = requirePending(t, requestId);
    const { accountId } = requireApprover(t, deps, caller, request.requestedBy);
    const step = stepOf(t, deps, caller);
    if (request.expiresAt <= step.now) throw fail('ACCESS_REQUEST_EXPIRED', 'demande expirée');
    return applyRequest(step, request, accountId);
  });
  if (!isApplied) throw fail('ACCESS_REQUEST_STALE', "l'état visé a changé depuis la demande : à refaire");
}

export function rejectRequest(deps: IdentityDeps, caller: IdentityCaller, requestId: string, reason: string): void {
  const text = neutralAuditText(reason.trim());
  if (text === '') throw fail('ACCESS_REASON_REQUIRED', 'motif de rejet obligatoire');
  tx(deps.db, (t) => {
    const { accountId } = requireAdminSession(t, deps, caller);
    const request = requirePending(t, requestId);
    if (accountId === request.requestedBy) throw fail('ACCESS_FOUR_EYES', 'le demandeur retire sa demande');
    const step = stepOf(t, deps, caller);
    const decision = { state: 'rejected', decidedBy: accountId, decidedAt: step.now, reason: text } as const;
    closeAccessRequest(t, requestId, decision);
    recordChange(step, 'access.reject', requestId, { requestedBy: request.requestedBy, reason: text });
  });
}

export function cancelRequest(deps: IdentityDeps, caller: IdentityCaller, requestId: string): void {
  tx(deps.db, (t) => {
    const { accountId } = requireAdminSession(t, deps, caller);
    const request = requirePending(t, requestId);
    if (accountId !== request.requestedBy) throw fail('ACCESS_DENIED', 'seul le demandeur retire sa demande');
    const step = stepOf(t, deps, caller);
    const decision = { state: 'cancelled', decidedBy: accountId, decidedAt: step.now, reason: null } as const;
    closeAccessRequest(t, requestId, decision);
    recordChange(step, 'access.cancel', requestId, {});
  });
}

/** Traite une demande échue dans sa propre transaction ; rend faux si elle attend encore. */
function settleRequest(deps: IdentityDeps, requestId: string): boolean {
  return tx(deps.db, (t) => {
    const request = findAccessRequest(t, requestId);
    if (request?.state !== 'pending') return false;
    const step: IdentityStep = { t, deps, now: deps.clock.now().getTime(), actor: 'system', ip: null };
    if (request.expiresAt <= step.now) {
      closeWithoutDecision(step, request, 'expired');
      return true;
    }
    // Un second admin est apparu : il doit approuver, sur une nouvelle demande.
    if (!isAlone(t, request.requestedBy)) closeWithoutDecision(step, request, 'stale');
    else applyRequest(step, request, null);
    return true;
  });
}

/** Une demande refusée par une règle (LAST_ADMIN...) est périmée : sinon elle serait retentée sans fin. */
function closeRefused(deps: IdentityDeps, requestId: string): void {
  tx(deps.db, (t) => {
    const step: IdentityStep = { t, deps, now: deps.clock.now().getTime(), actor: 'system', ip: null };
    closeWithoutDecision(step, requirePending(t, requestId), 'stale');
  });
}

export function settleRequests(deps: IdentityDeps): number {
  let closed = 0;
  for (const { id } of dueAccessRequests(deps.db, deps.clock.now().getTime())) {
    try {
      if (settleRequest(deps, id)) closed += 1;
    } catch (error) {
      if (!(error instanceof LockmasterError)) throw error;
      closeRefused(deps, id);
      closed += 1;
      deps.logger.warn({ event: 'access.request_refused', requestId: id, code: error.code }, 'access request refused');
    }
  }
  return closed;
}

export function isSoleAdministrator(db: Db): boolean {
  return countedAdmins(db).length === 1;
}
