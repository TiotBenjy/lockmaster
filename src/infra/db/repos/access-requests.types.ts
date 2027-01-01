import type { AccessRequestTable } from '../schema.js';

// Types de l'accès aux demandes à 4 yeux (docs/05 access_request). Le code est dans access-requests.ts.

export type AccessRequestState = AccessRequestTable['state'];

/** Demande telle que stockée ; `change` et `summary` restent le texte JSON, lu par l'appelant. */
export interface AccessRequestRecord {
  id: string;
  change: string;
  summary: string;
  stateDigest: string;
  mode: AccessRequestTable['mode'];
  requestedBy: string;
  requestedAt: number;
  /** Mode `delay` : instant avant lequel rien ne s'applique sans décideur. */
  applyAfter: number | null;
  expiresAt: number;
  state: AccessRequestState;
  decidedBy: string | null;
  decidedAt: number | null;
  reason: string | null;
}

export type NewAccessRequest = Omit<AccessRequestRecord, 'state' | 'decidedBy' | 'decidedAt' | 'reason'>;

export interface AccessRequestDecision {
  state: Exclude<AccessRequestState, 'pending'>;
  /** null : application différée, expiration ou état périmé. */
  decidedBy: string | null;
  decidedAt: number;
  reason: string | null;
}
