import type { Db } from '#db/connection.js';
import { accountSecurityState, findAccountById } from '#db/repos/accounts.js';
import type { DecisionIndependence, DecisionParties } from './decision-independence.types.js';
import { isRecentlyElevated } from './recent-elevation.js';

// Un décideur est-il vraiment un autre que l'auteur (SEC-08, SEC-18) ? Celui qui a créé le compte de l'auteur, ou en
// connaît le mot de passe, a pu déposer le paquet sous ce nom avant de l'approuver sous le sien.

/** À appeler dans la transaction de la décision, en plus du contrôle des droits : refuser tout sauf `allowed`. */
export function mayDecideFor(db: Db, { deciderId, authorId }: DecisionParties, now: number): DecisionIndependence {
  const decider = findAccountById(db, deciderId);
  const author = findAccountById(db, authorId);
  if (decider === undefined || decider.disabled || author === undefined) return 'unknown_account';
  const controlsAuthor =
    deciderId === authorId ||
    author.createdBy === deciderId ||
    accountSecurityState(db, authorId)?.passwordSetBy === deciderId;
  if (controlsAuthor) return 'author_controlled';
  return isRecentlyElevated(decider, now) ? 'recently_elevated' : 'allowed';
}
