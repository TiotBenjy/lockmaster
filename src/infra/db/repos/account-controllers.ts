import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { AccountController, ControlEvent, ControlReason } from './account-controllers.types.js';

// Admins qui ont pu ouvrir le compte d'un autre (docs/05 account_controller, SEC-18). Une ligne ne se modifie ni ne
// s'efface : le titulaire ajoute une reprise, l'hôte une levée, et les lignes d'avant restent.

const CONTROL_REASONS: readonly ControlReason[] = ['created', 'password', 'email'];

interface Controlled {
  accountId: string;
  at: number;
}

export function insertController(
  t: Tx,
  { accountId, at }: Controlled,
  control: { adminId: string; reason: ControlReason },
): void {
  const row = { account_id: accountId, admin_id: control.adminId, reason: control.reason, at };
  run(t, qb.insertInto('account_controller').values(row));
}

/** Fait le plus récent du compte ; il entre dans l'empreinte des demandes à 4 yeux. */
export function lastControlEvent(db: Db, accountId: string): ControlEvent | undefined {
  const query = qb
    .selectFrom('account_controller')
    .select(['seq', 'reason', 'at'])
    .where('account_id', '=', accountId)
    .orderBy('seq', 'desc')
    .limit(1);
  return first(db, query);
}

/** Vrai si un admin a agi sur le mot de passe ou l'adresse après le dernier passage du titulaire ou de l'hôte. */
export function isHeldByAdmin(db: Db, accountId: string): boolean {
  const reason = lastControlEvent(db, accountId)?.reason;
  return CONTROL_REASONS.some((control) => control === reason);
}

/** Mot de passe changé par le titulaire ou l'hôte ; sans objet si aucun admin ne tenait le compte. */
export function markReclaimed(t: Tx, { accountId, at }: Controlled): void {
  if (!isHeldByAdmin(t, accountId)) return;
  const row = { account_id: accountId, admin_id: null, reason: 'reclaimed', at } as const;
  run(t, qb.insertInto('account_controller').values(row));
}

/** Levée par l'hôte : les contrôleurs d'avant ne comptent plus. */
export function liftControllers(t: Tx, { accountId, at }: Controlled): void {
  const row = { account_id: accountId, admin_id: null, reason: 'lifted', at } as const;
  run(t, qb.insertInto('account_controller').values(row));
}

/** Contrôleurs du compte depuis la dernière levée, une ligne par admin et par motif. */
export function controllersOf(db: Db, accountId: string): AccountController[] {
  const lastLift = qb
    .selectFrom('account_controller')
    .select((eb) => eb.fn.coalesce(eb.fn.max('seq'), eb.lit(0)).as('seq'))
    .where('account_id', '=', accountId)
    .where('reason', '=', 'lifted');
  const query = qb
    .selectFrom('account_controller')
    .innerJoin('account', 'account.id', 'account_controller.admin_id')
    .select((eb) => [
      'account.id as adminId',
      'account.username as username',
      'account_controller.reason as reason',
      eb.fn.max<number>('account_controller.at').as('at'),
    ])
    .where('account_controller.account_id', '=', accountId)
    .where('account_controller.seq', '>', lastLift)
    .groupBy(['account.id', 'account.username', 'account_controller.reason'])
    .orderBy((eb) => eb.fn.min('account_controller.seq'));
  // La jointure écarte les reprises et les levées, qui n'ont pas d'admin.
  return all(db, query).map((row) => ({ ...row, reason: row.reason as ControlReason }));
}

export function isControllerOf(db: Db, adminId: string, accountId: string): boolean {
  return controllersOf(db, accountId).some((controller) => controller.adminId === adminId);
}
