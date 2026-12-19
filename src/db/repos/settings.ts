import { LockmasterError } from '../../domain/errors.js';
import { isReservedSetting } from '../../domain/settings.js';
import type { Db } from '../connection.js';
import { first, qb, run } from '../query.js';

// Réglages modifiables à chaud (table setting). Les réglages réservés (`audit.*`, dont
// audit.purge_in_progress qui lève audit_no_delete) sont refusés ici, avant toute écriture (SEC-21).

export function getSetting(db: Db, key: string): string | undefined {
  return first(db, qb.selectFrom('setting').select('value').where('key', '=', key))?.value;
}

export function putSetting(db: Db, setting: { key: string; value: string; actor: string | null; now: number }): void {
  if (isReservedSetting(setting.key)) {
    throw new LockmasterError('SETTING_RESERVED', `réglage réservé « ${setting.key} » : modification refusée`);
  }
  run(
    db,
    qb
      .insertInto('setting')
      .values({ key: setting.key, value: setting.value, updated_at: setting.now, updated_by: setting.actor })
      .onConflict((conflict) =>
        conflict
          .column('key')
          .doUpdateSet({ value: setting.value, updated_at: setting.now, updated_by: setting.actor }),
      ),
  );
}
