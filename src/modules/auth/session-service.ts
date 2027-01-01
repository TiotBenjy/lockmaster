import { tx } from '#db/tx.js';
import type { SessionService, SessionServiceDeps } from './session-service.types.js';
import { logout } from './sessions.js';

// Sessions vues des routes, qui n'ouvrent pas de transaction elles-mêmes (docs/01 §3).

export function createSessionService(deps: SessionServiceDeps): SessionService {
  const { db, recorder, clock } = deps;
  return {
    logout({ id, userId }, ip) {
      tx(db, (t) => logout(t, { recorder, clock, actor: userId, ip }, { id, userId }));
    },
  };
}
