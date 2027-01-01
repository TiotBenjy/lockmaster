-- Demandes à 4 yeux sur les droits d'accès (SEC-18, docs/02 §3.5) : rôle admin ou maintainer lié ou retiré,
-- composition ou suppression d'un groupe qui en porte un, réactivation d'un compte qui en détient un.
-- `change` : changement exact demandé ; `summary` : ce que l'approbateur lit ; `state_digest` : empreinte de
-- l'état (groupe, rôles, membres, compte) au moment de la demande, recalculée à l'application.
-- mode `approval` : un autre admin décide. mode `delay` : seul admin de l'instance, application après 24 heures.
CREATE TABLE access_request (
  id           TEXT PRIMARY KEY,
  change       TEXT NOT NULL CHECK (json_valid(change)),
  summary      TEXT NOT NULL CHECK (json_valid(summary)),
  state_digest TEXT NOT NULL CHECK (length(state_digest) = 64),
  mode         TEXT NOT NULL CHECK (mode IN ('approval','delay')),
  requested_by TEXT NOT NULL REFERENCES account(id),
  requested_at INTEGER NOT NULL,
  apply_after  INTEGER,
  expires_at   INTEGER NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','applied','rejected','cancelled','expired','stale')),
  decided_by   TEXT REFERENCES account(id),      -- NULL : application différée, expiration ou état périmé
  decided_at   INTEGER,
  reason       TEXT CHECK (length(reason) <= 500),
  CHECK (expires_at > requested_at),
  CHECK ((mode = 'delay') = (apply_after IS NOT NULL)),
  CHECK (apply_after IS NULL OR apply_after >= requested_at + 86400000),
  CHECK ((state = 'pending') = (decided_at IS NULL)),
  CHECK (state <> 'pending' OR decided_by IS NULL),
  -- 4 yeux : jamais le demandeur ; sans décideur, seulement en mode différé et une fois le délai passé.
  CHECK (state <> 'applied' OR decided_at < expires_at),
  CHECK (state <> 'applied' OR decided_by IS NOT requested_by),
  CHECK (state <> 'applied' OR decided_by IS NOT NULL OR (mode = 'delay' AND decided_at >= apply_after)),
  CHECK (state <> 'rejected' OR (decided_by IS NOT NULL AND decided_by <> requested_by)),
  CHECK (state <> 'cancelled' OR decided_by IS requested_by)
);
CREATE UNIQUE INDEX access_request_pending ON access_request(change) WHERE state = 'pending';
CREATE INDEX access_request_state ON access_request(state, requested_at);
CREATE TRIGGER access_request_insert BEFORE INSERT ON access_request WHEN NEW.state <> 'pending'
  BEGIN SELECT RAISE(ABORT, 'access request must be created pending'); END;
CREATE TRIGGER access_request_content BEFORE UPDATE OF id, change, summary, state_digest, mode, requested_by,
  requested_at, apply_after, expires_at ON access_request
  BEGIN SELECT RAISE(ABORT, 'access request content is immutable'); END;
CREATE TRIGGER access_request_final BEFORE UPDATE ON access_request WHEN OLD.state <> 'pending'
  BEGIN SELECT RAISE(ABORT, 'access request decision is final'); END;
CREATE TRIGGER access_request_no_delete BEFORE DELETE ON access_request
  BEGIN SELECT RAISE(ABORT, 'access request is append-only'); END;
-- Qui a créé le compte : identifiant d'un compte, ou `cli:<utilisateur>` ; NULL : inconnu.
ALTER TABLE account ADD COLUMN created_by TEXT;
-- Désactivation faite ou confirmée par la CLI. Sans elle, un admin désactivé compte encore comme second admin.
ALTER TABLE account ADD COLUMN disabled_by_host INTEGER NOT NULL DEFAULT 0 CHECK (disabled_by_host IN (0,1));
-- Admins qui ont pu ouvrir le compte d'un autre, en ajout seul (SEC-18).
-- created, password, email : ce que l'admin `admin_id` a choisi. Il ne décide plus jamais pour ce compte.
-- reclaimed : mot de passe changé par le titulaire ou l'hôte ; le compte peut de nouveau être proposé à un rôle admin,
-- maintainer ou de secours, mais ses contrôleurs restent écartés de la décision.
-- lifted : l'hôte lève l'effet de toutes les lignes précédentes du compte.
CREATE TABLE account_controller (
  seq        INTEGER PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES account(id),
  admin_id   TEXT REFERENCES account(id),
  reason     TEXT NOT NULL CHECK (reason IN ('created','password','email','reclaimed','lifted')),
  at         INTEGER NOT NULL,
  CHECK ((reason IN ('created','password','email')) = (admin_id IS NOT NULL)),
  CHECK (admin_id IS NOT account_id)
);
CREATE INDEX account_controller_account ON account_controller(account_id, seq);
-- Un INSERT OR REPLACE efface sans déclencher le trigger de suppression : le numéro déjà pris est refusé avant.
CREATE TRIGGER account_controller_replace BEFORE INSERT ON account_controller
  WHEN EXISTS (SELECT 1 FROM account_controller WHERE seq = NEW.seq)
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_order AFTER INSERT ON account_controller
  WHEN NEW.seq <> (SELECT max(seq) FROM account_controller)
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_no_update BEFORE UPDATE ON account_controller
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
CREATE TRIGGER account_controller_no_delete BEFORE DELETE ON account_controller
  BEGIN SELECT RAISE(ABORT, 'account controller is append-only'); END;
