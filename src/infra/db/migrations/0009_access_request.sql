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
-- Admin qui a posé le mot de passe ou l'adresse, et peut donc ouvrir le compte ; NULL : titulaire ou hôte.
-- Tant qu'elle est remplie, le compte n'entre dans aucun rôle admin, maintainer ou de secours.
ALTER TABLE account ADD COLUMN password_set_by TEXT REFERENCES account(id);
-- Désactivation faite ou confirmée par la CLI. Sans elle, un admin désactivé compte encore comme second admin.
ALTER TABLE account ADD COLUMN disabled_by_host INTEGER NOT NULL DEFAULT 0 CHECK (disabled_by_host IN (0,1));
