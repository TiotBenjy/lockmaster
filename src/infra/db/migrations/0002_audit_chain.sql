-- Chaînage de l'audit imposé par la base et points de contrôle immuables (docs/05, SEC-21).
-- Le hachage lui-même n'est pas recalculable en SQL : `lockmaster audit verify` le contrôle.

-- Clé d'audit qui a signé le point de contrôle (NULL seulement pour une ligne antérieure à 0002).
ALTER TABLE audit_checkpoint ADD COLUMN key_id TEXT REFERENCES signing_key(id);

-- Entrée suivante : seq = dernière + 1 et prev_hash = hash de la dernière ; table vide (purgée en entier) :
-- suite du dernier point de contrôle, qui couvre alors la tête purgée (voir audit_event_purge), sinon
-- genèse. Bloque aussi INSERT OR REPLACE, un seq omis et un hachage qui n'est pas du texte hexadécimal.
CREATE TRIGGER audit_event_chain BEFORE INSERT ON audit_event
  WHEN NEW.seq IS NOT coalesce((SELECT max(seq) FROM audit_event), (SELECT max(seq) FROM audit_checkpoint), 0) + 1
    OR NEW.prev_hash IS NOT coalesce((SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1),
                                     (SELECT hash FROM audit_checkpoint ORDER BY seq DESC LIMIT 1),
                                     '0000000000000000000000000000000000000000000000000000000000000000')
    OR typeof(NEW.hash) <> 'text' OR length(NEW.hash) <> 64 OR NEW.hash GLOB '*[^0-9a-f]*'
  BEGIN SELECT RAISE(ABORT, 'audit chain mismatch'); END;

-- Purge (seule suppression permise, avec audit.purge_in_progress, trigger audit_no_delete de 0001) : une à
-- une, de la plus ancienne, et seulement sous un point de contrôle. La fin de la chaîne ne se tronque
-- jamais, et après une purge complète la suite reprend après la tête purgée, sans réutiliser de numéro.
CREATE TRIGGER audit_event_purge BEFORE DELETE ON audit_event
  WHEN OLD.seq > coalesce((SELECT max(seq) FROM audit_checkpoint), 0)
    OR OLD.seq <> (SELECT min(seq) FROM audit_event)
  BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

-- Point de contrôle : hachage textuel de l'entrée qu'il couvre, numéro encore libre, clé d'audit connue et
-- non retirée.
CREATE TRIGGER audit_checkpoint_chain BEFORE INSERT ON audit_checkpoint
  WHEN typeof(NEW.hash) <> 'text'
    OR NEW.hash IS NOT (SELECT hash FROM audit_event WHERE seq = NEW.seq)
    OR EXISTS (SELECT 1 FROM audit_checkpoint WHERE seq = NEW.seq)
    OR NOT EXISTS (SELECT 1 FROM signing_key WHERE id = NEW.key_id AND purpose = 'audit' AND state <> 'retired')
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint mismatch'); END;
CREATE TRIGGER audit_checkpoint_no_update BEFORE UPDATE ON audit_checkpoint
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint is append-only'); END;
CREATE TRIGGER audit_checkpoint_no_delete BEFORE DELETE ON audit_checkpoint
  BEGIN SELECT RAISE(ABORT, 'audit checkpoint is append-only'); END;

-- Décisions append-only aussi contre la suppression : avec recursive_triggers, un remplacement (OR REPLACE)
-- passe par une suppression, donc ne peut plus changer un verdict. Un paquet supprimé garde sa ligne
-- (état `deleted`) : la cascade depuis package_version est refusée elle aussi.
CREATE TRIGGER decision_no_delete BEFORE DELETE ON decision
  BEGIN SELECT RAISE(ABORT, 'decision is append-only'); END;

-- Une seule clé d'audit active à la fois (les retirées restent pour vérifier les anciens points de contrôle).
CREATE UNIQUE INDEX signing_key_one_active_audit ON signing_key(purpose) WHERE purpose = 'audit' AND state = 'active';
