-- 0002 : témoin de clé maîtresse (ADR-0018). Une valeur fixe scellée avec la clé maîtresse du signataire
-- (seal, contexte master_key_check.sealed.1) : au démarrage, une clé maîtresse qui ne la déchiffre pas est
-- refusée (code 78) avant toute écriture. Une seule ligne, posée une fois, jamais modifiée.

CREATE TABLE master_key_check (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  sealed     BLOB NOT NULL,                    -- seal (clé maîtresse du SIGNATAIRE) d'une valeur fixe
  created_at INTEGER NOT NULL
);
CREATE TRIGGER master_key_check_no_update BEFORE UPDATE ON master_key_check BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER master_key_check_no_delete BEFORE DELETE ON master_key_check BEGIN SELECT RAISE(ABORT, 'append-only'); END;
