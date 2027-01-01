-- Re-signature des RPM d'un dépôt en mode `resign` (docs/03 §3.4, docs/04 §1, SEC-25).
-- Une ligne par paquet approuvé d'un tel dépôt. completed_at NULL : re-signature en attente, le paquet est hors de
-- tout canal et last_error dit pourquoi le dernier essai a échoué. artifact.derived_from ne suffit pas : il est
-- commun à tous les dépôts, et un RPM re-signé par l'un peut être déposé dans un autre.
CREATE TABLE package_resignature (
  package_id      TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  original        TEXT NOT NULL REFERENCES artifact(sha256),   -- contenu reçu, toujours la source
  candidate       TEXT CHECK (length(candidate) = 64),         -- blob écrit par un essai, pas encore retenu
  resigned        TEXT REFERENCES artifact(sha256) CHECK (resigned <> original),
  key_fingerprint TEXT CHECK (length(key_fingerprint) BETWEEN 40 AND 64),  -- clé du dépôt qui a signé
  requested_by    TEXT,                                        -- compte qui a approuvé, NULL pour la politique
  requested_at    INTEGER NOT NULL,
  completed_at    INTEGER,
  last_error      TEXT CHECK (length(last_error) BETWEEN 1 AND 64),
  CHECK ((resigned IS NULL) = (completed_at IS NULL) AND (key_fingerprint IS NULL) = (completed_at IS NULL))
);

CREATE TRIGGER package_resignature_original_i BEFORE INSERT ON package_resignature
  WHEN NEW.original IS NOT (SELECT artifact FROM package_version WHERE id = NEW.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature original must be the package artifact'); END;
CREATE TRIGGER package_resignature_original_u BEFORE UPDATE OF package_id, original ON package_resignature
  WHEN NEW.original <> OLD.original OR NEW.package_id <> OLD.package_id
  BEGIN SELECT RAISE(ABORT, 'resignature original is immutable'); END;
-- Le contenu d'un paquet ne change que pour l'artefact re-signé enregistré pour lui, dérivé de son original.
CREATE TRIGGER package_artifact_resigned BEFORE UPDATE OF artifact ON package_version
  WHEN NEW.artifact <> OLD.artifact
   AND NOT EXISTS (SELECT 1 FROM package_resignature r JOIN artifact a ON a.sha256 = r.resigned
                   WHERE r.package_id = NEW.id AND r.resigned = NEW.artifact AND a.derived_from = r.original)
  BEGIN SELECT RAISE(ABORT, 'package artifact can only become its re-signed artifact'); END;
-- L'entrée dans un canal est la seule porte vers une génération : un RPM à re-signer ne la passe qu'avec l'artefact
-- que la clé du dépôt a signé.
CREATE TRIGGER channel_entry_resigned BEFORE INSERT ON channel_entry
  WHEN EXISTS (SELECT 1 FROM package_version p JOIN repository repo ON repo.id = p.repo_id
               WHERE p.id = NEW.package_id AND repo.format = 'rpm' AND repo.sign_mode = 'resign'
                 AND NOT EXISTS (SELECT 1 FROM package_resignature r
                                 WHERE r.package_id = p.id AND r.resigned = p.artifact))
  BEGIN SELECT RAISE(ABORT, 'rpm must be re-signed before entering a channel'); END;
