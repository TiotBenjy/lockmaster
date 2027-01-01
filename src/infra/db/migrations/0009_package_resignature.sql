-- Re-signature des RPM d'un dépôt en mode `resign` (docs/03 §3.4, docs/04 §1, SEC-25).
-- Une ligne par paquet approuvé d'un tel dépôt. En attente : completed_at NULL (première re-signature, le paquet est
-- hors de tout canal) ou requested_at > completed_at (nouvelle demande : l'artefact précédent reste celui du paquet
-- jusqu'au suivant). artifact.derived_from ne suffit pas : il est commun à tous les dépôts, et un RPM re-signé par
-- l'un peut être déposé dans un autre.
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
  failures        INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),        -- échecs de suite avec last_error
  CHECK ((resigned IS NULL) = (completed_at IS NULL) AND (key_fingerprint IS NULL) = (completed_at IS NULL))
);

-- D'un fichier publié à son paquet (ramassage, à chaque bascule), et d'un original à ses fichiers re-signés (retrait) :
-- sans eux, la première recherche relit tous les paquets pour chaque fichier et bloque le fil principal.
CREATE INDEX package_version_artifact ON package_version(artifact);
CREATE INDEX artifact_derived_from ON artifact(derived_from) WHERE derived_from IS NOT NULL;

-- Une ligne naît en attente,et INSERT OR REPLACE n'efface pas celle qui existe.
CREATE TRIGGER package_resignature_new BEFORE INSERT ON package_resignature
  WHEN NEW.completed_at IS NOT NULL
    OR EXISTS (SELECT 1 FROM package_resignature WHERE package_id = NEW.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature must be requested once, and start pending'); END;
CREATE TRIGGER package_resignature_original_i BEFORE INSERT ON package_resignature
  WHEN NEW.original IS NOT (SELECT artifact FROM package_version WHERE id = NEW.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature original must be the package artifact'); END;
CREATE TRIGGER package_resignature_original_u BEFORE UPDATE OF package_id, original ON package_resignature
  WHEN NEW.original <> OLD.original OR NEW.package_id <> OLD.package_id
  BEGIN SELECT RAISE(ABORT, 'resignature original is immutable'); END;
-- Achevée, elle ne peut que céder la place à une autre : artefact dérivé du même original, clé du même dépôt.
CREATE TRIGGER package_resignature_done_u BEFORE UPDATE ON package_resignature
  WHEN OLD.completed_at IS NOT NULL AND NEW.completed_at IS NULL
  BEGIN SELECT RAISE(ABORT, 'completed resignature cannot be undone'); END;
CREATE TRIGGER package_resignature_result_u BEFORE UPDATE OF resigned, key_fingerprint ON package_resignature
  WHEN NEW.resigned IS NOT NULL
   AND (NOT EXISTS (SELECT 1 FROM artifact WHERE sha256 = NEW.resigned AND derived_from = NEW.original)
     OR NOT EXISTS (SELECT 1 FROM signing_key k JOIN package_version p ON p.repo_id = k.repo_id
                    WHERE p.id = NEW.package_id AND k.purpose = 'repo' AND k.fingerprint = NEW.key_fingerprint))
  BEGIN SELECT RAISE(ABORT, 're-signed artifact must derive from the original, signed by a repository key'); END;
CREATE TRIGGER package_resignature_done_d BEFORE DELETE ON package_resignature
  WHEN OLD.completed_at IS NOT NULL
   AND EXISTS (SELECT 1 FROM channel_entry WHERE package_id = OLD.package_id)
  BEGIN SELECT RAISE(ABORT, 'resignature of a package in a channel cannot be deleted'); END;
-- Le contenu d'un paquet ne change que pour l'artefact re-signé enregistré pour lui, dérivé de son original.
CREATE TRIGGER package_artifact_resigned BEFORE UPDATE OF artifact ON package_version
  WHEN NEW.artifact <> OLD.artifact
   AND NOT EXISTS (SELECT 1 FROM package_resignature r JOIN artifact a ON a.sha256 = r.resigned
                   WHERE r.package_id = NEW.id AND r.resigned = NEW.artifact AND a.derived_from = r.original)
  BEGIN SELECT RAISE(ABORT, 'package artifact can only become its re-signed artifact'); END;
-- Le dépôt d'un paquet fixe ses motifs de noms, sa clé et son mode de signature : en changer contournerait les trois.
CREATE TRIGGER package_repository_immutable BEFORE UPDATE OF repo_id ON package_version
  WHEN NEW.repo_id <> OLD.repo_id
  BEGIN SELECT RAISE(ABORT, 'package repository is immutable'); END;
-- L'entrée dans un canal est la seule porte vers une génération : un RPM à re-signer ne la passe qu'avec l'artefact
-- que la clé du dépôt a signé, et sans demande en attente.
CREATE TRIGGER channel_entry_resigned BEFORE INSERT ON channel_entry
  WHEN EXISTS (SELECT 1 FROM package_version p JOIN repository repo ON repo.id = p.repo_id
               WHERE p.id = NEW.package_id AND repo.format = 'rpm' AND repo.sign_mode = 'resign'
                 AND NOT EXISTS (SELECT 1 FROM package_resignature r
                                 WHERE r.package_id = p.id AND r.resigned = p.artifact
                                   AND r.completed_at >= r.requested_at))
  BEGIN SELECT RAISE(ABORT, 'rpm must be re-signed before entering a channel'); END;
CREATE TRIGGER channel_entry_resigned_u BEFORE UPDATE OF package_id ON channel_entry
  WHEN NEW.package_id <> OLD.package_id
  BEGIN SELECT RAISE(ABORT, 'channel entry package is immutable'); END;
-- Les deux modes n'ont pas les mêmes garanties : un dépôt rpm qui a des paquets garde le sien.
CREATE TRIGGER repository_sign_mode_rpm BEFORE UPDATE OF sign_mode, format ON repository
  WHEN (NEW.sign_mode <> OLD.sign_mode OR NEW.format <> OLD.format) AND 'rpm' IN (OLD.format, NEW.format)
   AND EXISTS (SELECT 1 FROM package_version WHERE repo_id = OLD.id)
  BEGIN SELECT RAISE(ABORT, 'rpm repository with packages cannot change its sign mode'); END;
