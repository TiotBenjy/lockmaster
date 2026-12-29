-- Garanties de la machine à états des paquets imposées par la base (docs/04 §1, S7, S8, SEC-25).
-- src/pipeline/transition.ts les applique déjà ; ces triggers tiennent face à une écriture directe.

-- Cause d'un rejet, fixée par l'événement qui y mène (format, malware, politique, décision humaine) :
-- obligatoire pour entrer dans l'état rejected, conservée à la suppression, absente ailleurs.
ALTER TABLE package_version ADD COLUMN rejection TEXT CHECK (rejection IN ('format','malware','policy','human'));
-- Début de la dernière validation : les analyses d'une tentative précédente ne comptent pas.
ALTER TABLE package_version ADD COLUMN validation_started_at INTEGER;

-- Insertion : jamais dans un état intermédiaire du pipeline, jamais avec une cause (un rejet levable
-- inséré directement contournerait les analyses). Un rejet inséré sans cause est définitif (ci-dessous).
CREATE TRIGGER package_insert_state BEFORE INSERT ON package_version
  WHEN NEW.state IN ('validating','scanning','pending_review') OR NEW.rejection IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'package inserted in a pipeline state'); END;
CREATE TRIGGER package_rejection_cause_u BEFORE UPDATE OF state, rejection ON package_version
  WHEN (NEW.state = 'rejected' AND NEW.rejection IS NULL)
    OR (NEW.state NOT IN ('rejected','deleted') AND NEW.rejection IS NOT NULL)
  BEGIN SELECT RAISE(ABORT, 'package rejection cause mismatch'); END;
-- Seul un blocage de politique ou humain se lève : un rejet pour malware, pour format invalide ou sans
-- cause connue ne sort que par la suppression. Aucune cause ne se réécrit (un malware ne devient pas un
-- blocage de politique).
CREATE TRIGGER package_rejection_final BEFORE UPDATE OF state, rejection ON package_version
  WHEN OLD.state = 'rejected'
   AND ((coalesce(OLD.rejection, 'unknown') NOT IN ('policy','human') AND NEW.state <> 'deleted')
     OR (NEW.state IN ('rejected','deleted') AND NEW.rejection IS NOT OLD.rejection))
  BEGIN SELECT RAISE(ABORT, 'package rejection is final'); END;
-- La suppression est définitive.
CREATE TRIGGER package_deleted_final BEFORE UPDATE OF state, rejection ON package_version
  WHEN OLD.state = 'deleted' AND (NEW.state <> 'deleted' OR NEW.rejection IS NOT OLD.rejection)
  BEGIN SELECT RAISE(ABORT, 'package deletion is final'); END;
-- Revue : on n'y entre que depuis l'analyse (politique), un rejet levé, un paquet publié retiré, jamais
-- sans être passé par les analyses.
CREATE TRIGGER package_review_entry BEFORE UPDATE OF state ON package_version
  WHEN NEW.state = 'pending_review' AND OLD.state NOT IN ('scanning','rejected','approved','pending_review')
  BEGIN SELECT RAISE(ABORT, 'review entered from a forbidden state'); END;
-- Passage en approved : seulement depuis scanning (décision de politique) ou pending_review (décision
-- humaine), avec une décision allow ou warn prise depuis l'entrée dans l'état courant (4 yeux :
-- decision_four_eyes de 0001).
CREATE TRIGGER package_approved_decision BEFORE UPDATE OF state ON package_version
  WHEN NEW.state = 'approved' AND OLD.state <> 'approved'
   AND (OLD.state NOT IN ('scanning','pending_review')
     OR NOT EXISTS (SELECT 1 FROM decision
                    WHERE package_id = NEW.id AND verdict IN ('allow','warn') AND created_at >= OLD.updated_at
                      AND source = CASE OLD.state WHEN 'scanning' THEN 'policy' ELSE 'human' END))
  BEGIN SELECT RAISE(ABORT, 'approval requires an allow decision'); END;

-- Décision humaine : son auteur est un compte existant (decision.actor n'a pas de clé étrangère), sinon
-- le trigger des 4 yeux comparerait le déposant à un identifiant de jeton ou à une chaîne vide.
CREATE TRIGGER decision_human_account BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND NOT EXISTS (SELECT 1 FROM account WHERE id = NEW.actor)
  BEGIN SELECT RAISE(ABORT, 'human decision requires an existing account'); END;
-- Levée d'un blocage : 4 yeux aussi (docs/04 §1), même réglage que decision_four_eyes.
CREATE TRIGGER decision_four_eyes_lift BEFORE INSERT ON decision
  WHEN NEW.source = 'human' AND NEW.verdict = 'review'
   AND (SELECT state FROM package_version WHERE id = NEW.package_id) = 'rejected'
   AND NEW.actor = (SELECT uploaded_by FROM package_version WHERE id = NEW.package_id)
   AND (SELECT value FROM setting WHERE key = 'review.allow_self_approval') IS NOT '1'
  BEGIN SELECT RAISE(ABORT, 'four-eyes: uploader cannot lift own block'); END;
