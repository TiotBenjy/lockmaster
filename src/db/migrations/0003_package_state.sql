-- Garanties de la machine à états des paquets imposées par la base (docs/04 §1, S7, S8, SEC-25).
-- src/pipeline/transition.ts les applique déjà ; ces triggers tiennent même face à une écriture directe.

-- Cause d'un rejet, fixée par l'événement qui y mène (format, malware, politique, décision humaine) :
-- obligatoire dans l'état rejected, conservée à la suppression, absente ailleurs.
ALTER TABLE package_version ADD COLUMN rejection TEXT CHECK (rejection IN ('format','malware','policy','human'));
-- Début de la dernière validation : les analyses d'une tentative précédente ne comptent pas.
ALTER TABLE package_version ADD COLUMN validation_started_at INTEGER;

-- À l'insertion, seule une cause hors de rejected et deleted est refusée : l'application n'insère qu'en
-- received, et un rejet sans cause ne se lève pas (src/pipeline/state.ts).
CREATE TRIGGER package_rejection_cause_i BEFORE INSERT ON package_version
  WHEN NEW.state NOT IN ('rejected','deleted') AND NEW.rejection IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'package rejection cause mismatch'); END;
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
-- Passage en approved : une décision allow ou warn, prise depuis l'entrée dans l'état courant, par la
-- politique depuis scanning ou par un humain depuis pending_review (4 yeux : decision_four_eyes de 0001).
CREATE TRIGGER package_approved_decision BEFORE UPDATE OF state ON package_version
  WHEN NEW.state = 'approved' AND OLD.state <> 'approved'
   AND NOT EXISTS (SELECT 1 FROM decision
                   WHERE package_id = NEW.id AND verdict IN ('allow','warn') AND created_at >= OLD.updated_at
                     AND source = CASE OLD.state WHEN 'scanning' THEN 'policy' ELSE 'human' END)
  BEGIN SELECT RAISE(ABORT, 'approval requires an allow decision'); END;
