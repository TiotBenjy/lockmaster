-- Insertion d'un paquet en received seulement (docs/04 §1, invariant 1) : 0003 ne refusait que les états
-- intermédiaires du pipeline, et une insertion directe en approved aurait rendu un paquet publiable sans
-- analyse ni décision. Seule exception, un rejet sans cause : définitif (package_rejection_final), il ne mène
-- jamais à une publication. Jamais de cause à l'insertion (un rejet levable contournerait les analyses).
DROP TRIGGER package_insert_state;
CREATE TRIGGER package_insert_state BEFORE INSERT ON package_version
  WHEN NEW.state NOT IN ('received','rejected') OR NEW.rejection IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'package must be inserted as received'); END;
