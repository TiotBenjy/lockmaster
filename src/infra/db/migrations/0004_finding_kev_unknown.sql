-- Appartenance d'un constat au catalogue KEV : inconnue (NULL) tant que le catalogue n'a jamais été chargé
-- ou qu'il est périmé (docs/04 §2.4). Ramenée à 0, une règle `in_kev` réévaluée depuis la base (revue,
-- re-matching) mènerait à `allow` au lieu de la revue (docs/04 §3). SQLite ne modifie pas la contrainte
-- d'une colonne : la table est reconstruite à l'identique, in_kev sans NOT NULL ni valeur par défaut.
CREATE TABLE finding_new (
  id          INTEGER PRIMARY KEY,
  scan_run_id TEXT NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  package_id  TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  vuln_id     TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('unknown','negligible','low','medium','high','critical')),
  cvss        REAL, epss REAL, epss_percentile REAL,
  in_kev      INTEGER CHECK (in_kev IN (0, 1)),   -- NULL = inconnu
  fix_state   TEXT, fix_versions TEXT,
  first_seen  INTEGER NOT NULL
);
INSERT INTO finding_new (id, scan_run_id, package_id, vuln_id, severity, cvss, epss, epss_percentile, in_kev,
                         fix_state, fix_versions, first_seen)
  SELECT id, scan_run_id, package_id, vuln_id, severity, cvss, epss, epss_percentile, in_kev,
         fix_state, fix_versions, first_seen
  FROM finding;
DROP TABLE finding;
ALTER TABLE finding_new RENAME TO finding;
CREATE INDEX finding_pkg ON finding(package_id);
CREATE INDEX finding_vuln ON finding(vuln_id);
