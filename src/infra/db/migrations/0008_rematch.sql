-- Re-matching quotidien (docs/04 §5).
-- Lectures par paquet de la dernière analyse d'un type et des constats d'une analyse, à chaque passage et à
-- chaque rapport : sans index, un parcours complet de scan_run par paquet.
CREATE INDEX scan_run_package_scanner ON scan_run(package_id, scanner, started_at);
CREATE INDEX finding_scan_run ON finding(scan_run_id);

-- Couples règle-vulnérabilité de chaque évaluation de la politique (scan_run `policy`) qui retiendraient le
-- paquet, au complet (le résumé d'affichage est borné), avec leur verdict et leur certitude : le re-matching
-- les compare à ceux de l'évaluation acceptée à l'approbation et de la précédente. vuln_id vide : règle de
-- paquet. certain = 0 : le couple ne tient qu'à un fait inconnu (flux périmé).
CREATE TABLE policy_match (
  scan_run_id TEXT NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  rule_id     TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 64),
  vuln_id     TEXT NOT NULL CHECK (length(vuln_id) <= 128),
  verdict     TEXT NOT NULL CHECK (verdict IN ('review','block')),
  certain     INTEGER NOT NULL CHECK (certain IN (0,1)),
  PRIMARY KEY (scan_run_id, rule_id, vuln_id)
) WITHOUT ROWID;

-- Aggravation en cours d'un paquet publié : couples non acceptés de sa dernière évaluation (JSON borné),
-- supprimée quand elle disparaît ou que le paquet n'est plus approuvé. Lue par le rapport.
CREATE TABLE rematch_escalation (
  package_id   TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  verdict      TEXT NOT NULL CHECK (verdict IN ('review','block')),
  unaccepted   TEXT NOT NULL CHECK (json_valid(unaccepted)),
  escalated_at INTEGER NOT NULL
);

-- Série d'échecs ouverte du re-matching d'un paquet (code du premier échec), fermée par un passage réussi ou
-- quand le paquet n'est plus approuvé. Chaque ouverture et fermeture est aussi auditée.
CREATE TABLE rematch_failure (
  package_id TEXT PRIMARY KEY REFERENCES package_version(id) ON DELETE CASCADE,
  code       TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 64),
  failed_at  INTEGER NOT NULL
);

-- Retraits automatiques du re-matching, comptés sur 24 heures glissantes par le plafond (docs/04 §5) : le
-- compte tient malgré les passages répétés, les rejeux et les redémarrages. Sans clé étrangère, pour qu'un
-- paquet supprimé depuis compte encore ; les lignes sorties de la fenêtre sont effacées à chaque passage.
CREATE TABLE rematch_retirement (
  package_id TEXT NOT NULL CHECK (length(package_id) BETWEEN 1 AND 64),
  retired_at INTEGER NOT NULL
);
CREATE INDEX rematch_retirement_at ON rematch_retirement(retired_at);
