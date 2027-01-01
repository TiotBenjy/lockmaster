-- Ce qu'un paquet ajoute à l'index de chaque architecture qui le liste (docs/04 §3.1), calculé à l'analyse. Une ligne par
-- budget de son format ; aucune pour un deb. Une ligne absente est un coût inconnu, jamais un coût nul.
CREATE TABLE package_index_cost (
  package_id TEXT NOT NULL REFERENCES package_version(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('apk-resolution','apk-directoryless','rpm-index-bytes')),
  cost       INTEGER NOT NULL CHECK (typeof(cost) = 'integer' AND cost BETWEEN 0 AND 9007199254740991),
  PRIMARY KEY (package_id, kind)
) WITHOUT ROWID;

-- Total d'un canal, lu à chaque entrée : dans la table, `state` vient après les métadonnées et la liste des fichiers, qu'il
-- faudrait parcourir pour chaque paquet.
CREATE INDEX package_version_budget ON package_version(repo_id, state, arch, name, id);
