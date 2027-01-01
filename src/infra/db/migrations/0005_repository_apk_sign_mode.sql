-- lockmaster:foreign_keys=off
-- Un dépôt apk est toujours en mode `preserve` : ses paquets sont publiés sans re-signature (ADR-0017,
-- décision 4). SQLite n'ajoute pas de contrainte à une table existante : elle est reconstruite à
-- l'identique, avec le CHECK. Un dépôt apk en `resign` passe en `preserve`, seul mode qui ait un sens pour
-- lui ; l'application n'en a jamais créé, seule une écriture directe en base a pu le faire : pas d'entrée
-- d'audit. Clés étrangères désactivées : d'autres tables référencent repository.
CREATE TABLE repository_new (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64 AND name GLOB '[a-z0-9]*' AND name NOT GLOB '*[^a-z0-9.-]*' AND name NOT LIKE '%..%'),
  format      TEXT NOT NULL CHECK (format IN ('deb','rpm','apk')),
  distro      TEXT NOT NULL,
  codename    TEXT,
  components  TEXT NOT NULL DEFAULT '["main"]' CHECK (json_valid(components)),
  sign_mode   TEXT NOT NULL DEFAULT 'resign' CHECK (sign_mode IN ('preserve','resign')),
  signing_key_id TEXT REFERENCES signing_key(id),
  require_auth INTEGER NOT NULL DEFAULT 1 CHECK (require_auth IN (0,1)),
  allowed_names TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(allowed_names)),
  origin_label TEXT NOT NULL,
  policy_id   TEXT REFERENCES policy(id),
  created_at  INTEGER NOT NULL,
  CHECK (format <> 'apk' OR sign_mode = 'preserve')
);
INSERT INTO repository_new (id, name, format, distro, codename, components, sign_mode, signing_key_id,
                            require_auth, allowed_names, origin_label, policy_id, created_at)
  SELECT id, name, format, distro, codename, components,
         CASE format WHEN 'apk' THEN 'preserve' ELSE sign_mode END,
         signing_key_id, require_auth, allowed_names, origin_label, policy_id, created_at
  FROM repository;
DROP TABLE repository;
ALTER TABLE repository_new RENAME TO repository;
