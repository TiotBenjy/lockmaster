-- Empreinte des fichiers signés d'une génération, telle que construite (ADR-0003) : SHA-256 de la liste triée
-- des chemins et de leurs empreintes. Une ancienne génération du même canal, copiée à la place de la
-- dernière en staging, a des signatures valides : seule cette empreinte la distingue. NULL = génération
-- antérieure à cette migration, reconstruite au lieu d'être renvoyée.
ALTER TABLE generation ADD COLUMN files_sha256 TEXT CHECK (
  files_sha256 IS NULL
  OR (typeof(files_sha256) = 'text' AND length(files_sha256) = 64 AND files_sha256 NOT GLOB '*[^0-9a-f]*')
);
