import type { Db } from '#db/connection.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';

/** Version amont connue : le dépôt est la cible d'une source indexée. */
export function indexUpstream(db: Db, repo: RepositoryRecord, name: string, version: string): void {
  const source = `source-${repo.id}`;
  db.prepare(
    `INSERT OR IGNORE INTO upstream_source (id, name, format, base_url, suites, archs, trusted_keys, target_repo_id)
     VALUES (?, ?, ?, 'https://amont.example.org/', '[]', '[]', 'cles', ?)`,
  ).run(source, source, repo.format, repo.id);
  db.prepare(`INSERT INTO upstream_package VALUES (?, ?, ?, 'x86_64', 'p', 1, ?, '{}', NULL)`).run(
    source,
    name,
    version,
    'a'.repeat(64),
  );
}
