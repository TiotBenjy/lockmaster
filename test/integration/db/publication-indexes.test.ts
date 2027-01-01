import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { referencedPackagePaths } from '#db/repos/publication.js';
import { artifactFamily } from '#db/repos/retirement.js';

// Requêtes de la publication et du retrait dont le coût doit suivre la taille du dépôt, pas son carré : elles
// tiennent le fil principal. Le plan est celui de la requête réellement préparée, sans mesure de temps.

let db: Db;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => {
  vi.restoreAllMocks();
  db.close();
});

/** Plan de chaque requête préparée pendant `read`. */
function plansOf(read: () => unknown): string[] {
  const prepare = vi.spyOn(db, 'prepare');
  read();
  const queries = prepare.mock.calls.map(([sql]) => sql);
  prepare.mockRestore();
  return queries.map((sql) => {
    const parameters = Array.from(sql.matchAll(/\?/g), () => null);
    const steps = db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...parameters) as { detail: string }[];
    return steps.map((step) => step.detail).join('\n');
  });
}

describe('index des requêtes de publication', () => {
  it('le ramassage retrouve le paquet d un fichier par son artefact', () => {
    const plans = plansOf(() => referencedPackagePaths(db, 'local'));
    expect(plans).toHaveLength(2);
    for (const plan of plans) expect(plan).toMatch(/SEARCH package_version USING .*INDEX package_version_artifact/);
  });

  it('les fichiers successifs d un paquet se retrouvent sans lire tous les artefacts', () => {
    const [plan] = plansOf(() => artifactFamily(db, 'a'.repeat(64)));
    expect(plan).toContain('INDEX artifact_derived_from');
    expect(plan).not.toContain('SCAN artifact');
  });
});
