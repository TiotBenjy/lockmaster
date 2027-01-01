import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { upstreamNamesAmong } from '#db/repos/policy-inputs.js';
import { insertFormatRepository } from '#test/helpers/format-repository.js';
import { indexUpstream } from '#test/helpers/upstream.js';

// Lectures de la politique (docs/04 §3) dont la taille dépend du paquet évalué.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
});
afterEach(() => db.close());

describe('noms protégés parmi les noms visés', () => {
  it('accepte plus de noms que SQLite n admet de variables dans une requête', () => {
    const repo = insertFormatRepository(db, 'rpm');
    indexUpstream(db, repo, 'nom-0', '1.0-1');
    indexUpstream(db, repo, 'nom-32999', '1.0-1');
    const names = Array.from({ length: 33_000 }, (_, index) => `nom-${index}`);
    expect(upstreamNamesAmong(db, repo.distro, names)).toEqual(new Set(['nom-0', 'nom-32999']));
  });
});
