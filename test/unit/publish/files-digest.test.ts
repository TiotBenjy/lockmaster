import { describe, expect, it } from 'vitest';
import { stagedFilesDigest } from '#publish/staging.js';

// Empreinte d'une génération : mêmes chemins et mêmes contenus, rien d'autre. L'ordre de lecture du disque
// ne compte pas, et deux listes différentes ne donnent jamais le même texte à hacher.

const bytes = (text: string) => new TextEncoder().encode(text);
const digest = (files: Record<string, string>) =>
  stagedFilesDigest(new Map(Object.entries(files).map(([path, text]) => [path, bytes(text)])));

describe('empreinte des fichiers d une génération', () => {
  it('est le SHA-256 du JSON des paires [chemin, sha256] triées', () => {
    // printf '[["a","<sha256 de x>"],["b/c","<sha256 de y>"]]' | sha256sum
    expect(digest({ 'b/c': 'y', a: 'x' })).toBe('936f5a37b4344c54f44924b7bceb7c71077d91f3dc45593241b71fca054b7e11');
  });

  it('ne dépend pas de l ordre des fichiers', () => {
    expect(digest({ a: '1', b: '2', 'a/c': '3' })).toBe(digest({ 'a/c': '3', b: '2', a: '1' }));
  });

  it.each([
    ['un contenu changé', { a: '1', b: '3' }],
    ['un fichier renommé', { a: '1', c: '2' }],
    ['un fichier en moins', { a: '1' }],
    ['un fichier vide en plus', { a: '1', b: '2', c: '' }],
    ['deux contenus échangés', { a: '2', b: '1' }],
  ])('change avec %s', (_case, files) => {
    expect(digest(files)).not.toBe(digest({ a: '1', b: '2' }));
  });
});
