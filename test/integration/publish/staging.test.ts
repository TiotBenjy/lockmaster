import { mkdtempSync, readdirSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readStaged, removeStaged, stagedDirectory, writeStaged } from '#publish/staging.js';

// Staging des générations (ADR-0003, étape 1) : une génération y est complète ou absente, jamais
// écrasée, relue à l'identique pour chaque cible ; fichiers privés à l'application.

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function newStaging(): string {
  const root = mkdtempSync(join(tmpdir(), 'lockmaster-staging-'));
  roots.push(root);
  return root;
}

const enc = (text: string) => new TextEncoder().encode(text);
const files = new Map([
  ['InRelease', enc('signé')],
  ['main/binary-amd64/Packages', enc('Package: a\n')],
]);

describe('staging des générations', () => {
  it('écrit puis relit une génération à l identique, en fichiers privés', async () => {
    const directory = stagedDirectory(newStaging(), 'apt/r/_gen/stable/000001');
    await writeStaged(directory, files);
    expect(await readStaged(directory)).toEqual(files);
    expect(statSync(join(directory, 'InRelease')).mode & 0o777).toBe(0o600);
  });

  it('refuse d écraser une génération déjà en staging', async () => {
    const directory = stagedDirectory(newStaging(), 'apt/r/_gen/stable/000001');
    await writeStaged(directory, files);
    await expect(writeStaged(directory, new Map([['InRelease', enc('autre')]]))).rejects.toMatchObject({
      code: 'PUBLISH_STAGING_EXISTS',
    });
    expect(await readStaged(directory)).toEqual(files);
  });

  it('refuse un chemin non conforme sans rien écrire', async () => {
    const staging = newStaging();
    expect(() => stagedDirectory(staging, '../escape')).toThrow();
    const directory = stagedDirectory(staging, 'apt/r/_gen/stable/000002');
    await expect(writeStaged(directory, new Map([['../../x', enc('')]]))).rejects.toMatchObject({
      code: 'PUBLISHED_PATH_INVALID',
    });
    expect(readdirSync(staging)).toEqual([]);
  });

  it('rend null pour une génération absente et la supprime sans erreur', async () => {
    const directory = stagedDirectory(newStaging(), 'apt/r/_gen/stable/000003');
    expect(await readStaged(directory)).toBeNull();
    await writeStaged(directory, files);
    await removeStaged(directory);
    expect(await readStaged(directory)).toBeNull();
  });

  it('refuse un lien planté dans une génération en staging', async () => {
    const directory = stagedDirectory(newStaging(), 'apt/r/_gen/stable/000004');
    await writeStaged(directory, files);
    symlinkSync('/etc/hostname', join(directory, 'piege'));
    await expect(readStaged(directory)).rejects.toMatchObject({ code: 'PUBLISH_STAGING_INVALID' });
  });
});
