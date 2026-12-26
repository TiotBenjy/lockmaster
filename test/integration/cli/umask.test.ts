import { type ChildProcess, spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { freePort, installation } from '#test/helpers/cli.js';
import { readyForInit } from '#test/helpers/init.js';
import { REPO_ROOT, TSX_IMPORTS } from '#test/helpers/run-script.js';

// Le masque hérité n'est pas sûr partout (022 dans un conteneur, où le groupe principal 10101 est
// partagé avec nginx) : l'application fixe le sien (027), comme UMask= de lockmaster.service.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

/** Code de sortie et sortie d'erreur ; asynchrone : le signataire de test tourne dans ce processus. */
function finished(child: ChildProcess): Promise<{ status: number | null; stderr: string }> {
  let stderr = '';
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
  return new Promise((resolve) => child.once('exit', (status) => resolve({ status, stderr })));
}

describe('masque de création de fichiers de lockmaster', () => {
  it('aucun fichier créé par init n est accessible à « others », même avec un masque hérité de 000', async () => {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const ready = await readyForInit(install);
    cleanups.push(ready.stop);
    // Le masque 000 est posé le temps de l'appel à spawn, qui crée l'enfant de façon synchrone : l'enfant
    // en hérite, sans passer par un shell.
    const previous = process.umask(0o000);
    let child: ChildProcess;
    try {
      child = spawn(process.execPath, [...TSX_IMPORTS, 'src/main.ts', ...ready.initArgs], {
        cwd: REPO_ROOT,
        shell: false,
        stdio: ['ignore', 'ignore', 'pipe'],
        timeout: 60_000,
      });
    } finally {
      process.umask(previous);
    }
    const result = await finished(child);
    expect(result.status, result.stderr).toBe(0);
    const database = join(install.dataDir, 'lockmaster.db');
    expect(statSync(database).mode & 0o027).toBe(0);
  });
});
