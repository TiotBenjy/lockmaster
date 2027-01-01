import {
  chmodSync,
  existsSync,
  lutimesSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createLogger } from '#log';
import { purgeTmpDirectory } from '#storage/tmp-purge.js';
import { FakeClock } from '#test/fakes/clock.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';
import { makeTree } from '#test/helpers/run-script.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

const NOW = new Date('2026-10-25T10:00:00Z');
const HOUR_MS = 3_600_000;
// Une entrée vieille de plus de 24 h est un reste d'un processus arrêté ; une entrée plus récente peut être
// en cours d'écriture par un autre processus lockmaster.
const STALE = new Date(NOW.getTime() - 25 * HOUR_MS);
const RECENT = new Date(NOW.getTime() - HOUR_MS);

function setup(files: Record<string, string>) {
  const { root, cleanup } = makeTree({ ...files, 'outside/secret.txt': 'à garder' });
  cleanups.push(cleanup);
  const logs = new LogCapture();
  const options = {
    dir: join(root, 'data/tmp'),
    clock: new FakeClock(NOW),
    logger: createLogger(testConfig().log, logs),
  };
  return { root, tmp: join(root, 'data/tmp'), outside: join(root, 'outside'), logs, options };
}

function age(path: string, date: Date): void {
  utimesSync(path, date, date);
}

/** Date d'un lien symbolique lui-même, sans toucher à sa cible. */
function ageLink(path: string, date: Date): void {
  lutimesSync(path, date, date);
}

describe('purge de data/tmp au démarrage', () => {
  it('ignore un dossier tmp absent sans le créer', async () => {
    const { tmp, options, logs } = setup({ 'data/keep': '' });

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 0, kept: 0, failed: 0 });
    expect(existsSync(tmp)).toBe(false);
    expect(logs.lines.find((line) => line['event'] === 'storage.tmp_purged')).toMatchObject({ removed: 0 });
  });

  it('supprime les fichiers .part et les sous-dossiers anciens, sans journaliser leurs noms', async () => {
    const { tmp, options, logs } = setup({
      'data/tmp/0123456789abcdef0123456789abcdef.part': 'upload interrompu',
      'data/tmp/fedcba9876543210fedcba9876543210/sbom.json': '{}',
      'data/tmp/fedcba9876543210fedcba9876543210/tmp/grype-1': 'x',
    });
    age(join(tmp, '0123456789abcdef0123456789abcdef.part'), STALE);
    age(join(tmp, 'fedcba9876543210fedcba9876543210'), STALE);

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 2, kept: 0, failed: 0 });
    expect(readdirSync(tmp)).toEqual([]);
    expect(logs.lines.find((line) => line['event'] === 'storage.tmp_purged')).toMatchObject({
      removed: 2,
      kept: 0,
      failed: 0,
    });
    expect(logs.text()).not.toContain('0123456789abcdef');
    expect(logs.text()).not.toContain('fedcba9876543210');
  });

  it("garde les entrées récentes, qu'un autre processus peut être en train d'écrire", async () => {
    const { tmp, options } = setup({
      'data/tmp/aaaa.part': 'en cours',
      'data/tmp/bbbb.part': 'abandonné',
    });
    age(join(tmp, 'aaaa.part'), RECENT);
    age(join(tmp, 'bbbb.part'), STALE);

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 1, kept: 1, failed: 0 });
    expect(readdirSync(tmp)).toEqual(['aaaa.part']);
  });

  it('supprime un lien symbolique sans toucher à sa cible, même dans un sous-dossier', async () => {
    const { tmp, outside, options } = setup({ 'data/tmp/call/sbom.json': '{}' });
    symlinkSync(join(outside, 'secret.txt'), join(tmp, 'link-to-file'));
    symlinkSync(outside, join(tmp, 'call', 'link-to-dir'));
    ageLink(join(tmp, 'link-to-file'), STALE);
    age(join(tmp, 'call'), STALE);

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 2, kept: 0, failed: 0 });
    expect(readdirSync(tmp)).toEqual([]);
    expect(readFileSync(join(outside, 'secret.txt'), 'utf8')).toBe('à garder');
  });

  it('refuse de purger un dossier tmp qui est un lien symbolique (démarrage refusé)', async () => {
    const { root, outside, options } = setup({ 'data/keep': '' });
    age(join(outside, 'secret.txt'), STALE);
    symlinkSync(outside, join(root, 'data/tmp'));

    await expect(purgeTmpDirectory(options)).rejects.toMatchObject({ code: 'PATH_TMP_UNSAFE' });
    expect(readFileSync(join(outside, 'secret.txt'), 'utf8')).toBe('à garder');
  });

  it("refuse de purger un tmp qui n'est pas un dossier", async () => {
    const { tmp, options } = setup({ 'data/tmp': 'fichier' });

    await expect(purgeTmpDirectory(options)).rejects.toMatchObject({ code: 'PATH_TMP_INVALID' });
    expect(readFileSync(tmp, 'utf8')).toBe('fichier');
  });

  it('compte et journalise sans nom une entrée impossible à supprimer, sans bloquer le démarrage', async () => {
    const { tmp, options, logs } = setup({ 'data/tmp/cccc.part': 'reste' });
    age(join(tmp, 'cccc.part'), STALE);
    mkdirSync(join(tmp, 'dddd'));
    age(join(tmp, 'dddd'), STALE);
    chmodSync(tmp, 0o500);
    cleanups.push(() => chmodSync(tmp, 0o700));

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 0, kept: 0, failed: 2 });
    const failures = logs.lines.filter((line) => line['event'] === 'storage.tmp_purge_failed');
    expect(failures).toHaveLength(2);
    expect(failures[0]).toMatchObject({ code: 'EACCES' });
    expect(logs.text()).not.toContain('cccc');
    expect(logs.text()).not.toContain('dddd');
  });
});

// Le fichier écrit par writeFileSync est daté de maintenant : sans `age`, il est récent.
describe('âge des entrées', () => {
  it('ne supprime pas une entrée datée dans le futur (horloge décalée)', async () => {
    const { tmp, options } = setup({ 'data/tmp/eeee.part': 'x' });
    age(join(tmp, 'eeee.part'), new Date(NOW.getTime() + HOUR_MS));
    writeFileSync(join(tmp, 'ffff.part'), 'x');
    age(join(tmp, 'ffff.part'), STALE);

    const result = await purgeTmpDirectory(options);

    expect(result).toEqual({ removed: 1, kept: 1, failed: 0 });
    expect(readdirSync(tmp)).toEqual(['eeee.part']);
  });
});
