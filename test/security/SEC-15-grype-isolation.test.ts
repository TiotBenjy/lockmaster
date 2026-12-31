import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { createGrypeScanner } from '#scan/grype.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { grypeOutput, installFakeGrype } from '#test/helpers/fake-grype.js';
import { vulnerableSbom } from '#test/helpers/vuln-samples.js';

// SEC-15 : une configuration Grype trouvée dans le répertoire courant, HOME ou les dossiers XDG pourrait
// masquer des vulnérabilités (règle `ignore:`). Grype est donc lancé avec un environnement entièrement
// reconstruit, rien d'hérité de l'application, et un répertoire courant vide propre à chaque appel ; la
// mise à jour de la base et la vérification de version sont coupées, et tout appel réseau passe par un
// proxy sans écoute. Le vrai Grype est éprouvé contre ces pièges en e2e (test/e2e/scan/grype.test.ts).

const root = mkdtempSync(join(tmpdir(), 'lockmaster-sec15-'));
const workDir = join(root, 'work');
const dbDir = join(root, 'vulndb');
const DEAD_PROXY = 'http://127.0.0.1:9';
mkdirSync(workDir);
afterEach(() => vi.unstubAllEnvs());
afterAll(() => rmSync(root, { recursive: true, force: true }));

async function scanOnce() {
  const fake = installFakeGrype(root, { scan: { stdout: grypeOutput('deb') } });
  const scanner = createGrypeScanner({
    binary: fake.binary,
    dbDir,
    workDir,
    timeoutMs: 20_000,
    maxDbAgeMs: 5 * 24 * 3600 * 1000,
    clock: new FakeClock(new Date('2026-12-31T00:00:00Z')),
    random: new FakeRandom('sec15'),
  });
  await scanner.scan(vulnerableSbom('deb'));
  const [call] = fake.calls();
  if (call === undefined) throw new Error('Grype n a pas été lancé');
  return call;
}

describe('SEC-15 : isolement de Grype', () => {
  it('rien n est hérité de l environnement de l application, ni GRYPE_*, ni secret, ni proxy', async () => {
    vi.stubEnv('GRYPE_ONLY_FIXED', 'true');
    vi.stubEnv('GRYPE_DB_AUTO_UPDATE', 'true');
    vi.stubEnv('LOCKMASTER_SECRET_TEST', 'secret');
    vi.stubEnv('HTTPS_PROXY', 'http://proxy.example:3128');
    const { env } = await scanOnce();
    expect(env).not.toHaveProperty('GRYPE_ONLY_FIXED');
    expect(env).not.toHaveProperty('LOCKMASTER_SECRET_TEST');
    expect(env).toMatchObject({ GRYPE_DB_AUTO_UPDATE: 'false', HTTPS_PROXY: DEAD_PROXY });
  });

  it('HOME, XDG_CONFIG_HOME, XDG_CONFIG_DIRS et le répertoire courant désignent un dossier vide à part', async () => {
    const { env, cwd, cwdEntries } = await scanOnce();
    expect(cwd).not.toBe(process.cwd());
    expect(cwd.startsWith(workDir)).toBe(true);
    expect(cwdEntries).toEqual([]);
    for (const name of ['HOME', 'XDG_CONFIG_HOME', 'XDG_CONFIG_DIRS', 'XDG_CACHE_HOME', 'XDG_DATA_HOME']) {
      expect(env[name], name).toBe(cwd);
    }
  });

  it('aucune mise à jour ni vérification réseau pendant une analyse', async () => {
    const { env } = await scanOnce();
    expect(env).toMatchObject({
      GRYPE_DB_AUTO_UPDATE: 'false',
      GRYPE_CHECK_FOR_APP_UPDATE: 'false',
      GRYPE_DB_VALIDATE_AGE: 'true',
      GRYPE_DB_UPDATE_URL: 'https://grype.anchore.io/databases',
      GRYPE_DB_CACHE_DIR: dbDir,
      HTTP_PROXY: DEAD_PROXY,
      HTTPS_PROXY: DEAD_PROXY,
      ALL_PROXY: DEAD_PROXY,
      NO_PROXY: '',
    });
  });
});
