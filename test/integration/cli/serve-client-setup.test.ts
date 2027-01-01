import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import type { RepositoryClientSetup } from '#repos/client-setup.types.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { createDebRepository, grantUploader } from '#test/helpers/upload-install.js';

// Configuration client à travers `serve` tel qu'il est assemblé (docs/06 §2) : dépôts et jetons créés par la
// CLI, cible lue dans la configuration, portée du jeton appliquée par le contrôle d'accès réel.

const REPO = 'interne';
const OTHER_REPO = 'autre';

let install: ReturnType<typeof installation>;
let ready: InitReady;
let running: Awaited<ReturnType<typeof startServer>>;
let base: string;
let publicKey: string;

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  publicKey = (await createDebRepository(install.config, REPO)).publicKey;
  await createDebRepository(install.config, OTHER_REPO);
  // Le rôle uploader, global ici, comprend repo:read : seule la portée du jeton limite donc les dépôts.
  grantUploader(install.dataDir);
  const config = loadConfig({ path: install.config, env: {} });
  base = `http://127.0.0.1:${config.http.listen.port}`;
  running = await startServer(config);
}, 120_000);

afterAll(async () => {
  await running?.stop();
  await ready?.stop();
  install.cleanup();
});

async function readToken(name: string, repo: string): Promise<string> {
  const created = await cli([
    ...['token', 'create', '--config', install.config, '--user', 'ci', '--name', name],
    ...['--scopes', `repo:read:${repo}`, '--expires', '1d'],
  ]);
  const token = /^lkm_[A-Za-z0-9_-]{43}$/m.exec(created.stdout)?.[0];
  if (created.code !== 0 || token === undefined) throw new Error(`token create : ${created.stderr}`);
  return token;
}

const clientSetup = (repo: string, token?: string) =>
  fetch(`${base}/api/v1/repos/${repo}/client-setup?client=apt`, {
    headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
  });

describe('serve : configuration client', () => {
  it('rend la clé du dépôt et l URL de la cible configurée', async () => {
    const response = await clientSetup(REPO, await readToken('lecture', REPO));
    expect(response.status).toBe(200);
    const setup = (await response.json()) as RepositoryClientSetup;
    expect(setup).toMatchObject({ repo: REPO, target: 'local', channel: 'stable', client: 'apt' });
    expect(setup.files[0]?.content.trim()).toBe(publicKey.trim());
    expect(setup.files.at(-1)?.content).toContain(`URIs: http://127.0.0.1:1/apt/${REPO}\n`);
  });

  it('refuse un jeton limité à un autre dépôt, comme pour un dépôt inconnu', async () => {
    const token = await readToken('autre-depot', OTHER_REPO);
    expect((await clientSetup(OTHER_REPO, token)).status).toBe(200);
    const responses = [await clientSetup(REPO, token), await clientSetup('inconnu', token)];
    for (const response of responses) {
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ error: { code: 'FORBIDDEN' } });
    }
  });

  it('exige un jeton', async () => {
    expect((await clientSetup(REPO)).status).toBe(401);
  });
});
