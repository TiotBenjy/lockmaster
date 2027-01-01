import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { openDatabase } from '#db/connection.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { testPassword } from '#test/helpers/secrets.js';

// Connexion locale et contrôle d'accès web à travers `serve` tel qu'il est assemblé (docs/02 §3.4).

let install: ReturnType<typeof installation>;
let ready: InitReady;
let running: Awaited<ReturnType<typeof startServer>>;
let base: string;

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  const config = loadConfig({ path: install.config, env: {} });
  base = `http://127.0.0.1:${config.http.listen.port}`;
  running = await startServer(config);
}, 120_000);

afterAll(async () => {
  await running?.stop();
  await ready?.stop();
  install.cleanup();
});

function post(path: string, fields: Record<string, string>, cookie = '') {
  const body = new URLSearchParams(fields);
  return fetch(`${base}${path}`, { method: 'POST', headers: { cookie }, body, redirect: 'manual' });
}

describe('serve : connexion locale', () => {
  it('refuse un mauvais mot de passe au compte de secours, et le compte', async () => {
    const { token } = generateSecretToken();
    const db = openDatabase(join(install.dataDir, 'lockmaster.db'), { create: false });
    try {
      const { username } = db.prepare('SELECT username FROM account').get() as { username: string };
      const fields = { _csrf: token, username, password: testPassword() };
      const response = await post('/login', fields, `__Host-lockmaster_login=${token}`);
      expect(response.status).toBe(401);
      expect(await response.json()).toMatchObject({ error: { code: 'LOGIN_FAILED' } });
      expect(db.prepare('SELECT failed_logins AS n FROM account WHERE username = ?').get(username)).toEqual({ n: 1 });
    } finally {
      db.close();
    }
  });

  it('exige un jeton CSRF pour se connecter et une session pour se déconnecter', async () => {
    expect((await post('/login', { username: 'x', password: 'x' })).status).toBe(403);
    expect((await post('/logout', {})).status).toBe(401);
  });
});
