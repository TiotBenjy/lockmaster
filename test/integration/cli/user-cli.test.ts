import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { openDatabase } from '#db/connection.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { testPassword } from '#test/helpers/secrets.js';

// `lockmaster user add|passwd|disable|list` (docs/06 §4) : même service que l'API, mot de passe jamais en argument.

let install: ReturnType<typeof installation>;
let ready: InitReady;
let passwordFile: string;
const password = testPassword();

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  expect((await cli(ready.initArgs)).code).toBe(0);
  passwordFile = join(install.root, 'mot-de-passe');
  writeFileSync(passwordFile, `${password}\n`, { mode: 0o600 });
}, 120_000);
afterAll(async () => {
  await ready?.stop();
  install.cleanup();
});

const user = (...args: string[]) => cli(['user', ...args, '--config', install.config]);

function read<Row>(sql: string): Row[] {
  const db = openDatabase(join(install.dataDir, 'lockmaster.db'), { create: false });
  try {
    return db.prepare(sql).all() as Row[];
  } finally {
    db.close();
  }
}

describe('lockmaster user', () => {
  it('crée un compte sans droit, le liste, change son mot de passe puis le désactive', async () => {
    const added = await user('add', '--name', 'carol', '--email', 'carol@example.org', '--password-file', passwordFile);
    expect(added).toMatchObject({ code: 0, stderr: '' });
    expect(added.stdout).toMatch(/compte créé : [0-9A-Z]{26} \(carol\), sans aucun rôle/);

    const before = read<{ hash: string }>("SELECT password_hash AS hash FROM account WHERE username = 'carol'");
    expect((await user('passwd', '--name', 'carol', '--password-file', passwordFile)).code).toBe(0);
    const after = read<{ hash: string }>("SELECT password_hash AS hash FROM account WHERE username = 'carol'");
    expect(after).not.toEqual(before);

    expect((await user('disable', '--name', 'carol')).code).toBe(0);
    const list = (await user('list')).stdout;
    expect(list).toMatch(/\tcarol\tdésactivé\tlocal\t-/);
    expect(list).toMatch(/\tadmin\tactif\tlocal\tadmin/);
    expect(JSON.stringify([added, list])).not.toMatch(new RegExp(`scrypt|${password}`));

    const actions = read<{ action: string; actor: string }>(
      "SELECT action, actor FROM audit_event WHERE action LIKE 'account.%' ORDER BY seq DESC LIMIT 3",
    );
    expect(actions.map((entry) => entry.action)).toEqual([
      'account.disable',
      'account.password_change',
      'account.create',
    ]);
    expect(actions.every((entry) => entry.actor.startsWith('cli:'))).toBe(true);
  });

  it('remplace le mot de passe d un admin, mais ne désactive pas le dernier', async () => {
    expect((await user('passwd', '--name', 'admin', '--password-file', passwordFile)).code).toBe(0);
    const refused = await user('disable', '--name', 'admin');
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain('aucun administrateur local actif');
  });

  it.each([
    ['compte inconnu', ['disable', '--name', 'absent'], 1, /compte inconnu/],
    ['sans nom', ['add'], 64, /--name est obligatoire/],
    ['mot de passe en argument', ['add', '--name', 'x', '--password', 'x'], 64, /--password/],
    ['sans terminal ni fichier', ['add', '--name', 'x'], 1, /--password-file/],
  ])('refuse : %s', async (_label, args, code, message) => {
    const refused = await user(...args);
    expect(refused.code).toBe(code);
    expect(refused.stderr).toMatch(message);
  });

  it('refuse un mot de passe trop court', async () => {
    const weak = join(install.root, 'court');
    writeFileSync(weak, 'court\n', { mode: 0o600 });
    const refused = await user('add', '--name', 'dave', '--password-file', weak);
    expect(refused.code).toBe(1);
    expect(read("SELECT 1 FROM account WHERE username = 'dave'")).toEqual([]);
  });
});
