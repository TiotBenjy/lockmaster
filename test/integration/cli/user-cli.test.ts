import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { openDatabase } from '#db/connection.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { testPassword } from '#test/helpers/secrets.js';

// `lockmaster user add|passwd|disable|enable|release|list` (docs/06 §4) : même service que l'API, mot de passe jamais en argument.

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

  it('réactive un compte, et confirme sur l hôte une désactivation faite depuis l application', async () => {
    expect((await user('add', '--name', 'erin', '--password-file', passwordFile)).code).toBe(0);
    const write = (sql: string) => {
      const db = openDatabase(join(install.dataDir, 'lockmaster.db'), { create: false });
      db.prepare(sql).run();
      db.close();
    };
    write("UPDATE account SET disabled = 1 WHERE username = 'erin'");
    const state = () => read("SELECT disabled, disabled_by_host FROM account WHERE username = 'erin'");
    expect((await user('disable', '--name', 'erin')).code).toBe(0);
    expect(state()).toEqual([{ disabled: 1, disabled_by_host: 1 }]);
    expect((await user('disable', '--name', 'erin')).code).toBe(1);

    const enabled = await user('enable', '--name', 'erin');
    expect(enabled).toMatchObject({ code: 0, stderr: '', stdout: expect.stringContaining('compte réactivé : erin') });
    expect(state()).toEqual([{ disabled: 0, disabled_by_host: 0 }]);
    expect(read('SELECT action, actor FROM audit_event ORDER BY seq DESC LIMIT 1')).toEqual([
      { action: 'account.enable', actor: expect.stringMatching(/^cli:/) },
    ]);
    expect((await user('enable', '--name', 'erin')).code).toBe(1);
  });

  it('note l auteur de chaque compte : init et la CLI ne laissent aucun mot de passe connu d un admin', () => {
    const rows = read<{ username: string; created_by: string }>('SELECT username, created_by FROM account ORDER BY id');
    expect(rows[0]).toEqual({ username: 'admin', created_by: 'cli:init' });
    expect(rows.slice(1).every((row) => /^cli:/.test(row.created_by))).toBe(true);
    expect(read('SELECT * FROM account_controller')).toEqual([]);
  });

  it('release : l hôte lève le contrôle d un admin, nomme cet admin et rappelle l adresse', async () => {
    const args = ['--name', 'frank', '--email', 'frank@example.org', '--password-file', passwordFile];
    expect((await user('add', ...args)).code).toBe(0);
    expect((await user('release', '--name', 'frank')).stderr).toContain('aucun admin');
    const db = openDatabase(join(install.dataDir, 'lockmaster.db'), { create: false });
    db.prepare(
      `INSERT INTO account_controller (account_id, admin_id, reason, at)
       SELECT f.id, a.id, 'email', 0 FROM account f, account a WHERE f.username = 'frank' AND a.username = 'admin'`,
    ).run();
    db.close();

    const released = await user('release', '--name', 'frank');
    expect(released).toMatchObject({ code: 0, stderr: '' });
    expect(released.stdout).toMatch(/frank.*admin.*frank@example\.org/);
    expect(read('SELECT admin_id, reason FROM account_controller ORDER BY seq DESC LIMIT 1')).toEqual([
      { admin_id: null, reason: 'lifted' },
    ]);
    expect(read('SELECT action, actor FROM audit_event ORDER BY seq DESC LIMIT 1')).toEqual([
      { action: 'account.release', actor: expect.stringMatching(/^cli:/) },
    ]);
    expect((await user('release', '--name', 'frank')).code).toBe(1);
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
