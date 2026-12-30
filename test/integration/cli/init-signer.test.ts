import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { testPassword } from '#test/helpers/secrets.js';
import { startTestSigner } from '#test/helpers/test-signer.js';

// `lockmaster init` avec le vrai signataire (ADR-0018, docs/06 §4) : clé d'audit générée par le signataire
// (certificat de révocation affiché une seule fois, SEC-06), admin de secours du groupe admins-secours
// (ADR-0010) ; relance sans dommage ; échec si le signataire est injoignable.

const PASSWORD = testPassword();
const REVOCATION = 'This is a revocation certificate';

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function setup(options: { signer?: boolean } = {}) {
  let socket = '/nonexistent/lockmaster-sign/sign.sock';
  if (options.signer !== false) {
    const signer = await startTestSigner({ now: () => new Date() });
    cleanups.push(() => signer.stop());
    socket = signer.socket;
  }
  const install = installation(await freePort(), `\n[signer]\nsocket = "${socket}"\ntimeout = "1s"\n`);
  cleanups.push(install.cleanup);
  const passwordFile = join(install.root, 'admin_password');
  writeFileSync(passwordFile, `${PASSWORD}\n`, { mode: 0o600 });
  const init = (...extra: string[]) => cli(['init', '--non-interactive', '--config', install.config, ...extra]);
  const query = <T>(sql: string): T[] => {
    const db = new Database(join(install.dataDir, 'lockmaster.db'), { readonly: true });
    try {
      return db.prepare(sql).all() as T[];
    } finally {
      db.close();
    }
  };
  return { install, passwordFile, init, query };
}

describe("lockmaster init : clé d'audit et admin de secours", () => {
  it("génère la clé d'audit, affiche son certificat de révocation une fois, crée l'admin de secours", async () => {
    const { passwordFile, init, query } = await setup();
    const first = await init('--admin-password-file', passwordFile);
    expect(first.stderr).not.toContain('erreur');
    expect(first.code).toBe(0);
    expect(first.stdout).toContain(REVOCATION);
    expect(first.stdout).not.toContain(PASSWORD);
    // Journaux pino sur stderr : ni certificat ni mot de passe.
    expect(first.stderr).not.toContain(REVOCATION);
    expect(first.stderr).not.toContain('PGP');
    expect(first.stderr).not.toContain(PASSWORD);
    expect(query("SELECT purpose, state FROM signing_key WHERE purpose = 'audit'")).toEqual([
      { purpose: 'audit', state: 'active' },
    ]);
    expect(
      query<{ username: string }>(
        `SELECT a.username FROM account a JOIN local_group_member m ON m.account_id = a.id
         JOIN local_group g ON g.id = m.group_id WHERE g.name = 'admins-secours'`,
      ),
    ).toEqual([{ username: 'admin' }]);
    const actions = query<{ action: string }>('SELECT action FROM audit_event ORDER BY seq').map((row) => row.action);
    expect(actions).toEqual(
      expect.arrayContaining(['key.create', 'group.create', 'group.role_grant', 'account.create', 'group.member_add']),
    );

    const again = await init('--admin-password-file', passwordFile);
    expect(again.code).toBe(0);
    expect(again.stdout).not.toContain(REVOCATION);
    expect(query("SELECT id FROM signing_key WHERE purpose = 'audit'")).toHaveLength(1);
    expect(query('SELECT id FROM account')).toHaveLength(1);
  });

  it("relance sans fichier de mot de passe une fois l'admin créé ; avant, --non-interactive l'exige", async () => {
    const { passwordFile, init, query } = await setup();
    const missing = await init();
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain('--admin-password-file');
    // Refusé avant tout appel au signataire : aucune clé d'audit dont le certificat serait perdu.
    expect(query('SELECT id FROM signing_key')).toEqual([]);
    expect((await init('--admin-password-file', passwordFile)).code).toBe(0);
    const again = await init();
    expect(again.code).toBe(0);
  });

  it('--admin-username choisit le nom du compte de secours', async () => {
    const { passwordFile, init, query } = await setup();
    expect((await init('--admin-password-file', passwordFile, '--admin-username', 'secours')).code).toBe(0);
    expect(query('SELECT username FROM account')).toEqual([{ username: 'secours' }]);
  });

  it("--admin-username invalide : refusé avant tout appel au signataire, aucune clé d'audit", async () => {
    const { passwordFile, init, query } = await setup();
    const result = await init('--admin-password-file', passwordFile, '--admin-username', 'a b');
    expect(result.code).toBe(1);
    expect(query('SELECT id FROM signing_key')).toEqual([]);
  });

  it('admin refusé après la génération de la clé : le certificat de révocation est quand même affiché', async () => {
    const { install, passwordFile, init, query } = await setup();
    // Premier passage arrêté avant le signataire : la base existe, sans clé d'audit.
    expect((await init('--admin-password-file', passwordFile, '--admin-username', 'a b')).code).toBe(1);
    const db = new Database(join(install.dataDir, 'lockmaster.db'));
    try {
      db.prepare(
        "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('X', 'admin', 'x', 'local', 0)",
      ).run();
    } finally {
      db.close();
    }
    const result = await init('--admin-password-file', passwordFile);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('admin');
    expect(result.stdout).toContain(REVOCATION);
    expect(query("SELECT id FROM signing_key WHERE purpose = 'audit'")).toHaveLength(1);
  });

  it("échoue si le signataire est injoignable, sans clé d'audit ni compte", async () => {
    const { passwordFile, init, query } = await setup({ signer: false });
    const result = await init('--admin-password-file', passwordFile);
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain('signataire');
    expect(query('SELECT id FROM signing_key')).toEqual([]);
    expect(query('SELECT id FROM account')).toEqual([]);
  });
});
