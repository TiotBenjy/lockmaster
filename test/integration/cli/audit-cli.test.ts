import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import { cli, freePort, installation } from '../../helpers/cli.js';
import { readyForInit } from '../../helpers/init.js';

// `lockmaster audit verify` et `lockmaster audit export` (SEC-21, docs/05, docs/06 §4) sur une installation
// initialisée avec le vrai signataire : chaîne valide, garanties annoncées (ancre, empreintes épinglées),
// altération détectée (code de sortie non nul), export JSONL d'une ligne par entrée.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function initialized() {
  const install = installation(await freePort());
  cleanups.push(install.cleanup);
  const ready = await readyForInit(install);
  cleanups.push(ready.stop);
  expect((await cli(ready.initArgs)).code).toBe(0);
  const dbPath = join(install.dataDir, 'lockmaster.db');
  const head = () => {
    const db = new Database(dbPath, { readonly: true });
    try {
      return db.prepare('SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1').get() as {
        seq: number;
        hash: string;
      };
    } finally {
      db.close();
    }
  };
  const [auditKey] = (await ready.signer.client.listKeys()).filter((key) => key.purpose === 'audit');
  if (auditKey === undefined) throw new Error("clé d'audit attendue");
  return { config: install.config, dbPath, head, fingerprint: auditKey.fingerprint };
}

describe('lockmaster audit verify', () => {
  it('chaîne valide sans ancre ni empreinte : code 0 et avertissements explicites', async () => {
    const { config } = await initialized();
    const result = await cli(['audit', 'verify', '--config', config]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("chaîne d'audit valide");
    expect(result.stdout).toContain('AVERTISSEMENT');
    expect(result.stdout).toContain('--anchor');
    expect(result.stdout).toContain('--trusted-fingerprint');
  });

  it('avec ancre et empreinte épinglée : code 0, garanties annoncées sans avertissement', async () => {
    const { config, head, fingerprint } = await initialized();
    const { seq, hash } = head();
    const result = await cli([
      'audit',
      'verify',
      '--config',
      config,
      '--anchor',
      `${seq}:${hash}`,
      '--trusted-fingerprint',
      fingerprint.toUpperCase(),
    ]);
    expect(result.stderr).toBe('');
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('ancre retrouvée');
    expect(result.stdout).toContain('clés épinglées');
    expect(result.stdout).not.toContain('AVERTISSEMENT');
  });

  it("entrée modifiée (triggers retirés) : code 1 et code de l'anomalie", async () => {
    const { config, dbPath } = await initialized();
    const db = new Database(dbPath);
    try {
      db.exec('DROP TRIGGER audit_no_update');
      db.prepare("UPDATE audit_event SET actor = 'cli:attaquant' WHERE seq = 1").run();
    } finally {
      db.close();
    }
    const result = await cli(['audit', 'verify', '--config', config]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('CHAIN_BROKEN');
  });

  it('ancre mal formée : refusée (code 1), sans vérification', async () => {
    const { config } = await initialized();
    const result = await cli(['audit', 'verify', '--config', config, '--anchor', 'abc']);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('--anchor');
  });
});

describe('lockmaster audit export', () => {
  it('écrit une ligne JSON par entrée, de numéro croissant', async () => {
    const { config, head } = await initialized();
    const result = await cli(['audit', 'export', '--config', config]);
    expect(result.code).toBe(0);
    const lines = result.stdout.trimEnd().split('\n');
    const events = lines.map((line) => JSON.parse(line) as { type: string; seq: number });
    expect(events.every((event) => event.type === 'event')).toBe(true);
    expect(events.map((event) => event.seq)).toEqual(Array.from({ length: head().seq }, (_, index) => index + 1));
  });
});
