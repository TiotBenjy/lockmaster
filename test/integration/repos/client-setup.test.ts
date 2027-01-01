import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Db } from '#db/connection.js';
import { repositoryClientSetup } from '#repos/client-setup.js';
import { addRepository, emptyDatabase, repositoryOf } from '#test/helpers/client-setup.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Service de configuration client : choix du canal, de la cible et de la clé, codes d'erreur stables.

const ENDPOINTS = [
  { name: 'principal', publicUrl: 'https://repo.example.com/' },
  { name: 'miroir', publicUrl: 'https://miroir.example.com/depots' },
];

let signer: TestSigner;
let db: Db;
beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(() => {
  db = emptyDatabase();
});
afterEach(() => db.close());

const codeError = (code: string) => expect.objectContaining({ code });

describe('repositoryClientSetup', () => {
  it('prend par défaut la cible principale et le dernier canal promu', async () => {
    const created = await addRepository(db, signer, repositoryOf('deb', { name: 'defauts' }));
    const setup = await repositoryClientSetup({ db, endpoints: ENDPOINTS }, { repoName: 'defauts', client: 'apt' });
    expect(setup).toMatchObject({ repo: 'defauts', target: 'principal', channel: 'stable', client: 'apt' });
    expect(setup.architectures).toEqual(['amd64', 'arm64']);
    expect(setup.key.fingerprint).toBe(created.fingerprint);
    expect(setup.files[0]?.content).toBe(created.publicKey);
    expect(setup.files.at(-1)?.content).toContain('URIs: https://repo.example.com/apt/defauts\nSuites: stable\n');
  });

  it('suit la cible et le canal demandés', async () => {
    await addRepository(db, signer, repositoryOf('rpm', { name: 'choix' }));
    const request = { repoName: 'choix', client: 'dnf', channel: 'testing', target: 'miroir' } as const;
    const setup = await repositoryClientSetup({ db, endpoints: ENDPOINTS }, request);
    expect(setup).toMatchObject({ target: 'miroir', channel: 'testing' });
    expect(setup.files.at(-1)?.content).toContain('baseurl=https://miroir.example.com/depots/rpm/choix/testing/');
  });

  it('nomme la clé apk d après sa création et son empreinte', async () => {
    const created = await addRepository(db, signer, repositoryOf('apk', { name: 'cle-apk' }));
    const setup = await repositoryClientSetup({ db, endpoints: ENDPOINTS }, { repoName: 'cle-apk', client: 'apk' });
    const day = new Date().toISOString().slice(0, 10).replaceAll('-', '');
    const prefix = created.fingerprint.slice(0, 8);
    expect(setup.key.path).toBe(`/etc/apk/keys/lockmaster-cle-apk-${day}-${prefix}.rsa.pub`);
    expect(setup.files[0]?.content).toBe(created.publicKey);
  });

  it('rend un code stable pour chaque refus', async () => {
    await addRepository(db, signer, repositoryOf('deb', { name: 'refus' }));
    const deps = { db, endpoints: ENDPOINTS };
    const apt = { repoName: 'refus', client: 'apt' } as const;
    await expect(repositoryClientSetup(deps, { ...apt, repoName: 'absent' })).rejects.toThrow(
      codeError('REPO_NOT_FOUND'),
    );
    await expect(repositoryClientSetup(deps, { ...apt, client: 'dnf' })).rejects.toThrow(
      codeError('CLIENT_SETUP_CLIENT_MISMATCH'),
    );
    await expect(repositoryClientSetup(deps, { ...apt, channel: 'absent' })).rejects.toThrow(
      codeError('CHANNEL_NOT_FOUND'),
    );
    await expect(repositoryClientSetup(deps, { ...apt, target: 'absente' })).rejects.toThrow(
      codeError('TARGET_NOT_FOUND'),
    );
    await expect(repositoryClientSetup({ db, endpoints: [] }, apt)).rejects.toThrow(
      codeError('CLIENT_SETUP_NO_TARGET'),
    );
  });

  it('refuse une clé absente ou non active', async () => {
    await addRepository(db, signer, repositoryOf('deb', { name: 'sans-cle' }));
    const deps = { db, endpoints: ENDPOINTS };
    const request = { repoName: 'sans-cle', client: 'apt' } as const;
    db.prepare("UPDATE signing_key SET state = 'retired'").run();
    await expect(repositoryClientSetup(deps, request)).rejects.toThrow(codeError('CLIENT_SETUP_KEY_UNAVAILABLE'));
    db.prepare('UPDATE repository SET signing_key_id = NULL').run();
    await expect(repositoryClientSetup(deps, request)).rejects.toThrow(codeError('CLIENT_SETUP_KEY_UNAVAILABLE'));
  });

  it.each([
    ['deb', 'apt'],
    ['rpm', 'dnf'],
    ['apk', 'apk'],
  ] as const)("refuse une clé dont l'empreinte enregistrée ne correspond pas (%s)", async (format, client) => {
    const name = `empreinte-${format}`;
    const created = await addRepository(db, signer, repositoryOf(format, { name }));
    const other = `${created.fingerprint.startsWith('0') ? '1' : '0'}${created.fingerprint.slice(1)}`;
    db.prepare('UPDATE signing_key SET fingerprint = ?').run(other);
    const setup = repositoryClientSetup({ db, endpoints: ENDPOINTS }, { repoName: name, client });
    await expect(setup).rejects.toThrow(codeError('CLIENT_SETUP_KEY_UNAVAILABLE'));
  });
});
