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
    const setup = repositoryClientSetup({ db, endpoints: ENDPOINTS }, { repoName: 'defauts', client: 'apt' });
    expect(setup).toMatchObject({ repo: 'defauts', target: 'principal', channel: 'stable', client: 'apt' });
    expect(setup.architectures).toEqual(['amd64', 'arm64']);
    expect(setup.key.fingerprint).toBe(created.fingerprint);
    expect(setup.files[0]?.content).toBe(created.publicKey);
    expect(setup.files.at(-1)?.content).toContain('URIs: https://repo.example.com/apt/defauts\nSuites: stable\n');
  });

  it('suit la cible et le canal demandés', async () => {
    await addRepository(db, signer, repositoryOf('rpm', { name: 'choix' }));
    const request = { repoName: 'choix', client: 'dnf', channel: 'testing', target: 'miroir' } as const;
    const setup = repositoryClientSetup({ db, endpoints: ENDPOINTS }, request);
    expect(setup).toMatchObject({ target: 'miroir', channel: 'testing' });
    expect(setup.files.at(-1)?.content).toContain('baseurl=https://miroir.example.com/depots/rpm/choix/testing/');
  });

  it('nomme la clé apk d après sa création et son empreinte', async () => {
    const created = await addRepository(db, signer, repositoryOf('apk', { name: 'cle-apk' }));
    const setup = repositoryClientSetup({ db, endpoints: ENDPOINTS }, { repoName: 'cle-apk', client: 'apk' });
    const day = new Date().toISOString().slice(0, 10).replaceAll('-', '');
    const prefix = created.fingerprint.slice(0, 8);
    expect(setup.key.path).toBe(`/etc/apk/keys/lockmaster-cle-apk-${day}-${prefix}.rsa.pub`);
    expect(setup.files[0]?.content).toBe(created.publicKey);
  });

  it('rend un code stable pour chaque refus', async () => {
    await addRepository(db, signer, repositoryOf('deb', { name: 'refus' }));
    const deps = { db, endpoints: ENDPOINTS };
    const apt = { repoName: 'refus', client: 'apt' } as const;
    expect(() => repositoryClientSetup(deps, { ...apt, repoName: 'absent' })).toThrow(codeError('REPO_NOT_FOUND'));
    expect(() => repositoryClientSetup(deps, { ...apt, client: 'dnf' })).toThrow(
      codeError('CLIENT_SETUP_CLIENT_MISMATCH'),
    );
    expect(() => repositoryClientSetup(deps, { ...apt, channel: 'absent' })).toThrow(codeError('CHANNEL_NOT_FOUND'));
    expect(() => repositoryClientSetup(deps, { ...apt, target: 'absente' })).toThrow(codeError('TARGET_NOT_FOUND'));
    expect(() => repositoryClientSetup({ db, endpoints: [] }, apt)).toThrow(codeError('CLIENT_SETUP_NO_TARGET'));
  });

  it('refuse une clé absente ou non active', async () => {
    await addRepository(db, signer, repositoryOf('deb', { name: 'sans-cle' }));
    const deps = { db, endpoints: ENDPOINTS };
    const request = { repoName: 'sans-cle', client: 'apt' } as const;
    db.prepare("UPDATE signing_key SET state = 'retired'").run();
    expect(() => repositoryClientSetup(deps, request)).toThrow(codeError('CLIENT_SETUP_KEY_UNAVAILABLE'));
    db.prepare('UPDATE repository SET signing_key_id = NULL').run();
    expect(() => repositoryClientSetup(deps, request)).toThrow(codeError('CLIENT_SETUP_KEY_UNAVAILABLE'));
  });
});
