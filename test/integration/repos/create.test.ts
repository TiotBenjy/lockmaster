import { generateKey } from 'openpgp';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import type { RepositoryDefinition } from '#domain/repository.js';
import type { PublicSigningKey } from '#domain/signer-protocol.js';
import { type CreateRepositoryDeps, createRepository } from '#repos/create.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// `lockmaster repo create` (M3, SEC-05, SEC-06) : la clé du dépôt est générée par le signataire avec son
// identité (nom, format, Origin, motifs), une par dépôt ; le certificat de révocation est rendu une seule
// fois ; dépôt, canaux, clé publique et audit sont écrits dans une seule transaction. Une relance après
// une interruption adopte la clé du signataire (certificat perdu, signalé).

let signer: TestSigner;
let db: Db;
const deps = testDeps();
beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => db.close());

let counter = 0;
const definition = (patch: Partial<RepositoryDefinition> = {}): RepositoryDefinition => {
  counter++;
  const name = `repo${counter}`;
  return {
    name,
    format: 'deb',
    distro: 'debian-12',
    codename: 'bookworm',
    components: ['main'],
    archs: ['amd64'],
    channels: ['testing', 'stable'],
    originLabel: `lockmaster-${name}`,
    allowedNames: ['acme-*'],
    public: true,
    ...patch,
  };
};

function serviceDeps(overrides: Partial<CreateRepositoryDeps> = {}): CreateRepositoryDeps {
  const recorder = new SqliteAuditLog(db);
  return {
    signer: signer.client,
    recorder,
    transaction: (fn) => tx(db, fn),
    clock: { now: () => new Date() },
    newId: createIdGenerator({ now: () => new Date() }, new FakeRandom(`ids-${counter}`)),
    actor: 'cli:test',
    logger: deps.logger,
    ...overrides,
  };
}

/** Lecture préalable permise, puis panne à l'écriture : clé générée, transaction jamais écrite. */
function interruptedBeforeWrite(): CreateRepositoryDeps {
  let calls = 0;
  return serviceDeps({
    transaction: (fn) => {
      calls++;
      if (calls > 1) throw new Error('panne simulée');
      return tx(db, fn);
    },
  });
}

const auditRows = () =>
  db.prepare("SELECT action, target, details FROM audit_event WHERE action LIKE 'repo.%'").all() as {
    action: string;
    target: string;
    details: string;
  }[];

/** Signataire qui garde une clé active créée avant la correction de la liaison (docs/03 §5). */
async function signerWithOldKey(input: RepositoryDefinition): Promise<CreateRepositoryDeps['signer']> {
  const { publicKey } = await generateKey({
    type: 'ecc',
    curve: 'ed25519Legacy',
    userIDs: [{ name: input.name }],
    subkeys: [{ sign: true }],
    format: 'object',
  });
  const { name: repoName, format: repoFormat, originLabel, allowedNames } = input;
  const key: PublicSigningKey = {
    id: '01ARZ3NDEKTSV4RRFFQ69G5FAV',
    purpose: 'repo',
    kind: 'openpgp',
    identity: { repoName, repoFormat, originLabel, allowedNames: [...allowedNames] },
    fingerprint: publicKey.getFingerprint(),
    publicKey: publicKey.armor(),
    state: 'active',
    createdAt: publicKey.getCreationTime().getTime(),
    expiresAt: null,
  };
  return {
    listKeys: async () => [key],
    generateKey: async () => {
      throw new Error('aucune génération attendue');
    },
  };
}

describe('createRepository', () => {
  it('génère la clé du dépôt chez le signataire, avec son identité, et rend le certificat une fois', async () => {
    const input = definition();
    const result = await createRepository(serviceDeps(), { ...input, keyAlgorithm: 'ed25519' });
    expect(result.keyOutcome).toBe('generated');
    expect(result.revocationCertificate).toContain('BEGIN PGP PUBLIC KEY BLOCK');
    const stored = findRepository(db, input.name);
    expect(stored?.signingKey?.fingerprint).toBe(result.fingerprint);
    const remote = (await signer.client.listKeys()).find((key) => key.id === stored?.signingKey?.id);
    expect(remote?.identity).toEqual({
      repoName: input.name,
      repoFormat: 'deb',
      originLabel: input.originLabel,
      allowedNames: ['acme-*'],
    });
    expect(listChannels(db, stored?.id ?? '').map((c) => c.name)).toEqual(['testing', 'stable']);
    const [entry] = auditRows();
    expect(entry).toMatchObject({ action: 'repo.create', target: input.name });
    expect(JSON.parse(entry?.details ?? '{}')).toMatchObject({ fingerprint: result.fingerprint, key: 'generated' });
    // Le certificat n'est ni en base ni dans l'audit.
    expect(JSON.stringify(db.prepare('SELECT * FROM audit_event').all())).not.toContain('REVOCATION');
  });

  it.each([
    ['deb', {}],
    ['rpm', { distro: 'rocky-9', codename: null, archs: ['x86_64'] }],
    ['apk', { distro: 'alpine-3.20', codename: null, archs: ['x86_64'] }],
  ] as const)('crée un dépôt %s au nom le plus long (64 caractères) avec sa clé', async (format, patch) => {
    const name = `${format}-${'n'.repeat(60)}`;
    expect(name).toHaveLength(64);
    const input = { ...definition({ format, ...patch }), name, originLabel: `lockmaster-${name}` };
    const { fingerprint } = await createRepository(serviceDeps(), input);
    const stored = findRepository(db, name);
    expect(stored?.signingKey?.fingerprint).toBe(fingerprint);
    const remote = (await signer.client.listKeys()).find((key) => key.id === stored?.signingKey?.id);
    expect(remote?.identity?.repoName).toBe(name);
  });

  it('refuse un dépôt existant sans demander de clé (REPO_EXISTS)', async () => {
    const input = definition();
    await createRepository(serviceDeps(), { ...input, keyAlgorithm: 'ed25519' });
    const before = (await signer.client.listKeys()).length;
    await expect(createRepository(serviceDeps(), { ...input, keyAlgorithm: 'ed25519' })).rejects.toMatchObject({
      code: 'REPO_EXISTS',
    });
    expect((await signer.client.listKeys()).length).toBe(before);
  });

  it('refuse une définition invalide avant de contacter le signataire', async () => {
    const before = (await signer.client.listKeys()).length;
    await expect(createRepository(serviceDeps(), { ...definition(), name: 'a..b' })).rejects.toMatchObject({
      code: 'REPO_INVALID',
    });
    expect((await signer.client.listKeys()).length).toBe(before);
  });

  it("refuse une distribution que l'analyse CVE ne couvre pas, avant de contacter le signataire", async () => {
    const input = definition({ distro: 'debian-sid' });
    const before = (await signer.client.listKeys()).length;
    await expect(createRepository(serviceDeps(), input)).rejects.toMatchObject({ code: 'REPO_DISTRO_UNSUPPORTED' });
    expect((await signer.client.listKeys()).length).toBe(before);
    expect(findRepository(db, input.name)).toBeUndefined();
  });

  it('adopte la clé laissée par une création interrompue, et signale le certificat perdu', async () => {
    const input = definition();
    // Interruption : clé générée, transaction jamais écrite.
    const failing = interruptedBeforeWrite();
    await expect(createRepository(failing, { ...input, keyAlgorithm: 'ed25519' })).rejects.toThrow('panne simulée');
    expect(findRepository(db, input.name)).toBeUndefined();
    const result = await createRepository(serviceDeps(), { ...input, keyAlgorithm: 'ed25519' });
    expect(result.keyOutcome).toBe('adopted');
    expect(result.revocationCertificate).toBeUndefined();
    expect(JSON.parse(auditRows()[0]?.details ?? '{}')).toMatchObject({ key: 'adopted' });
  });

  it("refuse d'adopter une clé du signataire dont l'identité diffère (REPO_KEY_IDENTITY)", async () => {
    const input = definition();
    const failing = interruptedBeforeWrite();
    await expect(createRepository(failing, { ...input, keyAlgorithm: 'ed25519' })).rejects.toThrow();
    await expect(
      createRepository(serviceDeps(), { ...input, originLabel: 'autre-origin', keyAlgorithm: 'ed25519' }),
    ).rejects.toMatchObject({ code: 'REPO_KEY_IDENTITY' });
    expect(findRepository(db, input.name)).toBeUndefined();
  });

  it("refuse une clé rendue par le signataire dont l'empreinte ne correspond pas", async () => {
    const input = definition();
    const lying = serviceDeps({
      signer: {
        listKeys: () => signer.client.listKeys(),
        generateKey: async (request) => {
          const generated = await signer.client.generateKey(request);
          return { ...generated, key: { ...generated.key, fingerprint: 'f'.repeat(40) } };
        },
      },
    });
    await expect(createRepository(lying, { ...input, keyAlgorithm: 'ed25519' })).rejects.toMatchObject({
      code: 'REPO_KEY_INVALID',
    });
    expect(findRepository(db, input.name)).toBeUndefined();
  });

  it("refuse d'adopter pour un dépôt rpm une clé que rpm 4.16 n'importe pas (REPO_KEY_UNIMPORTABLE)", async () => {
    const input = definition({
      format: 'rpm',
      distro: 'rocky-9',
      codename: null,
      components: ['main'],
      archs: ['x86_64'],
    });
    const creation = createRepository(serviceDeps({ signer: await signerWithOldKey(input) }), input);
    await expect(creation).rejects.toMatchObject({
      code: 'REPO_KEY_UNIMPORTABLE',
      message: expect.stringContaining('rotation'),
    });
    expect(findRepository(db, input.name)).toBeUndefined();
    expect(auditRows()).toEqual([]);
  });

  it('adopte la même clé pour un dépôt deb : apt la lit', async () => {
    const input = definition();
    const result = await createRepository(serviceDeps({ signer: await signerWithOldKey(input) }), input);
    expect(result.keyOutcome).toBe('adopted');
  });
});
