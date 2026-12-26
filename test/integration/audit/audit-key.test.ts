import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type AuditKeyDeps, ensureAuditKey } from '../../../src/audit/audit-key.js';
import type { AuditRecorder } from '../../../src/audit/types.js';
import { generateOpenPgpKey } from '../../../src/crypto/openpgp.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { activeAuditKey, auditPublicKeys, insertSigningKey } from '../../../src/db/repos/signing-keys.js';
import { tx } from '../../../src/db/tx.js';
import { LockmasterError } from '../../../src/domain/errors.js';
import type { PublicSigningKey } from '../../../src/domain/signer-protocol.js';
import { createLogger } from '../../../src/log.js';
import type { SignerClient } from '../../../src/signer-client/client.js';
import { MemoryAudit } from '../../fakes/audit.js';
import { sqliteWithMemoryAudit } from '../../helpers/audit-tx.js';
import { LogCapture, testConfig } from '../../helpers/deps.js';
import { startTestSigner, type TestSigner } from '../../helpers/test-signer.js';

// Clé d'audit de l'application (SEC-21, SEC-06, ADR-0009) : générée par le signataire à `lockmaster init`,
// adoptée si une génération précédente a été interrompue, jamais remplacée en silence.

const NOW = new Date('2026-11-22T10:00:00Z');
const clock = { now: () => NOW };
type KeyClient = AuditKeyDeps['signer'];

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

let db: Db;
let audit: MemoryAudit;
let logs: LogCapture;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
  cleanups.push(() => {
    db.close();
  });
  audit = new MemoryAudit();
  logs = new LogCapture();
});

function deps(signer: KeyClient, recorder?: AuditRecorder): AuditKeyDeps {
  const shared = sqliteWithMemoryAudit(db, audit);
  return {
    db,
    signer,
    recorder: recorder ?? shared.recorder,
    transaction: shared.transaction,
    clock,
    actor: 'cli:root',
    logger: createLogger(testConfig().log, logs),
  };
}

async function signer(): Promise<TestSigner> {
  const running = await startTestSigner(clock);
  cleanups.push(() => running.stop());
  return running;
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const entries = () => audit.list({}, { afterSeq: 0, limit: 100 });
const auditKeysOf = async (client: Pick<SignerClient, 'listKeys'>) =>
  (await client.listKeys()).filter((key) => key.purpose === 'audit');

async function publicAuditKey(overrides: Partial<PublicSigningKey> = {}): Promise<PublicSigningKey> {
  const material = await generateOpenPgpKey({ name: 'audit', type: 'ed25519', date: NOW, validityDays: 730 });
  return {
    id: '01JAUDITKEY000000000000001',
    kind: 'openpgp',
    purpose: 'audit',
    fingerprint: material.fingerprint,
    publicKey: material.publicKey,
    identity: null,
    state: 'active',
    createdAt: NOW.getTime(),
    expiresAt: NOW.getTime() + 730 * 86_400_000,
    ...overrides,
  };
}

/** Client de clés en mémoire : `keys` rendues par list-keys, `generate` appelé par generate-key. */
function keyClient(keys: () => PublicSigningKey[], generate: KeyClient['generateKey']): KeyClient {
  return { listKeys: async () => keys(), generateKey: generate };
}
const neverGenerate: KeyClient['generateKey'] = () => Promise.reject(new Error('generate-key inattendu'));

describe('ensureAuditKey avec le vrai signataire', () => {
  it('première fois : génère la clé, garde sa partie publique, audite key.create, rend le certificat', async () => {
    const running = await signer();
    const result = await ensureAuditKey(deps(running.client));
    expect(result.outcome).toBe('generated');
    if (result.outcome !== 'generated') throw new Error('génération attendue');
    expect(result.revocationCertificate).toContain('-----BEGIN PGP PUBLIC KEY BLOCK-----');
    const [remote] = await auditKeysOf(running.client);
    expect(activeAuditKey(db)).toEqual(result.key);
    expect(result.key).toMatchObject({ id: remote?.id, fingerprint: remote?.fingerprint, purpose: 'audit' });
    expect(entries().map((entry) => [entry.action, entry.actor, entry.target])).toEqual([
      ['key.create', 'cli:root', result.key.id],
    ]);
  });

  it('relancée : ne fait rien, aucune seconde clé, aucun certificat', async () => {
    const running = await signer();
    const first = await ensureAuditKey(deps(running.client));
    const again = await ensureAuditKey(deps(running.client));
    expect(again).toEqual({ outcome: 'existing', key: first.key });
    expect(await auditKeysOf(running.client)).toHaveLength(1);
    expect(entries()).toHaveLength(1);
  });

  it("init interrompu après generate-key : adopte la clé du signataire au lieu d'en créer une seconde", async () => {
    const running = await signer();
    const { key } = await running.client.generateKey({ purpose: 'audit' });
    const result = await ensureAuditKey(deps(running.client));
    expect(result).toEqual({ outcome: 'adopted', key: activeAuditKey(db), revocationCertificateUnavailable: true });
    expect(result.key.id).toBe(key.id);
    expect(await auditKeysOf(running.client)).toHaveLength(1);
    expect(entries().map((entry) => entry.action)).toEqual(['key.adopt']);
  });

  it("génération puis échec de l'écriture, puis relance : adoptée, certificat signalé indisponible", async () => {
    const running = await signer();
    const failing: AuditRecorder = {
      record: () => {
        throw new LockmasterError('DB_BUSY', 'base verrouillée');
      },
    };
    expect(await codeOf(() => ensureAuditKey(deps(running.client, failing)))).toBe('DB_BUSY');
    expect(activeAuditKey(db)).toBeNull();
    const result = await ensureAuditKey(deps(running.client));
    expect(result).toMatchObject({ outcome: 'adopted', revocationCertificateUnavailable: true });
    expect(result).not.toHaveProperty('revocationCertificate');
    const warning = logs.lines.find((line) => line['event'] === 'audit.key.revocation_unavailable');
    expect(warning).toMatchObject({ level: 'warn', keyId: result.key.id });
  });

  it("clé d'audit en base sans équivalent chez le signataire : AUDIT_KEY_MISMATCH, rien n'est écrasé", async () => {
    const running = await signer();
    const foreign = await publicAuditKey();
    tx(db, (t) => insertSigningKey(t, { ...foreign, repoId: null }));
    expect(await codeOf(() => ensureAuditKey(deps(running.client)))).toBe('AUDIT_KEY_MISMATCH');
    expect(auditPublicKeys(db).map((key) => key.id)).toEqual([foreign.id]);
    expect(await auditKeysOf(running.client)).toEqual([]);
    expect(entries()).toEqual([]);
  });

  it('signataire injoignable : erreur typée, rien écrit', async () => {
    const running = await signer();
    await running.stop();
    expect(await codeOf(() => ensureAuditKey(deps(running.client)))).toBe('SIGNER_UNAVAILABLE');
    expect(activeAuditKey(db)).toBeNull();
  });
});

describe('ensureAuditKey : contrôles des réponses du signataire', () => {
  it('generate-key concurrent (KEY_EXISTS) : adopte la clé apparue entre-temps', async () => {
    const key = await publicAuditKey();
    let listed: PublicSigningKey[] = [];
    const client = keyClient(
      () => listed,
      async () => {
        listed = [key];
        throw new LockmasterError('KEY_EXISTS', 'une clé existe déjà');
      },
    );
    const result = await ensureAuditKey(deps(client));
    expect(result).toMatchObject({ outcome: 'adopted', key: { id: key.id, fingerprint: key.fingerprint } });
  });

  it.each([
    ['empreinte qui ne correspond pas à la clé', { fingerprint: 'f'.repeat(40) }],
    ['clé de type APK', { kind: 'apk-rsa' as const }],
    [
      'identité de dépôt',
      { identity: { repoName: 'd', repoFormat: 'deb' as const, originLabel: 'o', allowedNames: [] } },
    ],
  ])('clé à adopter refusée (%s) : AUDIT_KEY_INVALID, rien écrit', async (_label, overrides) => {
    const key = await publicAuditKey(overrides);
    expect(await codeOf(() => ensureAuditKey(deps(keyClient(() => [key], neverGenerate))))).toBe('AUDIT_KEY_INVALID');
    expect(activeAuditKey(db)).toBeNull();
    expect(entries()).toEqual([]);
  });

  it('clé générée dont la partie « publique » contient une clé privée : AUDIT_KEY_INVALID', async () => {
    const material = await generateOpenPgpKey({ name: 'x', type: 'ed25519', date: NOW, validityDays: 730 });
    const key = await publicAuditKey({ publicKey: material.privateKey, fingerprint: material.fingerprint });
    const client = keyClient(
      () => [],
      async () => ({ key, revocationCertificate: material.revocationCertificate }),
    );
    expect(await codeOf(() => ensureAuditKey(deps(client)))).toBe('AUDIT_KEY_INVALID');
    expect(activeAuditKey(db)).toBeNull();
  });

  it("clé d'audit du signataire en rotation (aucune active) : AUDIT_KEY_STATE, rien n'est généré", async () => {
    const key = await publicAuditKey({ state: 'rotating_in' });
    expect(await codeOf(() => ensureAuditKey(deps(keyClient(() => [key], neverGenerate))))).toBe('AUDIT_KEY_STATE');
  });

  it.each([
    ['deux clés actives', 'active', 'active'],
    ['une active et une en rotation', 'active', 'rotating_in'],
  ] as const)(
    "plusieurs clés d'audit non retirées (%s) : AUDIT_KEY_STATE, rien écrit",
    async (_label, first, second) => {
      const keys = [
        await publicAuditKey({ state: first }),
        await publicAuditKey({ id: '01JAUDITKEY000000000000002', state: second }),
      ];
      expect(await codeOf(() => ensureAuditKey(deps(keyClient(() => keys, neverGenerate))))).toBe('AUDIT_KEY_STATE');
      expect(activeAuditKey(db)).toBeNull();
      expect(entries()).toEqual([]);
    },
  );

  it("partie publique gardée sous forme normalisée : aucun texte autour de l'armure", async () => {
    const key = await publicAuditKey();
    const wrapped = { ...key, publicKey: `texte avant\n${key.publicKey}\ntexte après\n` };
    const result = await ensureAuditKey(deps(keyClient(() => [wrapped], neverGenerate)));
    const stored = activeAuditKey(db)?.publicKey ?? '';
    expect(stored).toBe(result.key.publicKey);
    expect(stored.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----')).toBe(true);
    expect(stored).not.toContain('texte');
  });

  it('dates de la clé lues dans la clé elle-même, pas dans la réponse du signataire', async () => {
    const key = await publicAuditKey({ createdAt: 1, expiresAt: 2 });
    const result = await ensureAuditKey(deps(keyClient(() => [key], neverGenerate)));
    expect(result.key.createdAt).toBe(NOW.getTime());
    expect(result.key.expiresAt).toBe(NOW.getTime() + 730 * 86_400_000);
  });

  it("échec de l'entrée d'audit : la clé n'est pas gardée non plus (même transaction)", async () => {
    const key = await publicAuditKey();
    const failing: AuditRecorder = {
      record: () => {
        throw new LockmasterError('AUDIT_EVENT_INVALID', 'refus');
      },
    };
    expect(
      await codeOf(() =>
        ensureAuditKey(
          deps(
            keyClient(() => [key], neverGenerate),
            failing,
          ),
        ),
      ),
    ).toBe('AUDIT_EVENT_INVALID');
    expect(activeAuditKey(db)).toBeNull();
  });
});
