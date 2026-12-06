import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { apkKeyFingerprint, verifyApk } from '../../../src/crypto/apk-rsa.js';
import { generateOpenPgpKey } from '../../../src/crypto/openpgp.js';
import { createIdGenerator } from '../../../src/domain/id.js';
import type { SignRequest } from '../../../src/domain/signer-protocol.js';
import { writeCanonicalTar } from '../../../src/formats/common/tar-canonical.js';
import { SignatureJournal } from '../../../src/signer/journal.js';
import { SqliteKeyStore } from '../../../src/signer/keystore-sqlite.js';
import { migrateSignerDatabase } from '../../../src/signer/migrations.js';
import { type KeyGenerators, SignerOperations } from '../../../src/signer/operations.js';
import { RateLimiter } from '../../../src/signer/rate-limit.js';
import { SignerSigning } from '../../../src/signer/signing.js';
import { runTransaction } from '../../../src/system/sqlite-tx.js';
import { FakeRandom } from '../../fakes/random.js';
import { DEFAULT_PKGINFO, pkginfoText, signablePkginfoText } from '../../fixtures/builders/apk.js';
import { buildTar } from '../../fixtures/builders/tar.js';

// Demandes `sign` RSA APK (ADR-0009) : apk-index (flux gzip n°2 d'APKINDEX.tar.gz, chaque P: conforme
// aux motifs de la clé) et apk-package (membre contrôle compressé, pkgname conforme aux motifs). La
// signature rendue est celle d'abuild-sign : RSA PKCS#1 v1.5 SHA-256 des octets compressés.

const NOW = new Date('2026-11-22T10:00:00Z');
const clock = { now: () => NOW };
const identity = {
  repoName: 'alpine-3',
  repoFormat: 'apk' as const,
  originLabel: 'lockmaster-alpine-3',
  allowedNames: ['hello', 'lockmaster-*'],
};

let db: Database.Database;
let journal: SignatureJournal;
let operations: SignerOperations;
let signing: SignerSigning;

const generators: KeyGenerators = {
  async openpgp({ name, date }) {
    return { ...(await generateOpenPgpKey({ name, type: 'ed25519', date, validityDays: 730 })), expiresAt: null };
  },
  async apk() {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    return {
      publicKey: publicKeyPem,
      privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      fingerprint: apkKeyFingerprint(publicKeyPem),
      expiresAt: null,
    };
  },
};

beforeEach(() => {
  db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  db.pragma('recursive_triggers = ON');
  migrateSignerDatabase(db, 0);
  journal = new SignatureJournal(db);
  const keys = new SqliteKeyStore(db, randomBytes(32));
  operations = new SignerOperations({
    keys,
    journal,
    clock,
    newId: createIdGenerator(clock, new FakeRandom('signing-apk')),
    atomic: (fn) => runTransaction(db, fn),
    generators,
  });
  signing = new SignerSigning({
    keys,
    journal,
    clock,
    rate: new RateLimiter(db, 120),
    limits: { maxClockSkewMs: 300_000, maxValidUntilDays: 30 },
  });
});
afterEach(() => db.close());

const apkKey = async (allowedNames = identity.allowedNames, repoName = identity.repoName) =>
  (
    await operations.generateKey({
      op: 'generate-key',
      purpose: 'repo',
      kind: 'apk-rsa',
      identity: { ...identity, repoName, originLabel: `lockmaster-${repoName}`, allowedNames: [...allowedNames] },
    })
  ).key;

const file = (path: string, data: string) => ({ path, mode: 0o644, data: Buffer.from(data) });

/** Membre contrôle canonique ; `extra` : lignes ajoutées à .PKGINFO (provides, replaces...). */
const controlMember = (name: string, extra: readonly (readonly [string, string])[] = []) => {
  const lines = DEFAULT_PKGINFO.filter(([key]) => key !== 'replaces').map(
    ([key, value]) => [key, key === 'pkgname' ? name : value] as const,
  );
  return gzipSync(
    writeCanonicalTar([file('.PKGINFO', signablePkginfoText([...lines, ...extra], 'd'.repeat(64)))], {
      endMarker: false,
    }),
  );
};

const indexBlock = (name: string) => `C:Q1${'a'.repeat(27)}=\nP:${name}\nV:1.0-r0\nA:x86_64\nS:10\nI:4\nT:demo\n\n`;
const indexText = (text: string) =>
  gzipSync(
    writeCanonicalTar([file('DESCRIPTION', 'lockmaster alpine-3 stable'), file('APKINDEX', text)], { endMarker: true }),
  );
const indexMember = (...names: string[]) => indexText(names.map(indexBlock).join(''));

const INDEX_CONTEXT = { repo: 'alpine-3', channel: 'stable', generation: 7, arch: 'x86_64' };
const indexRequest = (keyId: string, bytes: Uint8Array, context = INDEX_CONTEXT): SignRequest => ({
  op: 'sign',
  keyId,
  kind: 'apk-index',
  content: Buffer.from(bytes).toString('base64'),
  context,
});
const packageRequest = (keyId: string, bytes: Uint8Array, repo = 'alpine-3'): SignRequest => ({
  op: 'sign',
  keyId,
  kind: 'apk-package',
  content: Buffer.from(bytes).toString('base64'),
  context: { repo },
});

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const signedEntries = () => journal.list({ afterSeq: 0, limit: 100 }).filter((entry) => entry.outcome === 'signed');

describe('sign : apk-index', () => {
  it('signe les octets compressés du flux n°2, vérifiable avec la clé publique, et journalise', async () => {
    const key = await apkKey();
    const bytes = indexMember('hello', 'lockmaster-agent');
    const { signature } = (await signing.sign(indexRequest(key.id, bytes))) as { signature: string };
    expect(verifyApk(key.publicKey, bytes, Buffer.from(signature, 'base64'))).toBe(true);
    expect(signedEntries()).toEqual([
      expect.objectContaining({
        kind: 'apk-index',
        keyId: key.id,
        contentSha256: createHash('sha256').update(bytes).digest('hex'),
        request: { ...INDEX_CONTEXT, packages: 2 },
      }),
    ]);
  });

  it.each([
    ['nom hors motifs', indexMember('hello', 'openssl'), 'SIGNER_CHECK_NAME'],
    [
      'p: versionné hors motifs',
      indexText(indexBlock('hello').replace('T:demo\n', 'T:demo\np:openssl=99.0-r0\n')),
      'SIGNER_CHECK_NAME',
    ],
    ['r: hors motifs', indexText(indexBlock('hello').replace('T:demo\n', 'T:demo\nr:openssl\n')), 'SIGNER_CHECK_NAME'],
    ['archive arbitraire', gzipSync(Buffer.from('signe ceci')), 'SIGNER_CHECK_FORMAT'],
    ['contenu qui n est pas du gzip', Buffer.from('signe ceci'), 'SIGNER_CHECK_FORMAT'],
    ['membre de contrôle de paquet', controlMember('hello'), 'SIGNER_CHECK_FORMAT'],
  ])('refuse avant de signer : %s', async (_label, bytes, code) => {
    const key = await apkKey();
    expect(await codeOf(() => signing.sign(indexRequest(key.id, bytes)))).toBe(code);
    expect(signedEntries()).toEqual([]);
  });

  it("refuse un contexte d'un autre dépôt et une clé d'audit", async () => {
    const key = await apkKey();
    const other = { ...INDEX_CONTEXT, repo: 'alpine-edge' };
    expect(await codeOf(() => signing.sign(indexRequest(key.id, indexMember('hello'), other)))).toBe(
      'SIGNER_CHECK_IDENTITY',
    );
    const audit = (await operations.generateKey({ op: 'generate-key', purpose: 'audit' })).key;
    expect(await codeOf(() => signing.sign(indexRequest(audit.id, indexMember('hello'))))).toBe('SIGNER_KEY_PURPOSE');
  });
});

describe('sign : apk-package', () => {
  it('signe le membre contrôle compressé, vérifiable avec la clé publique, et journalise le nom', async () => {
    const key = await apkKey();
    const bytes = controlMember('lockmaster-agent');
    const { signature } = (await signing.sign(packageRequest(key.id, bytes))) as { signature: string };
    expect(verifyApk(key.publicKey, bytes, Buffer.from(signature, 'base64'))).toBe(true);
    expect(signedEntries()).toEqual([
      expect.objectContaining({
        kind: 'apk-package',
        keyId: key.id,
        contentSha256: createHash('sha256').update(bytes).digest('hex'),
        request: { repo: 'alpine-3', name: 'lockmaster-agent' },
      }),
    ]);
  });

  it.each([
    ['nom hors motifs', controlMember('openssl'), 'SIGNER_CHECK_NAME'],
    ['nom au-delà de 128 caractères', controlMember(`lockmaster-${'a'.repeat(120)}`), 'SIGNER_CHECK_NAME'],
    ['provides versionné hors motifs', controlMember('hello', [['provides', 'openssl=99.0-r0']]), 'SIGNER_CHECK_NAME'],
    ['replaces hors motifs', controlMember('hello', [['replaces', 'openssl']]), 'SIGNER_CHECK_NAME'],
    [
      'tar non canonique',
      gzipSync(
        buildTar([{ path: '.PKGINFO', data: pkginfoText(DEFAULT_PKGINFO, 'd'.repeat(64)) }], { endMarker: false }),
      ),
      'SIGNER_CHECK_FORMAT',
    ],
    ['APKINDEX à la place du contrôle', indexMember('hello'), 'SIGNER_CHECK_FORMAT'],
    ['contenu arbitraire', Buffer.from('signe ceci'), 'SIGNER_CHECK_FORMAT'],
  ])('refuse avant de signer : %s', async (_label, bytes, code) => {
    const key = await apkKey();
    expect(await codeOf(() => signing.sign(packageRequest(key.id, bytes)))).toBe(code);
    expect(signedEntries()).toEqual([]);
  });

  it("aucun motif : la clé ne signe aucun paquet ; contexte d'un autre dépôt refusé", async () => {
    const closed = await apkKey([], 'alpine-closed');
    expect(await codeOf(() => signing.sign(packageRequest(closed.id, controlMember('hello'), 'alpine-closed')))).toBe(
      'SIGNER_CHECK_NAME',
    );
    const key = await apkKey();
    expect(await codeOf(() => signing.sign(packageRequest(key.id, controlMember('hello'), 'alpine-edge')))).toBe(
      'SIGNER_CHECK_IDENTITY',
    );
  });
});
