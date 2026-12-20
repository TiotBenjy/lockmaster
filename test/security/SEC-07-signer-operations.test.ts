import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import { apkKeyFingerprint } from '../../src/crypto/apk-rsa.js';
import { parseMasterKey } from '../../src/crypto/master-key.js';
import { generateOpenPgpKey } from '../../src/crypto/openpgp.js';
import { encodeFrame } from '../../src/domain/signer-protocol.js';
import { writeCanonicalTar } from '../../src/formats/common/tar-canonical.js';
import { formatReleaseDate } from '../../src/formats/deb/release.js';
import { loadSignerConfig } from '../../src/signer/config.js';
import { SignatureJournal } from '../../src/signer/journal.js';
import { SqliteKeyStore } from '../../src/signer/keystore-sqlite.js';
import type { KeyGenerators } from '../../src/signer/operations.js';
import { startSigner } from '../../src/signer/server.js';
import { openSignerDatabase } from '../../src/signer/store.js';
import { DEFAULT_PKGINFO, pkginfoText } from '../fixtures/builders/apk.js';
import { LogCapture } from '../helpers/deps.js';
import { keyBytes, leakScanner, secretLines } from '../helpers/private-key-leaks.js';
import { rawExchange, signerCli, signerInstallation } from '../helpers/signer.js';

// SEC-07 (docs/11, ADR-0009) : les clés privées n'existent que dans le signataire. Aucune opération du
// socket ne rend une clé privée ; une demande non conforme est refusée ET journalisée ; les opérations
// concurrentes sur une même lignée de clés ne créent jamais deux clés.

const generators: KeyGenerators = {
  async openpgp({ name, date }) {
    const key = await generateOpenPgpKey({ name, type: 'ed25519', date, validityDays: 730 });
    return { ...key, expiresAt: date.getTime() + 730 * 86_400_000 };
  },
  async apk() {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    return {
      publicKey: publicKeyPem,
      privateKey: privateKeyPem,
      fingerprint: apkKeyFingerprint(publicKeyPem),
      expiresAt: null,
    };
  },
};

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function signer(options: { extra?: string } = {}) {
  const install = signerInstallation(options.extra ?? '');
  cleanups.push(install.cleanup);
  expect((await signerCli(['init', '--config', install.config])).code).toBe(0);
  const running = await startSigner(loadSignerConfig({ path: install.config, env: {} }), {
    logDestination: new LogCapture(),
    generators,
  });
  cleanups.push(() => running.stop());
  /** Octets bruts reçus sur le socket pour une trame donnée (éventuellement invalide). */
  const exchange = (payload: Buffer) => rawExchange(install.socket, payload);
  const send = async (message: unknown) => {
    const raw = await exchange(encodeFrame(message));
    return { bytes: raw, raw: raw.toString('utf8'), response: JSON.parse(raw.subarray(4).toString('utf8')) };
  };
  const inspect = <T>(read: (keys: SqliteKeyStore, journal: SignatureJournal) => T): T => {
    const db = openSignerDatabase(join(install.dataDir, 'signer.db'), { create: false });
    try {
      const masterKey = parseMasterKey(readFileSync(install.keyFile));
      return read(new SqliteKeyStore(db, masterKey), new SignatureJournal(db));
    } finally {
      db.close();
    }
  };
  return { send, exchange, inspect };
}

const debIdentity = {
  repoName: 'debian-12',
  repoFormat: 'deb',
  originLabel: 'lockmaster-debian-12',
  allowedNames: ['*'],
};
const apkIdentity = {
  repoName: 'alpine-3',
  repoFormat: 'apk',
  originLabel: 'lockmaster-alpine-3',
  allowedNames: ['*'],
};

const file = (path: string, data: string | Uint8Array, mode = 0o644) => ({ path, mode, data: Buffer.from(data) });
const pkginfoFor = (name: string) =>
  pkginfoText(
    [['pkgname', name], ...DEFAULT_PKGINFO.filter(([key]) => key !== 'pkgname' && key !== 'replaces')],
    'd'.repeat(64),
  );
/** Membre contrôle compressé (tar canonique) d'un .apk dont `.PKGINFO` déclare `name`. */
const controlMember = (name: string) =>
  gzipSync(writeCanonicalTar([file('.PKGINFO', pkginfoFor(name))], { endMarker: false }));
/** Flux gzip n°2 d'APKINDEX.tar.gz (tar canonique) listant un paquet `name`. */
const indexMember = (name: string) =>
  gzipSync(
    writeCanonicalTar(
      [file('DESCRIPTION', 'alpine-3'), file('APKINDEX', `C:Q1${'a'.repeat(27)}=\nP:${name}\nV:1.0-r0\n\n`)],
      { endMarker: true },
    ),
  );
const DAY = 86_400_000;
const release = (fields: { origin?: string; validDays?: number; shiftMs?: number } = {}) => {
  const now = Date.now() + (fields.shiftMs ?? 0);
  return [
    `Origin: ${fields.origin ?? 'lockmaster-debian-12'}`,
    'Label: lockmaster-debian-12 stable',
    'Suite: stable',
    `Date: ${formatReleaseDate(new Date(now))}`,
    `Valid-Until: ${formatReleaseDate(new Date(now + (fields.validDays ?? 7) * DAY))}`,
    'SHA256:',
    ` ${'a'.repeat(64)} 1 main/binary-amd64/Packages`,
    '',
  ].join('\n');
};

describe('SEC-07 : aucune opération du socket ne rend une clé privée', () => {
  it.each([
    ['OpenPGP', { purpose: 'repo', kind: 'openpgp', identity: debIdentity }],
    ['RSA APK', { purpose: 'repo', kind: 'apk-rsa', identity: apkIdentity }],
    ["OpenPGP d'audit", { purpose: 'audit' }],
  ])('%s : génération, rotation, liste, état, journal et retrait', async (_label, request) => {
    const { send, inspect } = await signer();
    const responses: string[] = [];
    const generated = await send({ op: 'generate-key', ...request });
    const firstId = generated.response.result.key.id as string;
    const rotated = await send({ op: 'rotate-key', keyId: firstId });
    const secondId = rotated.response.result.key.id as string;
    const secrets = inspect((keys) => [keys.privateKey(firstId), keys.privateKey(secondId)]);
    const scan = leakScanner(
      secrets,
      inspect((keys) => keys.list().map((key) => key.publicKey)),
    );
    const frames: Buffer[] = [generated.bytes, rotated.bytes];
    responses.push(generated.raw, rotated.raw);
    for (const message of [{ op: 'list-keys' }, { op: 'status' }, { op: 'log', afterSeq: 0, limit: 1000 }]) {
      const answer = await send(message);
      responses.push(answer.raw);
      frames.push(answer.bytes);
    }
    const retired = await send({ op: 'retire-key', keyId: firstId });
    responses.push(retired.raw);
    frames.push(retired.bytes);
    for (const raw of responses) {
      expect(raw).not.toMatch(/PRIVATE KEY/);
      for (const line of secrets.flatMap(secretLines)) expect(raw).not.toContain(line);
    }
    for (const bytes of frames) expect(scan(bytes)).toEqual([]);
  });

  it('témoin : le détecteur repère une clé privée réencodée, pas la clé publique', async () => {
    const rsa = await generators.apk();
    const pgp = await generators.openpgp({ name: 'témoin', type: 'ed25519', date: new Date() });
    const scan = leakScanner([rsa.privateKey, pgp.privateKey], [rsa.publicKey, pgp.publicKey]);
    const der = keyBytes(rsa.privateKey).toString('base64');
    const rewrapped = der.match(/.{1,70}/g)?.join('\n') ?? '';
    // Paquets OpenPGP de la clé secrète, sans armure : seules les parties secrètes doivent être repérées.
    const pgpSecret = keyBytes(pgp.privateKey);
    const frame = (result: unknown) => encodeFrame({ ok: true, result });
    expect(scan(frame({ key: rewrapped }))).toContain('clé 0 : base64');
    // Octets 401 à 460 du PKCS#8 : dans l'exposant privé (le module, public, s'arrête vers l'octet 300),
    // à un décalage non multiple de 3, donc base64 non aligné sur l'armure.
    expect(scan(frame({ part: keyBytes(rsa.privateKey).subarray(401, 460).toString('base64') }))).toEqual([
      'clé 0 : base64',
      'clé 0 : binaire',
    ]);
    expect(scan(frame({ packets: pgpSecret.toString('base64') }))).toEqual(
      expect.arrayContaining(['clé 1 : base64', 'clé 1 : binaire']),
    );
    expect(scan(frame({ error: { message: rsa.privateKey } }))).toContain('en-tête PRIVATE KEY');
    expect(scan(frame({ publicKeys: [rsa.publicKey, pgp.publicKey] }))).toEqual([]);
    // Octets 101 à 160 : dans le module RSA, public, donc non signalés.
    expect(scan(frame({ part: keyBytes(rsa.privateKey).subarray(101, 160).toString('base64') }))).toEqual([]);
  });
});

describe('SEC-07 : ni signature, ni ping, ni refus ne rendent une clé privée (octets bruts du socket)', () => {
  it('apt-release, audit-checkpoint, apk-index, ping et refus', async () => {
    const { send, exchange, inspect } = await signer();
    const generate = async (request: object) =>
      (await send({ op: 'generate-key', ...request })).response.result.key.id as string;
    const debKey = await generate({ purpose: 'repo', kind: 'openpgp', identity: debIdentity });
    const apkKey = await generate({ purpose: 'repo', kind: 'apk-rsa', identity: apkIdentity });
    const auditKey = await generate({ purpose: 'audit' });
    const scan = leakScanner(
      inspect((keys) => [debKey, apkKey, auditKey].map((id) => keys.privateKey(id))),
      inspect((keys) => keys.list().map((key) => key.publicKey)),
    );
    const aptContext = { repo: 'debian-12', channel: 'stable', generation: 1 };
    const apkContext = { ...aptContext, repo: 'alpine-3', arch: 'x86_64' };
    const apkIndex = indexMember('lockmaster-agent').toString('base64');
    const checkpoint = { seq: 1, hash: 'a'.repeat(64), at: Date.now() };

    const signed = [
      await send({ op: 'sign', keyId: debKey, kind: 'apt-release', content: release(), context: aptContext }),
      await send({ op: 'sign', keyId: auditKey, kind: 'audit-checkpoint', checkpoint }),
      await send({ op: 'sign', keyId: apkKey, kind: 'apk-index', content: apkIndex, context: apkContext }),
    ];
    // Témoins : les signatures sont bien rendues, le scan porte sur de vraies réponses.
    expect(signed.map((answer) => answer.response.ok)).toEqual([true, true, true]);
    expect(signed[0]?.raw).toContain('PGP SIGNATURE');
    const ping = await send({ op: 'ping' });
    expect(ping.response.ok).toBe(true);

    const refusals = [
      await send({ op: 'export-private-key', keyId: debKey }),
      await send({ op: 'sign', keyId: debKey, kind: 'apt-release', context: aptContext }),
      await send({
        op: 'sign',
        keyId: debKey,
        kind: 'apt-release',
        content: release({ origin: 'debian' }),
        context: aptContext,
      }),
      await send({ op: 'sign', keyId: debKey, kind: 'apt-release', content: 'Signe ce texte.\n', context: aptContext }),
      await send({ op: 'sign', keyId: apkKey, kind: 'apt-release', content: release(), context: aptContext }),
      await send({ op: 'sign', keyId: debKey, kind: 'apk-index', content: apkIndex, context: apkContext }),
      await send({ op: 'sign', keyId: debKey, kind: 'audit-checkpoint', checkpoint }),
      await send({ op: 'sign', keyId: auditKey, kind: 'apt-release', content: release(), context: aptContext }),
    ];
    expect(refusals.map((answer) => answer.response.ok)).toEqual(refusals.map(() => false));
    expect(refusals.slice(0, 4).map((answer) => answer.response.error.code)).toEqual([
      'SIGNER_UNKNOWN_OPERATION',
      'SIGNER_REQUEST_INVALID',
      'SIGNER_CHECK_IDENTITY',
      'SIGNER_CHECK_FORMAT',
    ]);
    const body = Buffer.from('{"op":"sign",', 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(body.length);
    const invalidFrame = await exchange(Buffer.concat([header, body]));
    expect(JSON.parse(invalidFrame.subarray(4).toString('utf8'))).toMatchObject({
      ok: false,
      error: { code: 'SIGNER_FRAME_INVALID' },
    });

    for (const bytes of [...signed, ping, ...refusals].map((answer) => answer.bytes).concat(invalidFrame)) {
      expect(scan(bytes)).toEqual([]);
    }
  });
});

describe('SEC-07 : demande non conforme refusée et journalisée', () => {
  it.each([
    ['opération inconnue', { op: 'export-private-key', keyId: 'k' }, 'SIGNER_UNKNOWN_OPERATION'],
    ['clé privée fournie', { op: 'generate-key', purpose: 'audit', privateKey: 'x' }, 'SIGNER_REQUEST_INVALID'],
    [
      "modification d'identité par rotation",
      { op: 'rotate-key', keyId: 'k', identity: debIdentity },
      'SIGNER_REQUEST_INVALID',
    ],
    [
      'identité invalide',
      {
        op: 'generate-key',
        purpose: 'repo',
        kind: 'openpgp',
        identity: { ...debIdentity, originLabel: 'a\nOrigin: b' },
      },
      'KEY_INVALID',
    ],
    ['clé inconnue', { op: 'retire-key', keyId: 'inconnue' }, 'KEY_NOT_FOUND'],
  ])('%s', async (_label, message, code) => {
    const { send, inspect } = await signer();
    expect((await send(message)).response).toMatchObject({ ok: false, error: { code } });
    const entries = inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }));
    expect(entries).toEqual([expect.objectContaining({ outcome: 'refused', reason: code })]);
    expect(inspect((keys) => keys.list())).toEqual([]);
  });
});

describe('SEC-07 : opérations concurrentes sur une même lignée', () => {
  it("deux générations simultanées : une seule clé, l'autre refusée et journalisée", async () => {
    const { send, inspect } = await signer();
    const results = await Promise.all([1, 2].map(() => send({ op: 'generate-key', purpose: 'audit' })));
    expect(results.map((result) => result.response.ok).sort()).toEqual([false, true]);
    expect(inspect((keys) => keys.list())).toHaveLength(1);
    expect(
      inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }))
        .map((entry) => entry.outcome)
        .sort(),
    ).toEqual(['done', 'refused']);
  });

  it('deux rotations simultanées : une seule nouvelle clé', async () => {
    const { send, inspect } = await signer();
    const keyId = (await send({ op: 'generate-key', purpose: 'audit' })).response.result.key.id as string;
    const results = await Promise.all([1, 2].map(() => send({ op: 'rotate-key', keyId })));
    expect(results.map((result) => result.response.ok).sort()).toEqual([false, true]);
    expect(
      inspect((keys) =>
        keys
          .list()
          .map((key) => key.state)
          .sort(),
      ),
    ).toEqual(['rotating_in', 'rotating_out']);
  });
});

describe('SEC-07 : demande de signature non conforme refusée et journalisée', () => {
  const context = { repo: 'debian-12', channel: 'stable', generation: 1 };

  it.each([
    ['mauvais Origin', release({ origin: 'debian' }), 'SIGNER_CHECK_IDENTITY'],
    ['contenu arbitraire', 'Signe ce texte, il est sans danger.\n', 'SIGNER_CHECK_FORMAT'],
    ['Valid-Until excessif', release({ validDays: 365 }), 'SIGNER_CHECK_VALIDITY'],
    ['Date hors de la fenêtre', release({ shiftMs: 3_600_000 }), 'SIGNER_CHECK_DATE'],
  ])('%s', async (_label, content, code) => {
    const { send, inspect } = await signer();
    const keyId = (await send({ op: 'generate-key', purpose: 'repo', kind: 'openpgp', identity: debIdentity })).response
      .result.key.id as string;
    expect((await send({ op: 'sign', keyId, kind: 'apt-release', content: release(), context })).response.ok).toBe(
      true,
    );
    const refused = await send({ op: 'sign', keyId, kind: 'apt-release', content, context });
    expect(refused.response).toMatchObject({ ok: false, error: { code } });
    expect(refused.raw).not.toContain('PGP SIGNATURE');
    const entries = inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }));
    expect(entries.at(-1)).toMatchObject({ kind: 'apt-release', keyId, outcome: 'refused', reason: code });
    expect(entries.filter((entry) => entry.outcome === 'signed')).toHaveLength(1);
  });

  it('nom hors motifs (apk-index) : refus journalisé, sans signature', async () => {
    const kind = 'apk-index';
    const { send, inspect } = await signer();
    const identity = { ...apkIdentity, allowedNames: ['lockmaster-*'] };
    const keyId = (await send({ op: 'generate-key', purpose: 'repo', kind: 'apk-rsa', identity })).response.result.key
      .id as string;
    const context = { repo: 'alpine-3', channel: 'stable', generation: 1, arch: 'x86_64' };
    const sign = (name: string) =>
      send({ op: 'sign', keyId, kind, content: indexMember(name).toString('base64'), context });
    expect((await sign('lockmaster-agent')).response.ok).toBe(true);
    const refused = await sign('openssl');
    expect(refused.response).toMatchObject({ ok: false, error: { code: 'SIGNER_CHECK_NAME' } });
    expect(refused.raw).not.toContain('"signature"');
    const entries = inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }));
    expect(entries.at(-1)).toMatchObject({ kind, keyId, outcome: 'refused', reason: 'SIGNER_CHECK_NAME' });
    expect(entries.filter((entry) => entry.outcome === 'signed')).toHaveLength(1);
  });

  // ADR-0017 : apk ne vérifie pas la signature d'un .apk installé depuis un dépôt, et celle d'un membre
  // contrôle ne garantit pas le nom lu par `apk add ./x.apk`. Le signataire ne signe plus de paquet APK.
  it('apk-package : type retiré, refus journalisé sans signature même avec une clé APK du dépôt', async () => {
    const { send, inspect } = await signer();
    const keyId = (await send({ op: 'generate-key', purpose: 'repo', kind: 'apk-rsa', identity: apkIdentity })).response
      .result.key.id as string;
    const content = controlMember('lockmaster-agent').toString('base64');
    const refused = await send({ op: 'sign', keyId, kind: 'apk-package', content, context: { repo: 'alpine-3' } });
    expect(refused.response).toMatchObject({ ok: false, error: { code: 'SIGNER_REQUEST_INVALID' } });
    expect(refused.raw).not.toContain('"signature"');
    const entries = inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }));
    expect(entries.at(-1)).toMatchObject({ kind: 'unknown', keyId, outcome: 'refused' });
    expect(entries.filter((entry) => entry.outcome === 'signed')).toHaveLength(0);
  });

  it('au-delà de la limite de débit : refus journalisé avec la clé, sans signature', async () => {
    const { send, inspect } = await signer({ extra: '\n[limits]\nsignatures_per_minute_per_key = 1\n' });
    const keyId = (await send({ op: 'generate-key', purpose: 'audit' })).response.result.key.id as string;
    const checkpoint = { seq: 1, hash: 'a'.repeat(64), at: Date.now() };
    expect((await send({ op: 'sign', keyId, kind: 'audit-checkpoint', checkpoint })).response.ok).toBe(true);
    const refused = await send({ op: 'sign', keyId, kind: 'audit-checkpoint', checkpoint });
    expect(refused.response).toMatchObject({ ok: false, error: { code: 'SIGNER_RATE_LIMITED' } });
    expect(refused.raw).not.toContain('PGP SIGNATURE');
    const entries = inspect((_keys, journal) => journal.list({ afterSeq: 0, limit: 10 }));
    expect(entries.at(-1)).toMatchObject({
      kind: 'audit-checkpoint',
      keyId,
      outcome: 'refused',
      reason: 'SIGNER_RATE_LIMITED',
    });
  });
});
