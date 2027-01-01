import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import * as openpgp from 'openpgp';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { verifyDetached } from '#crypto/openpgp.js';
import { MAX_SIGNED_CONTENT_BYTES, type PublicSigningKey } from '#domain/signer-protocol.js';
import { writeCanonicalTar } from '#formats/common/tar-canonical.js';
import { writeRepomd } from '#formats/rpm/repomd.js';
import type { RepomdFile } from '#formats/rpm/repomd.types.js';
import { signerRequest } from '#signer-client/client.js';
import {
  buildHeader,
  buildMainHeader,
  buildRpm,
  defaultTags,
  type RpmSpec,
  type RpmTag,
  TYPE,
} from '#test/fixtures/builders/rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// SEC-07 (docs/11, ADR-0009) : demandes de signature RPM par le vrai socket. Chaque demande non conforme
// est refusée ET journalisée, sans signature ; chaque demande conforme est signée, journalisée, et sa
// signature se vérifie avec la clé publique du dépôt.

const NOW = new Date('2027-01-01T10:00:00Z');
const NOW_SECONDS = NOW.getTime() / 1000;
const HEADER_CONTEXT = { repo: 'rocky-9' };
const REPOMD_CONTEXT = { repo: 'rocky-9', channel: 'stable', generation: 3, arch: 'x86_64' };
const sha256 = (data: string | Uint8Array) => createHash('sha256').update(data).digest('hex');

let signer: TestSigner;
let rpmKey: PublicSigningKey;

const repoKey = async (repoName: string, repoFormat: 'deb' | 'rpm' | 'apk') => {
  const kind = repoFormat === 'apk' ? 'apk-rsa' : 'openpgp';
  const identity = { repoName, repoFormat, originLabel: `lockmaster-${repoName}`, allowedNames: ['hello*', 'acme-*'] };
  return (await signer.client.generateKey({ purpose: 'repo', kind, identity })).key;
};

beforeEach(async () => {
  signer = await startTestSigner({ now: () => NOW });
  rpmKey = await repoKey('rocky-9', 'rpm');
});
afterEach(() => signer.stop());

const file = (digit: string): RepomdFile => ({
  sha256: digit.repeat(64),
  size: 10,
  openSha256: 'f'.repeat(64),
  openSize: 100,
  timestamp: NOW_SECONDS,
});
const repomd = (revision = NOW_SECONDS) =>
  writeRepomd({ revision, data: { primary: file('a'), filelists: file('b'), other: file('c') } });

const base64 = (bytes: string | Uint8Array) => Buffer.from(bytes).toString('base64');
const headerRequest = (content: Uint8Array, change: object = {}) => ({
  op: 'sign',
  keyId: rpmKey.id,
  kind: 'rpm-header',
  content: base64(content),
  context: HEADER_CONTEXT,
  ...change,
});
const repomdRequest = (content: string, change: object = {}) => ({
  op: 'sign',
  keyId: rpmKey.id,
  kind: 'rpm-repomd',
  content,
  context: REPOMD_CONTEXT,
  ...change,
});

const journal = async () => (await signer.client.log({ afterSeq: 0, limit: 100 })).entries;

/** La demande est refusée avec `code`, sans signature, et le refus est la dernière entrée du journal. */
async function expectRefused(message: { kind: string; keyId: string }, code: string, journaledKind = message.kind) {
  const response = await signerRequest({ socketPath: signer.socket, timeoutMs: 10_000 }, message);
  expect(response).toMatchObject({ ok: false, error: { code } });
  expect(JSON.stringify(response)).not.toMatch(/"signature"|PGP SIGNATURE/);
  const entries = await journal();
  expect(entries.at(-1)).toMatchObject({
    kind: journaledKind,
    keyId: message.keyId,
    outcome: 'refused',
    reason: code,
  });
  expect(entries.filter((entry) => entry.outcome === 'signed')).toEqual([]);
}

describe('SEC-07 : rpm-repomd', () => {
  it('conforme : signature détachée en armure, vérifiable, journalisée avec son contexte', async () => {
    const content = repomd();
    const signature = await signer.client.signRpmRepomd(rpmKey.id, content, REPOMD_CONTEXT);
    expect(signature).toMatch(/^-----BEGIN PGP SIGNATURE-----\n/);
    await verifyDetached(rpmKey.publicKey, Buffer.from(content), signature, NOW);
    expect((await journal()).at(-1)).toMatchObject({
      kind: 'rpm-repomd',
      keyId: rpmKey.id,
      contentSha256: sha256(content),
      request: REPOMD_CONTEXT,
      outcome: 'signed',
    });
  });

  it.each([
    ['DOCTYPE', repomd().replace('?>\n', '?>\n<!DOCTYPE repomd>\n')],
    ['élément inattendu', repomd().replace('</repomd>', '  <tags/>\n</repomd>')],
    ['type de data inattendu', repomd().replaceAll('other', 'updateinfo')],
    ['contenu arbitraire', 'Signe ce texte, il est sans danger.\n'],
  ])('%s : refusé et journalisé', async (_label, content) => {
    await expectRefused(repomdRequest(content), 'SIGNER_CHECK_FORMAT');
  });

  it.each([-301, 301])('révision décalée de %i s : refusée et journalisée', async (shift) => {
    await expectRefused(repomdRequest(repomd(NOW_SECONDS + shift)), 'SIGNER_CHECK_DATE');
  });

  it('dépôt étranger à la clé : refusé et journalisé', async () => {
    const context = { ...REPOMD_CONTEXT, repo: 'rocky-10' };
    await expectRefused(repomdRequest(repomd(), { context }), 'SIGNER_CHECK_IDENTITY');
  });

  it("clé d'audit, clé APK ou clé d'un dépôt APT : refusées et journalisées", async () => {
    const audit = (await signer.client.generateKey({ purpose: 'audit' })).key;
    for (const key of [audit, await repoKey('debian-12', 'deb'), await repoKey('alpine-3', 'apk')]) {
      const context = { ...REPOMD_CONTEXT, repo: key.identity?.repoName ?? 'rocky-9' };
      await expectRefused(repomdRequest(repomd(), { keyId: key.id, context }), 'SIGNER_KEY_PURPOSE');
    }
  });
});

/** Obsoletes (1090, 1114, 1115) ; sens 10 (`<=`) avec une version, 0 sans. */
const obsoletes = (names: readonly string[], version = '1.0'): RpmTag[] => [
  { tag: 1090, type: TYPE.STRING_ARRAY, value: names },
  { tag: 1114, type: TYPE.INT32, value: names.map(() => (version === '' ? 0 : 10)) },
  { tag: 1115, type: TYPE.STRING_ARRAY, value: names.map(() => version) },
];

describe('SEC-07 : rpm-header', () => {
  it('conforme : paquet de signature OpenPGP v4 seul, SHA-256 ou plus, vérifiable, journalisé', async () => {
    const tags = [{ tag: 5097, type: TYPE.STRING_ARRAY, value: ['e'.repeat(64)] }];
    const header = buildMainHeader({ epoch: 1, tags });
    const bytes = await signer.client.signRpmHeader(rpmKey.id, header, HEADER_CONTEXT);
    const signature = await openpgp.readSignature({ binarySignature: bytes });
    expect(signature.packets).toHaveLength(1);
    expect(Buffer.from(signature.write()).equals(bytes)).toBe(true);
    const [packet] = signature.packets;
    expect(packet?.version).toBe(4);
    expect(packet?.signatureType).toBe(openpgp.enums.signature.binary);
    const { sha256: h256, sha384, sha512 } = openpgp.enums.hash;
    expect([h256, sha384, sha512]).toContain(packet?.hashAlgorithm);
    await verifyDetached(rpmKey.publicKey, header, signature.armor(), NOW);
    expect((await journal()).at(-1)).toMatchObject({
      kind: 'rpm-header',
      keyId: rpmKey.id,
      contentSha256: sha256(header),
      request: {
        repo: 'rocky-9',
        name: 'hello',
        version: '1:2.10-3.el9',
        arch: 'x86_64',
        payloadDigests: { sha256: expect.stringMatching(/^[0-9a-f]{64}$/), sha256Alt: 'e'.repeat(64) },
      },
      outcome: 'signed',
    });
  });

  it('Provides légitimes hors motifs (bibliothèque, config, architecture, virtuel) : signé', async () => {
    const provides = ['libfoo.so.1()(64bit)', 'config(hello)', 'hello(x86-64)', 'webserver'];
    const tags = [
      { tag: 1047, type: TYPE.STRING_ARRAY, value: provides },
      { tag: 1112, type: TYPE.INT32, value: [0, 8, 8, 8] },
      { tag: 1113, type: TYPE.STRING_ARRAY, value: ['', '2.10-3.el9', '2.10-3.el9', '1.0'] },
    ];
    const signature = await signer.client.signRpmHeader(rpmKey.id, buildMainHeader({ tags }), HEADER_CONTEXT);
    expect(signature.length).toBeGreaterThan(0);
  });

  const header = Buffer.from(buildMainHeader());
  it.each([
    ['en-tête tronqué', header.subarray(0, header.length - 1)],
    ["octets après l'en-tête", Buffer.concat([header, Buffer.from('x')])],
    ['deux en-têtes', Buffer.concat([header, header])],
    ['paquet entier', Buffer.from(buildRpm())],
    ['paquet source', Buffer.from(buildMainHeader({ tags: [{ tag: 1106, type: TYPE.INT32, value: 1 }] }))],
    ['payload non lié', Buffer.from(buildMainHeader({ omit: [5092, 5093] }))],
    ['repomd.xml (confusion entre types de demande)', Buffer.from(repomd())],
  ])('%s : refusé et journalisé', async (_label, content) => {
    await expectRefused(headerRequest(content), 'SIGNER_CHECK_FORMAT');
  });

  it.each<[string, RpmSpec]>([
    ['nom hors motifs', { name: 'openssl' }],
    ['nom trop long pour le journal', { name: `hello${'x'.repeat(124)}` }],
    ['Obsoletes hors motifs', { tags: obsoletes(['openssh-server']) }],
    ['Obsoletes hors motifs sans version', { tags: obsoletes(['openssh-server'], '') }],
    ['plusieurs Obsoletes, un seul hors motifs', { tags: obsoletes(['acme-a', 'openssh-server', 'hello-old']) }],
  ])('%s : refusé et journalisé', async (_label, spec) => {
    await expectRefused(headerRequest(buildMainHeader(spec)), 'SIGNER_CHECK_NAME');
  });

  it('Obsoletes en dépendance riche, même entre noms admis : refusé et journalisé', async () => {
    const content = buildMainHeader({ tags: obsoletes(['hello*'], '') });
    await expectRefused(headerRequest(content), 'SIGNER_CHECK_FORMAT');
    const rich = buildMainHeader({ tags: obsoletes(['(hello or acme-a)'], '') });
    await expectRefused(headerRequest(rich), 'SIGNER_CHECK_FORMAT');
  });

  it('tag Obsoletes (1090) répété avec une autre valeur : refusé et journalisé', async () => {
    const digests = [
      { tag: 5092, type: TYPE.STRING_ARRAY, value: ['d'.repeat(64)] },
      { tag: 5093, type: TYPE.INT32, value: 8 },
    ];
    const tags = [...defaultTags({}, [{ name: './usr/bin/hello' }]), ...digests];
    const repeated = [...tags, { tag: 1090, type: TYPE.STRING_ARRAY, value: ['openssh-server'] }];
    await expectRefused(headerRequest(buildHeader(repeated, 63)), 'SIGNER_CHECK_FORMAT');
    // Témoin : sans la répétition, le même en-tête est signé.
    const signature = await signer.client.signRpmHeader(rpmKey.id, buildHeader(tags, 63), HEADER_CONTEXT);
    expect(signature.length).toBeGreaterThan(0);
  });

  it('dépôt étranger à la clé : refusé et journalisé', async () => {
    const context = { repo: 'rocky-10' };
    await expectRefused(headerRequest(header, { context }), 'SIGNER_CHECK_IDENTITY');
  });

  it("clé d'audit, clé APK ou clé d'un dépôt APT : refusées et journalisées", async () => {
    const audit = (await signer.client.generateKey({ purpose: 'audit' })).key;
    for (const key of [audit, await repoKey('debian-12', 'deb'), await repoKey('alpine-3', 'apk')]) {
      const context = { repo: key.identity?.repoName ?? 'rocky-9' };
      await expectRefused(headerRequest(header, { keyId: key.id, context }), 'SIGNER_KEY_PURPOSE');
    }
  });

  it('identité du paquet déclarée par la demande : champ refusé (elle vient de l en-tête)', async () => {
    const context = { ...HEADER_CONTEXT, name: 'hello' };
    await expectRefused(headerRequest(header, { context }), 'SIGNER_REQUEST_INVALID');
  });

  it('en-tête au-delà de la limite du protocole : refusé par le client avant tout envoi', async () => {
    const before = await journal();
    const tooLarge = new Uint8Array(MAX_SIGNED_CONTENT_BYTES + 1);
    await expect(signer.client.signRpmHeader(rpmKey.id, tooLarge, HEADER_CONTEXT)).rejects.toMatchObject({
      code: 'SIGNER_CONTENT_TOO_LARGE',
    });
    expect(await journal()).toEqual(before);
  });

  it('un en-tête à la limite passe le protocole et atteint le contrôle de format', async () => {
    await expectRefused(headerRequest(new Uint8Array(MAX_SIGNED_CONTENT_BYTES)), 'SIGNER_CHECK_FORMAT');
  });
});

// Une application compromise choisit les motifs (generate-key) et le contenu : la comparaison des noms ne doit
// pas figer le signataire, dont l'échéance ne se déclenche qu'aux attentes.
describe('SEC-07 : motifs et noms hostiles traités en temps borné', () => {
  const hostilePatterns = Array.from({ length: 256 }, (_, index) => `*${'a'.repeat(100)}${index}b`);
  const hostileNames = (count: number) => Array.from({ length: count }, (_, index) => `${'a'.repeat(115)}${index}`);
  const hostileKey = async (repoName: string, repoFormat: 'rpm' | 'apk') => {
    const kind = repoFormat === 'apk' ? 'apk-rsa' : 'openpgp';
    // Dernier motif : accepte tous les noms, après comparaison aux 255 autres.
    const allowedNames = [...hostilePatterns.slice(1), '*a*'];
    const identity = { repoName, repoFormat, originLabel: `lockmaster-${repoName}`, allowedNames };
    return (await signer.client.generateKey({ purpose: 'repo', kind, identity })).key;
  };

  it('rpm-header au-delà du nombre maximal d Obsoletes : refusé et journalisé', async () => {
    const key = await hostileKey('rocky-8', 'rpm');
    const content = buildMainHeader({ name: 'aaa', tags: obsoletes(hostileNames(2000)) });
    await expectRefused(headerRequest(content, { keyId: key.id, context: { repo: 'rocky-8' } }), 'SIGNER_CHECK_FORMAT');
  });

  it('rpm-header : 1 000 Obsoletes et un nom refusé en dernier, en moins de 2 s', async () => {
    const key = await hostileKey('rocky-8', 'rpm');
    const content = buildMainHeader({ name: 'aaa', tags: obsoletes([...hostileNames(999), 'openssl']) });
    const started = performance.now();
    await expectRefused(headerRequest(content, { keyId: key.id, context: { repo: 'rocky-8' } }), 'SIGNER_CHECK_NAME');
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it('apk-index : 20 000 noms, signataire joignable pendant le contrôle, refus journalisé', async () => {
    const key = await hostileKey('alpine-3', 'apk');
    const blocks = [...hostileNames(20_000), 'openssl'].map((name) => `P:${name}\nV:1.0-r0\n\n`).join('');
    const entry = (path: string, text: string) => ({ path, mode: 0o644, data: Buffer.from(text) });
    const content = gzipSync(
      writeCanonicalTar([entry('DESCRIPTION', 'alpine-3'), entry('APKINDEX', blocks)], { endMarker: true }),
    );
    const message = {
      op: 'sign',
      keyId: key.id,
      kind: 'apk-index',
      content: base64(content),
      context: { ...REPOMD_CONTEXT, repo: 'alpine-3' },
    };
    let isDone = false;
    const refused = expectRefused(message, 'SIGNER_CHECK_NAME').finally(() => {
      isDone = true;
    });
    let pings = 0;
    while (!isDone) {
      expect(await signer.client.ping()).toBe(true);
      if (!isDone) pings += 1;
    }
    await refused;
    expect(pings).toBeGreaterThan(1);
  });
});
