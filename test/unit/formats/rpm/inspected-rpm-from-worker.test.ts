import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { inspectedRpmFromAnalysisWorker } from '#formats/rpm/inspected-rpm-from-worker.js';
import { readRpmLayout } from '#formats/rpm/layout.js';
import { inspectRpm, replaceRpmSignature, rpmInspectionReport } from '#formats/rpm/resign.js';
import type { RpmInspectionReport } from '#formats/rpm/resign.types.js';
import { buildCpio, buildRpm, TYPE } from '#test/fixtures/builders/rpm.js';

// Inspection faite dans un worker d'analyse, recréée dans le fil principal : `structuredClone` est la copie faite
// par postMessage. Un rapport incohérent est refusé, un rapport cohérent donne le même paquet re-signé.

const options = { limits: DEFAULT_LIMITS };
const signature = Buffer.concat([Buffer.from([0x89, 1, 0]), Buffer.from([4, 0, 1, 10]), Buffer.alloc(252, 7)]);
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');

const original = buildRpm({ epoch: 3 });
const inspect = (bytes = original) => inspectRpm(new BufferSource(bytes), options);
const report = async (bytes = original) => structuredClone(rpmInspectionReport(await inspect(bytes)));
const receive = (message: RpmInspectionReport, bytes = original) =>
  inspectedRpmFromAnalysisWorker(new BufferSource(bytes), message, options);

async function codeOf(action: () => unknown): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('inspection RPM reçue d un worker d analyse', () => {
  it('donne le même paquet re-signé que l inspection d origine', async () => {
    const local = await inspect();
    const received = await receive(await report());
    expect(replaceRpmSignature(received, signature)).toEqual(replaceRpmSignature(local, signature));
    expect(Buffer.from(received.header).equals(local.header)).toBe(true);
    expect(received.parsed).toEqual(local.parsed);
  });

  it('un rapport seul ne suffit pas à remplacer une signature', async () => {
    const plain = (await report()) as unknown as Parameters<typeof replaceRpmSignature>[0];
    expect(await codeOf(() => replaceRpmSignature(plain, signature))).toBe('FORMAT_INVALID');
  });

  it('ne dépend plus du message reçu une fois créée', async () => {
    const message = await report();
    const received = await receive(message);
    const expected = replaceRpmSignature(received, signature);
    message.header.fill(0);
    expect(replaceRpmSignature(received, signature)).toEqual(expected);
    expect(received.header.some((byte) => byte !== 0)).toBe(true);
  });

  it.each<[string, (valid: RpmInspectionReport) => Partial<RpmInspectionReport>]>([
    ['en-tête changé', ({ header }) => ({ header: header.map((byte, index) => (index === 200 ? byte ^ 1 : byte)) })],
    ['empreinte d en-tête changée', () => ({ headerSha256: 'a'.repeat(64) })],
    [
      'autre contenu qu un en-tête, empreinte juste',
      ({ header }) => ({ header: new Uint8Array(header.length), headerSha256: sha256(new Uint8Array(header.length)) }),
    ],
    ['en-tête vide, empreinte juste', () => ({ header: new Uint8Array(0), headerSha256: sha256(new Uint8Array(0)) })],
    ['md5 mal formé', () => ({ md5: 'zz' })],
    ['position non alignée', ({ headerStart }) => ({ headerStart: headerStart + 1 })],
    ['position décalée', ({ headerStart }) => ({ headerStart: headerStart + 8 })],
    ['position négative', () => ({ headerStart: -8 })],
    ['taille décompressée non entière', () => ({ payloadSize: 1.5 })],
    ['taille décompressée négative', () => ({ payloadSize: -1 })],
    ['taille décompressée absente', () => ({ payloadSize: undefined as unknown as number })],
    ['autre format', ({ parsed }) => ({ parsed: { ...parsed, format: 'deb' } })],
    ['paquet plus court que son en-tête', ({ parsed }) => ({ parsed: { ...parsed, size: 200 } })],
    [
      'sha256 du paquet mal formé',
      ({ parsed }) => ({ parsed: { ...parsed, digests: { ...parsed.digests, sha256: 'A'.repeat(64) } } }),
    ],
  ])('refuse : %s', async (_label, change) => {
    const valid = await report();
    expect(await codeOf(() => receive({ ...valid, ...change(valid) }))).toBe('FORMAT_INVALID');
  });

  it('refuse un RPM caché dans le payload d un autre, que le worker présente comme le paquet', async () => {
    const hidden = buildRpm({ name: 'cache', compression: 'none' });
    const outer = (padding: number) =>
      buildRpm({ compression: 'none', payload: Buffer.concat([buildCpio([]), Buffer.alloc(padding), hidden]) });
    const hiddenLayout = await readRpmLayout(new BufferSource(hidden), options);
    const startIn = (bytes: Uint8Array) => bytes.length - hidden.length + hiddenLayout.headerStart;
    // Bourrage qui aligne l'en-tête caché sur 8 octets : sans lui, l'alignement seul arrêterait l'essai.
    const bytes = outer((8 - (startIn(outer(0)) % 8)) % 8);
    const headerStart = startIn(bytes);
    expect(headerStart % 8).toBe(0);

    const truth = await report(bytes);
    const lie = await report(hidden);
    const headerRange = { start: headerStart, end: headerStart + lie.header.length };
    const parsed = { ...lie.parsed, size: truth.parsed.size, digests: truth.parsed.digests, headerRange };
    expect(Buffer.from(bytes.subarray(headerRange.start, headerRange.end)).equals(lie.header)).toBe(true);
    expect(await codeOf(() => receive({ ...lie, parsed, headerStart }, bytes))).toBe('FORMAT_INVALID');
    expect(await codeOf(() => receive(truth, bytes))).toBe('aucune erreur');
  });

  it('refuse un en-tête valide qui n est pas dans le fichier', async () => {
    const summary = (value: string) => buildRpm({ tags: [{ tag: 1004, type: TYPE.I18N, value: [value] }] });
    const [stored, invented] = [summary('resume a'), summary('resume b')];
    const truth = await report(stored);
    const { header, headerSha256 } = await report(invented);
    expect(header.length).toBe(truth.header.length);
    expect(await codeOf(() => receive({ ...truth, header, headerSha256 }, stored))).toBe('FORMAT_INVALID');
  });

  it.each([1, -8, 8])('refuse un en-tête annoncé %i octets plus loin, plage comprise', async (shift) => {
    const valid = await report();
    const headerStart = valid.headerStart + shift;
    const headerRange = { start: headerStart, end: headerStart + valid.header.length };
    const parsed = { ...valid.parsed, headerRange };
    expect(await codeOf(() => receive({ ...valid, parsed, headerStart }))).toBe('FORMAT_INVALID');
  });

  it('refuse un en-tête prolongé par le début du payload, ou écourté', async () => {
    const valid = await report();
    for (const length of [valid.header.length + 4, valid.header.length - 4]) {
      const headerRange = { start: valid.headerStart, end: valid.headerStart + length };
      const header = new Uint8Array(original.subarray(headerRange.start, headerRange.end));
      const message = { ...valid, parsed: { ...valid.parsed, headerRange }, header, headerSha256: sha256(header) };
      expect([length, await codeOf(() => receive(message))]).toEqual([length, 'FORMAT_INVALID']);
    }
  });

  it.each<[string, { start: number; end: number }]>([
    ['son début', { start: 1, end: 0 }],
    ['sa fin', { start: 0, end: 1 }],
  ])('refuse une plage d en-tête fausse par %s seulement', async (_label, shift) => {
    const valid = await report();
    const { start = 0, end = 0 } = valid.parsed.headerRange ?? {};
    const headerRange = { start: start + shift.start, end: end + shift.end };
    expect(await codeOf(() => receive({ ...valid, parsed: { ...valid.parsed, headerRange } }))).toBe('FORMAT_INVALID');
  });

  it('refuse un original qui s arrête à la fin de l en-tête principal', async () => {
    const valid = await report();
    const size = valid.headerStart + valid.header.length;
    const message = { ...valid, parsed: { ...valid.parsed, size } };
    expect(await codeOf(() => receive(message, original.subarray(0, size)))).toBe('FORMAT_INVALID');
  });

  it('refuse un paquet plus long ou plus court que le fichier', async () => {
    const valid = await report();
    for (const size of [original.length + 1, original.length - 1]) {
      const message = { ...valid, parsed: { ...valid.parsed, size } };
      expect([size, await codeOf(() => receive(message))]).toEqual([size, 'FORMAT_INVALID']);
    }
  });

  it.each([
    ['introduction annonçant trop d entrées', 104, 0xffffffff],
    ['introduction annonçant trop de données', 108, 0xffffffff],
  ])('borne la lecture de l original : %s', async (_label, offset, value) => {
    const valid = await report();
    const bytes = Buffer.from(original);
    bytes.writeUInt32BE(value, offset);
    expect(await codeOf(() => receive(valid, bytes))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('un message modifié pendant la relecture ne change rien', async () => {
    const message = await report();
    const pending = receive(message);
    message.header.fill(0);
    (message.parsed as { name: string }).name = 'autre';
    expect(replaceRpmSignature(await pending, signature)).toEqual(
      replaceRpmSignature(await receive(await report()), signature),
    );
  });
});
