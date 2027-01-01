import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { inspectedRpmFromAnalysisWorker } from '#formats/rpm/inspected-rpm-from-worker.js';
import { inspectRpm, replaceRpmSignature, rpmInspectionReport } from '#formats/rpm/resign.js';
import type { RpmInspectionReport } from '#formats/rpm/resign.types.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';

// Inspection faite dans un worker d'analyse, recréée dans le fil principal : `structuredClone` est la copie faite
// par postMessage. Un rapport incohérent est refusé, un rapport cohérent donne le même paquet re-signé.

const options = { limits: DEFAULT_LIMITS };
const signature = Buffer.concat([Buffer.from([0x89, 1, 0]), Buffer.from([4, 0, 1, 10]), Buffer.alloc(252, 7)]);
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');

const inspect = () => inspectRpm(new BufferSource(buildRpm({ epoch: 3 })), options);
const report = async () => structuredClone(rpmInspectionReport(await inspect()));

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('inspection RPM reçue d un worker d analyse', () => {
  it('donne le même paquet re-signé que l inspection d origine', async () => {
    const local = await inspect();
    const received = inspectedRpmFromAnalysisWorker(await report());
    expect(replaceRpmSignature(received, signature)).toEqual(replaceRpmSignature(local, signature));
    expect(Buffer.from(received.header).equals(local.header)).toBe(true);
    expect(received.parsed).toEqual(local.parsed);
  });

  it('un rapport seul ne suffit pas à remplacer une signature', async () => {
    const plain = (await report()) as unknown as Parameters<typeof replaceRpmSignature>[0];
    expect(codeOf(() => replaceRpmSignature(plain, signature))).toBe('FORMAT_INVALID');
  });

  it('ne dépend plus du message reçu une fois créée', async () => {
    const message = await report();
    const received = inspectedRpmFromAnalysisWorker(message);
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
    expect(codeOf(() => inspectedRpmFromAnalysisWorker({ ...valid, ...change(valid) }))).toBe('FORMAT_INVALID');
  });
});
