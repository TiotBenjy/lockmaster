import { createHash } from 'node:crypto';
import * as openpgp from 'openpgp';
import { describe, expect, it } from 'vitest';
import { detachSignBinary, verifyDetached } from '#crypto/openpgp.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource, type ByteSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { readRpmLayout } from '#formats/rpm/layout.js';
import { inspectRpm, replaceRpmSignature, rpmInspectionReport, verifyResignedRpm } from '#formats/rpm/resign.js';
import type { InspectedRpm, RpmSignatureVerifier } from '#formats/rpm/resign.types.js';
import { writeSignatureHeader } from '#formats/rpm/signature-header.js';
import { buildCpio, buildRpm, type RpmSpec, rpmPayload, TYPE } from '#test/fixtures/builders/rpm.js';

// Re-signature d'un RPM (docs/03 §3.4, SEC-25). La signature est ici un paquet OpenPGP de forme valide, sans
// valeur : rpm et le vrai signataire sont couverts par test/e2e/publish/resign-rpm.test.ts.

const options = { limits: DEFAULT_LIMITS };

/** Paquet de signature v4, binaire, RSA, SHA-512 : en-tête à longueur sur deux octets puis corps factice. */
function signaturePacket(body = Buffer.from([4, 0, 1, 10, ...Array.from({ length: 300 }, (_, i) => i % 256)])): Buffer {
  return Buffer.concat([Buffer.from([0x89, body.length >> 8, body.length & 0xff]), body]);
}

/** Paquet d'origine portant toutes les signatures qu'un RPM peut avoir (format_v4.md, format_v6.md de rpm). */
const OLD_SIGNATURES = [
  { tag: 267, type: TYPE.BIN, value: Buffer.from('ANCIENNE-DSA') },
  { tag: 268, type: TYPE.BIN, value: Buffer.from('ANCIENNE-RSA') },
  { tag: 274, type: TYPE.STRING_ARRAY, value: ['ANCIENNE-IMA'] },
  { tag: 275, type: TYPE.INT32, value: 113 },
  { tag: 276, type: TYPE.STRING_ARRAY, value: ['ANCIENNE-VERITY'] },
  { tag: 277, type: TYPE.INT32, value: 1 },
  { tag: 278, type: TYPE.STRING_ARRAY, value: ['ANCIENNE-OPENPGP'] },
  { tag: 1002, type: TYPE.BIN, value: Buffer.from('ANCIENNE-PGP') },
  { tag: 1005, type: TYPE.BIN, value: Buffer.from('ANCIENNE-GPG') },
  { tag: 1008, type: TYPE.BIN, value: Buffer.from('ANCIENNE-RESERVE') },
];

async function resign(spec: RpmSpec = { signatureTags: OLD_SIGNATURES }) {
  const original = buildRpm(spec);
  const inspected = await inspectRpm(new BufferSource(original), options);
  const signature = signaturePacket();
  const { head, copyFrom, size } = replaceRpmSignature(inspected, signature);
  const resigned = Buffer.concat([head, original.subarray(copyFrom)]);
  return { original, inspected, signature, resigned, size };
}

type Resigned = Awaited<ReturnType<typeof resign>>;
const acceptAll: RpmSignatureVerifier = async () => true;

const verify = ({ original, resigned, inspected, signature }: Resigned, verifySignature = acceptAll) =>
  verifyResignedRpm(
    { original: new BufferSource(original), resigned: new BufferSource(resigned) },
    { inspected, signature, verifySignature },
    options,
  );

async function codeOf(action: () => unknown): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('re-signature d un RPM', () => {
  it('reprend l en-tête principal et le payload, et retire toutes les anciennes signatures', async () => {
    const { original, resigned, signature, size } = await resign();
    const before = await readRpmLayout(new BufferSource(original), options);
    const after = await readRpmLayout(new BufferSource(resigned), options);
    expect(resigned.length).toBe(size);
    expect(Buffer.from(resigned.subarray(after.headerStart)).equals(original.subarray(before.headerStart))).toBe(true);
    expect(resigned.includes('ANCIENNE')).toBe(false);
    expect(resigned.includes(signature)).toBe(true);
    for (const { tag } of OLD_SIGNATURES) expect([tag, after.signature.has(tag)]).toEqual([tag, tag === 268]);
  });

  it('écrit les empreintes et les tailles attendues par rpm', async () => {
    const { resigned } = await resign();
    const { signature, headerStart, header } = await readRpmLayout(new BufferSource(resigned), options);
    const hash = (algorithm: string, data: Uint8Array) => createHash(algorithm).update(data).digest('hex');
    expect(signature.string(269)).toBe(hash('sha1', header.bytes));
    expect(signature.string(273)).toBe(hash('sha256', header.bytes));
    expect(signature.uint32(1000)).toEqual([resigned.length - headerStart]);
    expect(signature.uint32(1007)).toEqual([rpmPayload().plain.length]);
    expect(resigned.includes(Buffer.from(hash('md5', resigned.subarray(headerStart)), 'hex'))).toBe(true);
  });

  it('aligne l en-tête principal sur 8 octets, par des octets nuls, quelle que soit la longueur de la signature', async () => {
    const original = buildRpm();
    const inspected = await inspectRpm(new BufferSource(original), options);
    const paddings = Array.from({ length: 8 }, (_, extra) => {
      const signature = signaturePacket(Buffer.concat([Buffer.from([4, 0, 1, 10]), Buffer.alloc(300 + extra, 7)]));
      const { head, copyFrom } = replaceRpmSignature(inspected, signature);
      expect([extra, head.length % 8]).toEqual([extra, 0]);
      const written = Buffer.from(head.subarray(96));
      const end = 16 + 16 * written.readUInt32BE(8) + written.readUInt32BE(12);
      expect(written.subarray(end).every((byte) => byte === 0)).toBe(true);
      expect(Buffer.from(original.subarray(copyFrom, copyFrom + 4)).toString('hex')).toBe('8eade801');
      return written.length - end;
    });
    // Sans plusieurs bourrages différents, un alignement dû au hasard passerait.
    expect(new Set(paddings).size).toBeGreaterThan(1);
  });

  it('réécrit le lead, que rien ne signe', async () => {
    const original = buildRpm();
    original.set(Buffer.from('OCTETS-CACHES'), 80);
    original.set(Buffer.from('FAUX-NOM'), 10);
    const inspected = await inspectRpm(new BufferSource(original), options);
    const lead = Buffer.from(replaceRpmSignature(inspected, signaturePacket()).head.subarray(0, 96));
    expect(lead.toString('latin1', 10, 76).replace(/\0+$/, '')).toBe('hello-2.10-3.el9');
    expect(lead.subarray(0, 10).toString('hex')).toBe('edabeedb030000000000');
    expect(lead.subarray(76).toString('hex')).toBe(`00010005${'00'.repeat(16)}`);
  });

  it('le lead ne porte pas l epoch', async () => {
    const inspected = await inspectRpm(new BufferSource(buildRpm({ epoch: 3 })), options);
    expect(inspected.parsed.version).toBe('3:2.10-3.el9');
    const lead = Buffer.from(replaceRpmSignature(inspected, signaturePacket()).head.subarray(0, 96));
    expect(lead.toString('latin1', 10, 76).replace(/\0+$/, '')).toBe('hello-2.10-3.el9');
  });

  it('modifier les métadonnées rendues par l inspection ne change pas le paquet re-signé', async () => {
    const inspected = await inspectRpm(new BufferSource(buildRpm()), options);
    const before = replaceRpmSignature(inspected, signaturePacket());
    const exposed = inspected.parsed as { name: string; version: string; digests: { sha256: string } };
    exposed.name = 'autre';
    exposed.version = '9-9';
    exposed.digests.sha256 = '0'.repeat(64);
    expect(replaceRpmSignature(inspected, signaturePacket())).toEqual(before);
    expect(rpmInspectionReport(inspected).parsed).toMatchObject({ name: 'hello', version: '2.10-3.el9' });
    expect(rpmInspectionReport(inspected).parsed.digests.sha256).not.toBe('0'.repeat(64));
  });

  it('un nom de paquet long est coupé à 65 octets dans le lead, terminé par un octet nul', async () => {
    const inspected = await inspectRpm(new BufferSource(buildRpm({ name: 'x'.repeat(100) })), options);
    const { head } = replaceRpmSignature(inspected, signaturePacket());
    expect(Buffer.from(head.subarray(10, 76)).toString('latin1')).toBe(`${'x'.repeat(65)}\0`);
  });

  it('est déterministe et stable : re-signer le paquet re-signé rend les mêmes octets', async () => {
    const { resigned, signature } = await resign();
    const again = replaceRpmSignature(await inspectRpm(new BufferSource(resigned), options), signature);
    expect(Buffer.concat([again.head, resigned.subarray(again.copyFrom)]).equals(resigned)).toBe(true);
    expect((await rpmFormat.parse(new BufferSource(resigned), options)).name).toBe('hello');
  });

  it('tailles sur 64 bits, toutes les deux, dès que l une dépasse 32 bits', async () => {
    const facts = { headerSha1: 'a'.repeat(40), headerSha256: 'b'.repeat(64), md5: 'c'.repeat(32) };
    const tags = (bytes: Buffer) =>
      Array.from({ length: bytes.readUInt32BE(8) }, (_, index) => bytes.readUInt32BE(16 + 16 * index));
    const small = writeSignatureHeader({ ...facts, size: 10, payloadSize: 20 }, signaturePacket());
    expect(tags(small)).toEqual([62, 268, 269, 273, 1000, 1004, 1007]);
    const large = writeSignatureHeader({ ...facts, size: 10, payloadSize: 2 ** 32 }, signaturePacket());
    expect(tags(large)).toEqual([62, 268, 269, 270, 271, 273, 1004]);
    const offset = 16 + 16 * tags(large).length + large.readUInt32BE(16 + 16 * 4 + 8);
    expect(large.readBigUInt64BE(offset)).toBe(2n ** 32n);
  });
});

describe('inspection exigée avant la signature', () => {
  it('refuse un objet qui ne vient pas d inspectRpm, même copié', async () => {
    const { inspected, signature } = await resign();
    const forged = { ...inspected } as InspectedRpm;
    expect(await codeOf(() => replaceRpmSignature(forged, signature))).toBe('FORMAT_INVALID');
  });

  it.each<[string, RpmSpec]>([
    [
      'empreinte du payload décompressé fausse',
      { tags: [{ tag: 5097, type: TYPE.STRING_ARRAY, value: ['a'.repeat(64)] }] },
    ],
    ['octets après le payload compressé', { compression: 'zstd', payloadTail: Buffer.from('caché') }],
    ['payload compressé deux fois', { payload: rpmPayload().stored }],
  ])('ne rend rien à signer : %s', async (_label, spec) => {
    expect(await codeOf(() => inspectRpm(new BufferSource(buildRpm(spec)), options))).toMatch(
      /^FORMAT_(INVALID|CORRUPT_STREAM)$/,
    );
  });

  it.each<[string, Buffer]>([
    ['vide', Buffer.alloc(0)],
    ['suivie d octets', Buffer.concat([signaturePacket(), Buffer.from('x')])],
    ['deux paquets', Buffer.concat([signaturePacket(), signaturePacket()])],
    ['d un autre type de paquet', Buffer.concat([Buffer.from([0x99]), signaturePacket().subarray(1)])],
    ['v3', signaturePacket(Buffer.from([3, 0, 1, 10, 0, 0]))],
    ['Ed25519, que RSAHEADER n admet pas', signaturePacket(Buffer.from([4, 0, 22, 10, 0, 0]))],
    ['de texte', signaturePacket(Buffer.from([4, 1, 1, 10, 0, 0]))],
    ['SHA-1', signaturePacket(Buffer.from([4, 0, 1, 2, 0, 0]))],
    ['en armure', Buffer.from('-----BEGIN PGP SIGNATURE-----')],
  ])('refuse une signature %s', async (_label, signature) => {
    const inspected = await inspectRpm(new BufferSource(buildRpm()), options);
    expect(await codeOf(() => replaceRpmSignature(inspected, signature))).toBe('FORMAT_INVALID');
  });
});

/** Source dont le contenu passe de `before` à `after` à partir de la lecture numéro `switchAt`. */
function changingSource(before: Uint8Array, after: Uint8Array, switchAt: number) {
  const sources = [new BufferSource(before), new BufferSource(after)] as const;
  let reads = 0;
  const current = () => (reads++ < switchAt ? sources[0] : sources[1]);
  const source: ByteSource = {
    size: before.length,
    read: (offset, length, signal) => current().read(offset, length, signal),
    stream: (offset, length, signal) => current().stream(offset, length, signal),
  };
  return { source, reads: () => reads };
}

describe('source qui change entre deux lectures', () => {
  it('l en-tête rendu est toujours celui du fichier dont les empreintes sont rendues', async () => {
    const first = buildRpm({ compression: 'none', tags: [{ tag: 1004, type: TYPE.I18N, value: ['resume un'] }] });
    const second = buildRpm({
      compression: 'none',
      tags: [{ tag: 1004, type: TYPE.I18N, value: ['resume bis'.slice(1)] }],
    });
    expect(second.length).toBe(first.length);
    const steady = changingSource(first, second, Number.POSITIVE_INFINITY);
    await inspectRpm(steady.source, options);
    for (let switchAt = 0; switchAt <= steady.reads(); switchAt += 1) {
      const { source } = changingSource(first, second, switchAt);
      let inspected: InspectedRpm;
      try {
        inspected = await inspectRpm(source, options);
      } catch (error) {
        expect(error).toMatchObject({ code: 'FORMAT_INVALID' });
        continue;
      }
      const file = [first, second].find(
        (bytes) => createHash('sha256').update(bytes).digest('hex') === inspected.parsed.digests.sha256,
      );
      const header = await readRpmLayout(new BufferSource(file ?? new Uint8Array(0)), options);
      expect([switchAt, Buffer.from(header.header.bytes).equals(inspected.header)]).toEqual([switchAt, true]);
    }
  });

  it('refuse un payload stocké vérifié dans une lecture et un payload décompressé vérifié dans une autre', async () => {
    const pair = ['a', 'b'].map((data) => buildCpio([{ name: './usr/bin/hello', data }]));
    const [stored = new Uint8Array(0), other = new Uint8Array(0)] = pair;
    const tags = [{ tag: 5097, type: TYPE.STRING_ARRAY, value: [createHash('sha256').update(other).digest('hex')] }];
    const before = buildRpm({ compression: 'none', payload: stored, tags });
    const after = Buffer.concat([before.subarray(0, before.length - other.length), other]);
    for (let switchAt = 0; switchAt < 20; switchAt += 1) {
      const { source } = changingSource(before, after, switchAt);
      expect([switchAt, await codeOf(() => inspectRpm(source, options))]).toEqual([switchAt, 'FORMAT_INVALID']);
    }
  });

  it('modifier l en-tête rendu ne change pas le paquet re-signé attendu', async () => {
    const original = buildRpm();
    const inspected = await inspectRpm(new BufferSource(original), options);
    const expected = Buffer.from(replaceRpmSignature(inspected, signaturePacket()).head);
    inspected.header.fill(0);
    expect(Buffer.from(replaceRpmSignature(inspected, signaturePacket()).head).equals(expected)).toBe(true);
    const resigned = Buffer.concat([expected, original.subarray(inspected.parsed.headerRange?.start)]);
    const seen: boolean[] = [];
    await verify(
      { original, resigned, inspected, signature: signaturePacket(), size: resigned.length },
      async (header) => {
        seen.push(header.some((byte) => byte !== 0));
        return true;
      },
    );
    expect(seen).toEqual([true]);
  });

  it('ne rend jamais l empreinte d un artefact dont le début a changé entre deux lectures', async () => {
    const { original, resigned, inspected, signature } = await resign();
    const changed = Buffer.from(resigned);
    changed[90] = (changed[90] ?? 0) ^ 1;
    const proof = { inspected, signature, verifySignature: acceptAll };
    const verifyFrom = (switchAt: number) => {
      const artifact = changingSource(resigned, changed, switchAt);
      const files = { original: new BufferSource(original), resigned: artifact.source };
      return { artifact, digests: verifyResignedRpm(files, proof, options) };
    };
    const steady = verifyFrom(Number.POSITIVE_INFINITY);
    const expected = createHash('sha256').update(resigned).digest('hex');
    expect((await steady.digests).sha256).toBe(expected);
    const outcomes: string[] = [];
    for (let switchAt = 0; switchAt <= steady.artifact.reads(); switchAt += 1) {
      try {
        outcomes.push((await verifyFrom(switchAt).digests).sha256);
      } catch (error) {
        outcomes.push((error as { code?: string }).code ?? String(error));
      }
    }
    expect(outcomes[0]).toBe('FORMAT_INVALID');
    expect(outcomes.filter((outcome) => outcome !== 'FORMAT_INVALID' && outcome !== expected)).toEqual([]);
  });

  it('refuse un en-tête d artefact qui change pour la lecture présentée au vérificateur', async () => {
    const { original, resigned, inspected, signature } = await resign();
    const { headerStart } = await readRpmLayout(new BufferSource(resigned), options);
    const changed = Buffer.from(resigned);
    changed[headerStart + 200] = (changed[headerStart + 200] ?? 0) ^ 1;
    for (let switchAt = 0; switchAt < 3; switchAt += 1) {
      const files = {
        original: new BufferSource(original),
        resigned: changingSource(resigned, changed, switchAt).source,
      };
      const proof = { inspected, signature, verifySignature: acceptAll };
      expect([switchAt, await codeOf(() => verifyResignedRpm(files, proof, options))]).toEqual([
        switchAt,
        'FORMAT_INVALID',
      ]);
    }
  });

  it('refuse un paquet sans PAYLOADDIGEST, dont la signature ne couvrirait pas le payload', async () => {
    const source = new BufferSource(buildRpm({ omit: [5092, 5093] }));
    expect(await codeOf(() => inspectRpm(source, options))).toBe('FORMAT_INVALID');
  });
});

describe('identique hors signature (SEC-25)', () => {
  it('rend les empreintes du paquet re-signé', async () => {
    const result = await resign();
    const expected = (await rpmFormat.parse(new BufferSource(result.resigned), options)).digests;
    expect(await verify(result)).toEqual(expected);
  });

  it('fait vérifier la signature sur l en-tête relu dans le paquet re-signé', async () => {
    const result = await resign();
    const { header } = await readRpmLayout(new BufferSource(result.resigned), options);
    const calls: [string, string][] = [];
    await verify(result, async (content, signature) => {
      calls.push([Buffer.from(content).toString('hex'), Buffer.from(signature).toString('hex')]);
      return true;
    });
    expect(calls).toEqual([[Buffer.from(header.bytes).toString('hex'), result.signature.toString('hex')]]);
  });

  it('refuse une signature que le vérificateur ne reconnaît pas, ou ne sait pas juger', async () => {
    const result = await resign();
    expect(await codeOf(() => verify(result, async () => false))).toBe('FORMAT_INVALID');
    // Un vérificateur mal typé ne vaut pas accord.
    expect(await codeOf(() => verify(result, (async () => undefined) as unknown as RpmSignatureVerifier))).toBe(
      'FORMAT_INVALID',
    );
    const failure = new Error('clé illisible');
    await expect(verify(result, () => Promise.reject(failure))).rejects.toBe(failure);
  });

  it('avec une vraie clé : signature du dépôt acceptée, d une autre clé ou d un autre contenu refusée', async () => {
    // RSA 2048 : plus rapide à générer que la clé de production, même type de signature.
    const newKey = () =>
      openpgp.generateKey({
        type: 'rsa',
        rsaBits: 2048,
        userIDs: [{ name: 'e' }],
        date: new Date(Date.now() - 60_000),
      });
    const [repoKey, otherKey] = [await newKey(), await newKey()];
    const verifySignature: RpmSignatureVerifier = async (header, signature) => {
      const armored = (await openpgp.readSignature({ binarySignature: signature })).armor();
      await verifyDetached(repoKey.publicKey, header, armored, new Date());
      return true;
    };
    const original = buildRpm();
    const inspected = await inspectRpm(new BufferSource(original), options);
    const outcome = async (privateKey: string, content: Uint8Array) => {
      const signature = Buffer.from(await detachSignBinary(privateKey, content, new Date()));
      const { head, copyFrom } = replaceRpmSignature(inspected, signature);
      const resigned = Buffer.concat([head, original.subarray(copyFrom)]);
      return codeOf(() => verify({ original, resigned, inspected, signature, size: resigned.length }, verifySignature));
    };
    expect(await outcome(repoKey.privateKey, inspected.header)).toBe('aucune erreur');
    expect(await outcome(otherKey.privateKey, inspected.header)).toBe('OPENPGP_SIGNATURE_INVALID');
    expect(await outcome(repoKey.privateKey, Buffer.from('autre contenu'))).toBe('OPENPGP_SIGNATURE_INVALID');
  });

  it('refuse tout octet changé, où qu il soit', async () => {
    const result = await resign();
    const layout = await readRpmLayout(new BufferSource(result.resigned), options);
    const positions = [0, 9, 12, 90, 100, 130, 400, layout.headerStart - 1, layout.headerStart, layout.headerEnd - 1];
    for (const position of [...positions, layout.headerEnd, result.resigned.length - 1]) {
      const resigned = Buffer.from(result.resigned);
      resigned[position] = (resigned[position] ?? 0) ^ 1;
      expect([position, await codeOf(() => verify({ ...result, resigned }))]).toEqual([position, 'FORMAT_INVALID']);
    }
  });

  it('refuse un paquet tronqué, allongé, ou signé autrement', async () => {
    const result = await resign();
    const variants = [
      { ...result, resigned: result.resigned.subarray(0, -1) },
      { ...result, resigned: Buffer.concat([result.resigned, Buffer.alloc(1)]) },
      { ...result, signature: signaturePacket(Buffer.from([4, 0, 1, 10, 9, 9])) },
      { ...result, resigned: Buffer.from(result.original) },
    ];
    for (const variant of variants) expect(await codeOf(() => verify(variant))).toBe('FORMAT_INVALID');
  });

  it('refuse un original changé depuis l inspection, même repris à l identique dans le paquet re-signé', async () => {
    const result = await resign();
    const change = (bytes: Uint8Array) => {
      const copy = Buffer.from(bytes);
      copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 1;
      return copy;
    };
    const both = { ...result, original: change(result.original), resigned: change(result.resigned) };
    expect(await codeOf(() => verify(both))).toBe('FORMAT_INVALID');
  });
});
