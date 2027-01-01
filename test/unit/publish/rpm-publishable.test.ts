import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { ParsedPackage } from '#domain/package.js';
import { parseRequest } from '#domain/signer-protocol.js';
import { buildRpmGeneration } from '#publish/rpm/generation.js';
import { assertRepodataCovered } from '#publish/rpm/repodata-coverage.js';
import { prepareSignature } from '#signer/checks.js';
import type { KeyRecord } from '#signer/keystore.js';
import { type RpmSpec, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';
import { rpmAtLimits } from '#test/fixtures/rpm-at-limits.js';
import { parseTestRpm, publishableRpm } from '#test/helpers/publishable-rpm.js';

// Tout paquet que parseRpm accepte, et dont le nom est dans les motifs du dépôt, doit pouvoir être publié :
// approuvé sans l'être, il bloquerait toutes les publications de son canal. La chaîne est la vraie, des octets du
// .rpm aux contrôles du signataire et à ceux d'avant bascule ; seule la signature elle-même n'est pas calculée.

const repo = {
  name: 'interne',
  codename: null,
  components: ['main'],
  archs: ['aarch64', 'x86_64'],
  originLabel: 'interne',
  allowedNames: ['*'],
  signingKey: null,
};

const key: KeyRecord = {
  id: 'cle',
  kind: 'openpgp',
  purpose: 'repo',
  fingerprint: 'a'.repeat(40),
  publicKey: '',
  identity: { repoName: repo.name, repoFormat: 'rpm', originLabel: repo.originLabel, allowedNames: ['*'] },
  state: 'active',
  createdAt: 0,
  expiresAt: null,
};

/** Construit la génération et passe ses index par les contrôles ; lève si l'un refuse. Rend le nombre de fichiers. */
async function publish(parsed: ParsedPackage): Promise<number> {
  const { pkg, source, resignedHeader } = publishableRpm('p1', parsed);
  const date = new Date();
  const { files, entries } = await buildRpmGeneration(
    { generation: { repo, channel: 'stable', number: 1 }, packages: [pkg], previousPackages: () => [], date },
    { packageSource: () => source, resignedHeader: async () => resignedHeader },
  );
  for (const arch of repo.archs) {
    const prefix = `${arch}/repodata/`;
    const request = parseRequest({
      op: 'sign',
      keyId: key.id,
      kind: 'rpm-repomd',
      content: Buffer.from(files.get(`${prefix}repomd.xml`) ?? []).toString('utf8'),
      context: { repo: repo.name, channel: 'stable', generation: 1, arch },
    });
    if (request.op !== 'sign') throw new Error('demande inattendue');
    const limits = { maxClockSkewMs: 60_000, maxValidUntilDays: 30 };
    await prepareSignature(request, key, date, limits, { lastSignedCheckpoint: () => null });
    const own = [...files].filter(([path]) => path.startsWith(prefix));
    await assertRepodataCovered(arch, new Map(own.map(([path, data]) => [path.slice(prefix.length), data])));
  }
  return entries.length;
}

/** Nom de fichier de 255 octets, la borne de la réception : `<nom>-1-1.noarch.rpm`. */
const LONGEST_NAME = 'a'.repeat(255 - '-1-1.noarch.rpm'.length);

describe('paquet rpm accepté à la lecture', () => {
  it.each<[string, RpmSpec]>([
    ['nom de fichier de 255 octets', { name: LONGEST_NAME, version: '1', release: '1', arch: 'noarch' }],
    ['plus grand epoch', { epoch: 0xffffffff, arch: 'noarch' }],
    ['epoch nul écrit', { epoch: 0, arch: 'noarch' }],
    ['toutes les limites à la fois', rpmAtLimits()],
  ])('publie le cas limite : %s', { timeout: 60_000 }, async (_label, spec) => {
    expect(await publish(await parseTestRpm(spec))).toBe(2);
  });

  it('est toujours publiable (propriété)', { timeout: 60_000 }, async () => {
    const text = (characters: string, maxLength: number) =>
      fc.string({ unit: fc.constantFrom(...characters), minLength: 1, maxLength });
    const name = fc.oneof(text('abZ019_', 12), text('ab._+-~', 12), fc.constantFrom('NetworkManager', '_x', 'a'));
    const part = fc.oneof(text('019az._+~^', 8), text('01-:/', 4), fc.constantFrom('1.0', '^', '~~', '0'));
    const freeText = fc.oneof(
      fc.string({ unit: 'binary', maxLength: 30 }),
      fc.constantFrom(']]>', '<arch>s390x</arch>', 'a\n<arch>s390x</arch>\nb', '&#0;', '\u2028<arch>', '\ufffe'),
    );
    const tag: fc.Arbitrary<RpmTag> = fc.oneof(
      fc
        .tuple(fc.constantFrom(1004, 1005, 1016), freeText)
        .map(([id, value]) => ({ tag: id, type: TYPE.I18N, value: [value] })),
      fc
        .tuple(fc.constantFrom(1007, 1011, 1014, 1015, 1020), freeText)
        .map(([id, value]) => ({ tag: id, type: TYPE.STRING, value })),
      freeText.map((value) => ({ tag: 1047, type: TYPE.STRING_ARRAY, value: [value, 'b'] })),
      fc.tuple(part, part).map((value) => ({ tag: 1113, type: TYPE.STRING_ARRAY, value })),
      fc.nat(0xffffffff).map((value) => ({ tag: 1006, type: TYPE.INT32, value })),
    );
    const files = fc.array(
      fc.oneof(text('abc._- &<', 8), freeText).map((file) => ({ name: `./usr/share/${file}` })),
      { maxLength: 3 },
    );
    const spec = fc.record(
      {
        name,
        version: part,
        release: part,
        epoch: fc.nat(0xffffffff),
        arch: fc.constantFrom('x86_64', 'noarch'),
        tags: fc.uniqueArray(tag, { maxLength: 3, selector: (entry) => entry.tag }),
        files,
      },
      { requiredKeys: ['name', 'version', 'release', 'arch'] },
    );
    let accepted = 0;
    await fc.assert(
      fc.asyncProperty(spec, async (candidate) => {
        let parsed: ParsedPackage;
        try {
          parsed = await parseTestRpm(candidate);
        } catch {
          return;
        }
        accepted++;
        expect(await publish(parsed)).toBe(parsed.arch === 'noarch' ? 2 : 1);
      }),
      { numRuns: 1000 },
    );
    // Témoin : la propriété ne dirait rien si presque tout était refusé à la lecture.
    expect(accepted).toBeGreaterThan(100);
  });
});
