import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { serializePackageMetadata } from '#db/repos/package-metadata.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { ParsedPackage } from '#domain/package.js';
import { parseRequest } from '#domain/signer-protocol.js';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApkGeneration } from '#publish/apk/generation.js';
import { prepareSignature } from '#signer/checks.js';
import type { KeyRecord } from '#signer/keystore.js';
import { buildApk } from '#test/fixtures/builders/apk.js';

// Tout paquet que parseApk accepte, et dont les noms sont dans les motifs du dépôt, doit pouvoir être publié :
// approuvé sans l'être, il bloquerait toutes les publications de son canal. La chaîne est la vraie, des octets
// du .apk aux contrôles du signataire ; seule la signature elle-même n'est pas calculée.

const repo = {
  name: 'interne',
  codename: null,
  components: ['main'],
  archs: ['x86_64'],
  originLabel: 'interne',
  allowedNames: ['*'],
  signingKey: null,
};

const key: KeyRecord = {
  id: 'cle',
  kind: 'apk-rsa',
  purpose: 'repo',
  fingerprint: 'a'.repeat(64),
  publicKey: '',
  identity: { repoName: repo.name, repoFormat: 'apk', originLabel: repo.originLabel, allowedNames: ['*'] },
  state: 'active',
  createdAt: 0,
  expiresAt: null,
};

type PkgInfoLine = readonly [string, string];

async function parse(lines: readonly PkgInfoLine[]): Promise<ParsedPackage> {
  return apkFormat.parse(new BufferSource(buildApk({ pkginfo: lines })), { limits: DEFAULT_LIMITS });
}

/** Construit la génération et passe son index par les contrôles du signataire ; lève si l'un refuse. */
async function publish(parsed: ParsedPackage): Promise<number> {
  const { name, version, arch, sourceName = null, size } = parsed;
  const pkg: PublishablePackage = {
    id: 'p1',
    name,
    version,
    arch,
    sourceName,
    size,
    ...parsed.digests,
    metadata: serializePackageMetadata(parsed),
  };
  const generation = { repo, channel: 'stable', number: 1 };
  const { files, entries } = buildApkGeneration({ generation, packages: [pkg] });
  const index = files.get('x86_64/APKINDEX.tar.gz') ?? new Uint8Array();
  const request = parseRequest({
    op: 'sign',
    keyId: key.id,
    kind: 'apk-index',
    content: Buffer.from(index).toString('base64'),
    context: { repo: repo.name, channel: 'stable', generation: 1, arch: 'x86_64' },
  });
  if (request.op !== 'sign') throw new Error('demande inattendue');
  const limits = { maxClockSkewMs: 1000, maxValidUntilDays: 30 };
  await prepareSignature(request, key, new Date(), limits, { lastSignedCheckpoint: () => null });
  return entries.length;
}

const identity = (name: string, version = '1.0-r0'): PkgInfoLine[] => [
  ['pkgname', name],
  ['pkgver', version],
  ['arch', 'x86_64'],
];
/** Version valide de `length` caractères, `length` impair. */
const longVersion = (length: number) => `1${'.1'.repeat((length - 1) / 2)}`;

describe('paquet apk accepté à la lecture', () => {
  it.each<[string, PkgInfoLine[]]>([
    ['nom de 129 caractères', identity('a'.repeat(129))],
    ['provides versionné de 129 caractères', [...identity('acme'), ['provides', `${'a'.repeat(129)}=1`]]],
    ['nom de fichier de 256 octets', identity('acme', longVersion(247))],
  ])('refuse ce que le dépôt ne saurait publier : %s', async (_label, lines) => {
    await expect(parse(lines)).rejects.toMatchObject({ code: 'FORMAT_LIMIT_EXCEEDED' });
  });

  it.each<[string, PkgInfoLine[]]>([
    ['nom de 128 caractères', identity('a'.repeat(128))],
    ['provides versionné de 128 caractères', [...identity('acme'), ['provides', `${'a'.repeat(128)}=1`]]],
    ['provides long à espace de noms', [...identity('acme'), ['provides', `so:${'a'.repeat(200)}=1`]]],
    ['nom de fichier de 255 octets', identity('acm', longVersion(247))],
  ])('publie le cas limite : %s', async (_label, lines) => {
    expect(await publish(await parse(lines))).toBe(1);
  });

  it('est toujours publiable (propriété)', async () => {
    const text = (characters: string) => {
      const length = fc.oneof(fc.integer({ min: 1, max: 12 }), fc.integer({ min: 100, max: 300 }));
      const unit = fc.constantFrom(...characters);
      return length.chain((size) => fc.string({ unit, minLength: size, maxLength: size }));
    };
    const name = fc.oneof(text('abcZ019'), text('ab._+-'), fc.constantFrom('mustard', 'ustar'));
    const version = fc.oneof(
      fc.constantFrom('1.0-r0', '2.3.4_rc1-r12', '1a_p3', '0'),
      fc.integer({ min: 0, max: 90 }).map((count) => `1${'.20'.repeat(count)}-r1`),
    );
    const operator = fc.constantFrom('', '=', '=', '<', '~');
    const relation = fc
      .tuple(fc.constantFrom('', '', 'so:', 'cmd:', '!'), name, operator, version)
      .map(([prefix, target, compare, value]) => {
        if (compare === '') return `${prefix}${target}`;
        return `${prefix}${target}${compare}${value}`;
      });
    const separator = fc.constantFrom(' ', ' ', ' ', '  ', '\u00a0', '\u2003');
    const relations = fc
      .tuple(fc.array(relation, { minLength: 1, maxLength: 3 }), separator)
      .map(([list, blank]) => list.join(blank));
    const freeText = fc.oneof(fc.string({ maxLength: 40 }), fc.string({ unit: 'binary', maxLength: 40 }), name);
    const line: fc.Arbitrary<PkgInfoLine> = fc.oneof(
      fc.tuple(fc.constantFrom('depend', 'provides', 'install_if', 'replaces'), relations),
      fc.tuple(fc.constantFrom('pkgdesc', 'url', 'license', 'maintainer', 'commit'), freeText),
      fc.tuple(fc.constantFrom('size', 'builddate', 'provider_priority'), fc.nat().map(String)),
      fc.tuple(fc.constant('origin'), name),
    );
    const arch = fc.constantFrom('x86_64', 'noarch');
    let accepted = 0;
    await fc.assert(
      fc.asyncProperty(
        name,
        version,
        arch,
        fc.array(line, { maxLength: 3 }),
        async (pkgname, pkgver, pkgarch, rest) => {
          let parsed: ParsedPackage;
          try {
            parsed = await parse([['pkgname', pkgname], ['pkgver', pkgver], ['arch', pkgarch], ...rest]);
          } catch {
            return;
          }
          accepted++;
          expect(await publish(parsed)).toBe(1);
        },
      ),
      { numRuns: 1000 },
    );
    // Témoin : la propriété ne dirait rien si presque tout était refusé à la lecture.
    expect(accepted).toBeGreaterThan(100);
  });
});
