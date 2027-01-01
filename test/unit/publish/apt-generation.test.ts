import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import { parseRelease } from '#formats/deb/release.js';
import { aptPackagePath, buildAptGeneration } from '#publish/apt/generation.js';
import { manifestOf } from '#publish/manifest.js';
import type { AptGenerationInput } from '#publish/types.js';

// Contenu d'une génération APT (docs/03 §2.2 à §2.4) : index par composant et architecture, paquets
// `all` dans chaque architecture, Release qui liste Packages et Packages.gz, by-hash SHA512 des index
// courants et précédents, octets déterministes.

const DATE = new Date('2026-12-27T10:00:00Z');
const decoder = new TextDecoder();
const sha512 = (data: Uint8Array) => createHash('sha512').update(data).digest('hex');

function pkg(name: string, arch: string, version = '1.0-1'): PublishablePackage {
  const control = {
    Package: name,
    Version: version,
    Architecture: arch,
    Maintainer: 'Acme <ops@acme.example>',
    Description: `paquet ${name}`,
  };
  const digest = createHash('sha256').update(`${name}_${version}_${arch}`).digest('hex');
  return {
    id: `id-${name}-${arch}`,
    name,
    version,
    arch,
    sourceName: null,
    metadata: JSON.stringify(control),
    sha256: digest,
    sha512: 'e'.repeat(128),
    sha1: 'b'.repeat(40),
    md5: 'a'.repeat(32),
    size: 100,
  };
}

function input(patch: Partial<AptGenerationInput> = {}): AptGenerationInput {
  return {
    repo: {
      name: 'interne',
      codename: null,
      components: ['main'],
      archs: ['amd64', 'arm64'],
      originLabel: 'lockmaster-interne',
      allowedNames: ['*'],
    },
    suite: 'stable',
    packages: [pkg('outil', 'amd64'), pkg('doc', 'all')],
    previous: [],
    date: DATE,
    validUntil: new Date(DATE.getTime() + 7 * 86_400_000),
    ...patch,
  };
}

function text(files: Map<string, Uint8Array>, path: string): string {
  const data = files.get(path);
  if (data === undefined) throw new Error(`fichier absent : ${path}`);
  return decoder.decode(data);
}

describe('buildAptGeneration', () => {
  it('écrit Packages et Packages.gz par architecture, avec les paquets all dans chacune', () => {
    const { files } = buildAptGeneration(input());
    const amd64 = text(files, 'main/binary-amd64/Packages');
    const arm64 = text(files, 'main/binary-arm64/Packages');
    expect(amd64).toContain('Package: outil');
    expect(amd64).toContain('Package: doc');
    expect(arm64).not.toContain('Package: outil');
    expect(arm64).toContain('Package: doc');
    expect(amd64).toContain('Filename: pool/main/o/outil/outil_1.0-1_amd64.deb');
    const gz = files.get('main/binary-amd64/Packages.gz');
    expect(gz && decoder.decode(gunzipSync(gz))).toBe(amd64);
  });

  it('liste dans Release les deux formes de chaque index, sans all dans Architectures', () => {
    const { release } = buildAptGeneration(input());
    const parsed = parseRelease(release);
    expect(release).toContain('Architectures: amd64 arm64\n');
    expect(parsed.origin).toBe('lockmaster-interne');
    expect(parsed.label).toBe('lockmaster-interne stable');
    const listed = parsed.checksums.SHA256.map((entry) => entry.path).sort();
    expect(listed).toEqual([
      'main/binary-amd64/Packages',
      'main/binary-amd64/Packages.gz',
      'main/binary-arm64/Packages',
      'main/binary-arm64/Packages.gz',
    ]);
  });

  it('contient le Release et les by-hash SHA512 des index courants et des générations précédentes', () => {
    const previous = buildAptGeneration(input({ packages: [pkg('ancien', 'amd64')] }));
    const { files } = buildAptGeneration(input({ previous: [[pkg('ancien', 'amd64')]] }));
    expect(text(files, 'Release')).toContain('Acquire-By-Hash: yes');
    for (const path of ['main/binary-amd64/Packages', 'main/binary-amd64/Packages.gz']) {
      const current = files.get(path);
      const old = previous.files.get(path);
      if (current === undefined || old === undefined) throw new Error('index absent');
      expect(files.get(`main/binary-amd64/by-hash/SHA512/${sha512(current)}`)).toEqual(current);
      expect(files.get(`main/binary-amd64/by-hash/SHA512/${sha512(old)}`)).toEqual(old);
    }
  });

  it('rend les fichiers de paquets triés par chemin publié', () => {
    const { entries } = buildAptGeneration(input());
    expect(entries.map((entry) => entry.path)).toEqual([
      'apt/interne/pool/main/d/doc/doc_1.0-1_all.deb',
      'apt/interne/pool/main/o/outil/outil_1.0-1_amd64.deb',
    ]);
    expect(aptPackagePath(input().repo, pkg('outil', 'amd64'))).toBe(entries[1]?.path);
  });

  it("est déterministe et ne dépend pas de l'ordre des paquets", () => {
    const first = buildAptGeneration(input());
    const second = buildAptGeneration(input({ packages: [pkg('doc', 'all'), pkg('outil', 'amd64')] }));
    expect([...second.files.keys()].sort()).toEqual([...first.files.keys()].sort());
    for (const [path, data] of first.files) expect(second.files.get(path)).toEqual(data);
    expect(second.manifestSha256).toBe(first.manifestSha256);
    expect(manifestOf([])).not.toBe(first.manifestSha256);
  });

  it('écrit des index vides pour un canal sans paquet et pour un composant sans paquet', () => {
    const { files } = buildAptGeneration(
      input({ packages: [], repo: { ...input().repo, components: ['main', 'extra'] } }),
    );
    expect(text(files, 'main/binary-amd64/Packages')).toBe('');
    expect(text(files, 'extra/binary-arm64/Packages')).toBe('');
  });

  it('refuse des métadonnées illisibles', () => {
    const broken = { ...pkg('outil', 'amd64'), metadata: '["pas un objet"]' };
    expect(() => buildAptGeneration(input({ packages: [broken] }))).toThrow(
      expect.objectContaining({ code: 'PUBLISH_METADATA_INVALID' }),
    );
  });
});
