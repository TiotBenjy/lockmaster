import { describe, expect, it } from 'vitest';
import type { PackageFormatName } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { CANARY_SAMPLES } from '#scan/canary/samples.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Échantillons du canari ClamAV (SEC-14) : un paquet de chaque format, construit en mémoire, dont un flux
// interne compressé cache le fichier de test EICAR. Le fichier brut ne le montre pas en clair : seul le flux
// décompressé par le lecteur du format le révèle, comme pour un paquet piégé reçu (SEC-01).

const FORMATS: readonly PackageFormatName[] = ['deb', 'rpm', 'apk'];
const EICAR = Buffer.from(eicar());
const OPTIONS = { limits: DEFAULT_LIMITS };

async function collect(data: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const parts: Buffer[] = [];
  for await (const chunk of data) parts.push(Buffer.from(chunk));
  return Buffer.concat(parts);
}

describe('échantillons du canari ClamAV', () => {
  it('couvre chaque format pris en charge', () => {
    expect(Object.keys(CANARY_SAMPLES).sort()).toEqual(Object.keys(PACKAGE_FORMATS).sort());
  });

  it.each(FORMATS)('%s : le fichier brut ne montre pas le fichier de test en clair', (format) => {
    const sample = CANARY_SAMPLES[format]();
    expect(Buffer.from(sample.bytes).includes(EICAR)).toBe(false);
  });

  it.each([
    ['deb', 'data.tar'],
    ['rpm', 'payload.cpio'],
    ['apk', 'data.tar'],
  ] as const)('%s : le flux interne %s décompressé contient le fichier de test', async (format, trapped) => {
    const sample = CANARY_SAMPLES[format]();
    expect(sample.trappedStream).toBe(trapped);
    const contents = new Map<string, Buffer>();
    for await (const stream of PACKAGE_FORMATS[format].innerStreams(new BufferSource(sample.bytes), OPTIONS)) {
      contents.set(stream.name, await collect(stream.data));
    }
    expect(contents.get(trapped)?.includes(EICAR)).toBe(true);
    for (const [name, content] of contents) {
      if (name !== trapped) expect(content.includes(EICAR)).toBe(false);
    }
  });

  it.each(FORMATS)('%s : le paquet est valide pour le lecteur du format', async (format) => {
    const sample = CANARY_SAMPLES[format]();
    const parsed = await PACKAGE_FORMATS[format].parse(new BufferSource(sample.bytes), OPTIONS);
    expect(parsed).toMatchObject({ format, name: 'lockmaster-canary' });
  });

  it('construit un nouvel échantillon à chaque appel, sans rien partager', () => {
    const first = CANARY_SAMPLES.deb();
    const second = CANARY_SAMPLES.deb();
    expect(first.bytes).not.toBe(second.bytes);
    expect(Buffer.from(first.bytes).equals(Buffer.from(second.bytes))).toBe(true);
  });
});
