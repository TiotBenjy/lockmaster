import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { rpmIndexBytes } from '#formats/rpm/index-bytes.js';
import { rpmFilelistsXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';

// Octets qu'un paquet ajoute à primary.xml et filelists.xml, que dnf charge à chaque index nouveau (docs/03 §3.3).

async function entryOf(name: string) {
  const {
    control,
    index,
    files = [],
    digests,
    size,
  } = await parseRpm(new BufferSource(buildRpm({ name })), {
    limits: DEFAULT_LIMITS,
  });
  if (index?.format !== 'rpm') throw new Error('index rpm attendu');
  return { control, index, files, digests, size, href: `Packages/${name}.rpm` };
}

const bytesOf = (chunks: Iterable<string>) => Buffer.byteLength([...chunks].join(''));

describe('taille d un paquet dans l index rpm', () => {
  it('additionnée, donne la taille des deux documents à leur enveloppe près', async () => {
    const entries = [await entryOf('acme-app'), await entryOf('acme-outil')];
    const documents = bytesOf(rpmPrimaryXml(entries)) + bytesOf(rpmFilelistsXml(entries));
    const envelope = bytesOf(rpmPrimaryXml([])) + bytesOf(rpmFilelistsXml([]));
    let total = 0;
    for (const entry of entries) total += await rpmIndexBytes(entry);
    expect(total).toBe(documents - envelope);
    expect(total).toBeGreaterThan(1000);
  });

  it('compte des octets, pas des caractères', async () => {
    const entry = await entryOf('acme-app');
    const ascii = await rpmIndexBytes({ ...entry, control: { ...entry.control, Summary: 'e'.repeat(100) } });
    const accented = await rpmIndexBytes({ ...entry, control: { ...entry.control, Summary: '\u00e9'.repeat(100) } });
    expect(accented - ascii).toBe(100);
  });

  it('s interrompt à l annulation', async () => {
    const entry = await entryOf('acme-app');
    await expect(rpmIndexBytes(entry, AbortSignal.abort())).rejects.toThrow();
  });
});
