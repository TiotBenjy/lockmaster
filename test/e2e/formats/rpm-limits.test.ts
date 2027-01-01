// Index d'un dépôt qui contient un paquet à toutes les limites acceptées, lu par dnf : un seul paquet
// accepté par le parseur ne doit jamais rendre le dépôt inutilisable (« Huge input lookup » de libxml2).
// Un vrai paquet du même dépôt doit rester visible et installable.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { rpmAtLimits } from '#test/fixtures/rpm-at-limits.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';
import { WRITE_REPOMD } from '../support/repomd.js';

const SETUP_TIMEOUT = 540_000;
/** Petit paquet officiel, présent dans Rocky 9 et 10 et absent de l'image. */
const WITNESS = 'mailcap';
const DNF = "dnf -q --disablerepo='*' --repofrompath=essai,file:///ours --enablerepo=essai";

async function entryFor(bytes: Uint8Array, href: string): Promise<RpmRepodataEntry> {
  const { index, files, control, digests, size } = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
  if (files === undefined) throw new Error('liste des fichiers absente');
  return { index, files, control, digests, size, href };
}

describe.each(['ROCKY_9', 'ROCKY_10'])('index avec un paquet aux limites, lu par dnf (%s)', (image) => {
  let container: Container | undefined;

  beforeAll(async () => {
    const box = await startContainer(pinnedImage(image));
    container = box;
    await box.sh(`set -e
dnf -y -q install dnf-plugins-core >/dev/null
mkdir -p /ours/repodata
! rpm -q ${WITNESS} >/dev/null
dnf -q download --arch noarch --destdir /ours ${WITNESS} >/dev/null
mv /ours/${WITNESS}-*.rpm /ours/${WITNESS}.rpm`);
    const entries = [
      await entryFor(buildRpm(rpmAtLimits('&')), 'limites.rpm'),
      await entryFor(await box.read(`/ours/${WITNESS}.rpm`), `${WITNESS}.rpm`),
    ];
    const documents = { primary: rpmPrimaryXml, filelists: rpmFilelistsXml, other: rpmOtherXml };
    for (const [name, generate] of Object.entries(documents)) {
      await box.sh(`cat > /ours/repodata/${name}.xml`, [...generate(entries)].join(''));
    }
    await box.sh('cat > /tmp/repomd.py', WRITE_REPOMD);
    await box.sh('python3 -I /tmp/repomd.py');
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await container?.stop();
  });

  it('dnf lit les deux paquets, leurs fichiers et leurs changelogs', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    const names = (await container.sh(`${DNF} repoquery --qf '%{name}\\n'`)).trim().split('\n').filter(Boolean);
    expect(names.map((name) => name.replace(/^l{200,}$/, 'limites')).sort()).toEqual(['limites', WITNESS]);
    expect(await container.sh(`${DNF} repoquery --list ${WITNESS}`)).toContain('/etc/mailcap');
    expect((await container.sh(`${DNF} repoquery --list 'lll*' | wc -l`)).trim()).toBe('500000');
    expect(await container.sh(`${DNF} repoquery --changelogs ${WITNESS}`)).toContain('- ');
  });

  it('dnf installe le paquet témoin', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    await container.sh(`${DNF} -y --nogpgcheck install ${WITNESS} >&2`);
    expect(await container.sh(`rpm -q --qf '%{NAME}' ${WITNESS}`)).toBe(WITNESS);
  });
});
