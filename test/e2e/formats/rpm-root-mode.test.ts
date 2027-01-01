// Effet réel du mode d'un dossier `/` livré par un RPM : rpm ne déclare aucun conflit avec le paquet
// `filesystem` et applique ce mode, ce qui rend l'hôte illisible pour tout compte autre que root. C'est ce
// qui justifie de le relever dans l'inventaire (docs/03 §2.1).

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const PACKAGE = '/build/RPMS/noarch/demo-racine-1-1.noarch.rpm';
const SPEC = `Name: demo-racine
Version: 1
Release: 1
Summary: Racine sans accès
License: MIT
BuildArch: noarch
%description
Démonstration.
%install
mkdir -p %{buildroot}
%files
%dir %attr(0700,root,root) /
`;

describe.each(['ROCKY_9', 'ROCKY_10'])('mode du dossier / livré par un rpm (%s)', (image) => {
  let container: Container | undefined;

  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh('dnf -y -q install rpm-build >/dev/null && mkdir /build && cat > /build/demo.spec', SPEC);
    await container.sh("rpmbuild -bb --quiet --define '_topdir /build' /build/demo.spec >&2");
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await container?.stop();
  });

  it('dnf applique le mode à la racine, et notre inventaire le relève', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    const bytes = await container.read(PACKAGE);
    expect(await container.sh('stat -c %a /')).toBe('555\n');
    await container.sh(`dnf -y -q --nogpgcheck install ${PACKAGE} >&2`);
    expect(await container.sh('stat -c %a /')).toBe('700\n');
    let sensitivePaths: readonly string[] = [];
    for await (const stream of rpmFormat.innerStreams(new BufferSource(bytes), { limits: DEFAULT_LIMITS })) {
      if (stream.inventory !== undefined) sensitivePaths = stream.inventory().sensitivePaths;
    }
    expect(sensitivePaths).toEqual(['/']);
  });
});
