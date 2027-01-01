// Paquets RPM installables, construits par le rpmbuild de Rocky 9 (celui de Rocky 10 lit aussi leur format).

import { pinnedImage, startContainer } from './containers.js';
import type { BuiltRpmSpec } from './rpm-build.types.js';

/** Contenu installé : `/usr/share/<nom>/version`. */
const specFile = ({ name, version, release, epoch, noarch }: BuiltRpmSpec) => `Name: ${name}
Version: ${version}
Release: ${release}
${epoch === undefined ? '' : `Epoch: ${epoch}`}
Summary: paquet de test
License: MIT
${noarch === true ? 'BuildArch: noarch' : ''}
%global debug_package %{nil}
%description
paquet de test
%install
mkdir -p %{buildroot}/usr/share/${name}
echo '${version}-${release}' > %{buildroot}/usr/share/${name}/version
%files
/usr/share/${name}
`;

/** Un .rpm non signé par description, dans le même ordre. */
export async function buildInstallableRpms(specs: readonly BuiltRpmSpec[]): Promise<Uint8Array[]> {
  const container = await startContainer(pinnedImage('ROCKY_9'));
  try {
    await container.sh('dnf -y -q install rpm-build >/dev/null 2>&1');
    const built: Uint8Array[] = [];
    for (const [index, spec] of specs.entries()) {
      const top = `/work/${index}`;
      await container.sh(`mkdir -p ${top} && cat > ${top}/demo.spec`, specFile(spec));
      await container.sh(`rpmbuild -bb --quiet --define '_topdir ${top}' ${top}/demo.spec >${top}/log 2>&1`);
      await container.sh(`mv ${top}/RPMS/*/*.rpm ${top}/paquet.rpm`);
      built.push(await container.read(`${top}/paquet.rpm`));
    }
    return built;
  } finally {
    await container.stop();
  }
}
