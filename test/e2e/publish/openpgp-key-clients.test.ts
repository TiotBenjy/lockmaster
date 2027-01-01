// Clé de dépôt de `generateOpenPgpKey` et signatures de sa sous-clé face aux vrais clients (docs/03 §5) :
// rpm 4.16 et 4.19, gpg et dnf (Rocky 9 et 10), apt 2.6 avec gpgv et apt 3.0 avec sqv (Debian 12 et 13).
// Dépôts lus en file:// : seules la clé et les signatures sont en jeu, nginx est couvert par les autres tests.

import * as openpgp from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  clearsign,
  detachSign,
  type GeneratedOpenPgpKey,
  generateOpenPgpKey,
  type OpenPgpKeyType,
  publicKeyBinary,
} from '#crypto/openpgp.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const HOUR_MS = 3_600_000;
const KEY_TYPES: readonly OpenPgpKeyType[] = ['rsa4096', 'ed25519'];
const PACKAGE = 'lockmaster-hello';

const SPEC = `Name: ${PACKAGE}
Version: 1.0
Release: 1
Summary: demo
License: MIT
BuildArch: noarch
%description
demo
%files
`;

const ROCKY_SETUP = `set -e
mkdir -p /work/repo /work/build
cat > /work/demo.spec
rpm --version > /work/rpm-version
dnf -y -q install rpm-build rpm-sign createrepo_c gnupg2 >/dev/null
rpmbuild -bb --quiet --define '_topdir /work/build' /work/demo.spec >/dev/null 2>&1`;

const newKey = (type: OpenPgpKeyType): Promise<GeneratedOpenPgpKey> =>
  generateOpenPgpKey({ name: 'Lockmaster e2e', type, date: new Date(Date.now() - HOUR_MS), validityDays: 7 });

const put = (container: Container, path: string, content: string | Uint8Array) =>
  container.sh(`cat > ${path}`, content);

/** Sorties de la commande puis son code de retour, sur la dernière ligne. */
const run = (container: Container, command: string) => container.sh(`{ ${command}; } 2>&1; echo "code=$?"`);

/** Clé publique dont la signature croisée a été retirée : un tiers peut le faire sans clé privée. */
async function withoutCrossSignature(publicKey: string): Promise<Uint8Array> {
  const key = await openpgp.readKey({ armoredKey: publicKey });
  const binding = key.subkeys[0]?.bindingSignatures[0];
  if (binding === undefined) throw new Error('sous-clé sans signature de liaison');
  binding.unhashedSubpackets = [];
  return key.write();
}

describe.each(['ROCKY_9', 'ROCKY_10'])('clé de dépôt et clients rpm (%s)', (image) => {
  let container: Container;
  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh(ROCKY_SETUP, SPEC);
  }, SETUP_TIMEOUT);
  afterAll(async () => {
    await container?.stop();
  });

  // La correction vise rpm 4.16 : une image passée à une autre version ne la couvrirait plus.
  it('version de rpm attendue', async () => {
    const expected = image === 'ROCKY_9' ? 'RPM version 4.16.' : 'RPM version 4.19.';
    expect(await container.sh('cat /work/rpm-version')).toContain(expected);
  });

  describe.each(KEY_TYPES)('%s', (type) => {
    let key: GeneratedOpenPgpKey;
    beforeAll(async () => {
      key = await newKey(type);
      await container.sh('rm -rf /work/gnupg /work/db /work/repo/* && mkdir -m 700 /work/gnupg && mkdir /work/db');
      await put(container, '/work/key.asc', key.publicKey);
      await put(container, '/work/other.asc', (await newKey(type)).publicKey);
    }, SETUP_TIMEOUT);

    it('rpm --import accepte la clé', async () => {
      const output = await run(container, 'rpm --dbpath /work/db --import /work/key.asc');
      expect(output).toContain('code=0');
      const keyId = key.fingerprint.slice(-8);
      expect(await container.sh('rpm --dbpath /work/db -q gpg-pubkey')).toContain(`gpg-pubkey-${keyId}-`);
    });

    it('gpg importe la clé et vérifie une signature détachée de la sous-clé', async () => {
      const data = 'contenu signé\n';
      await put(container, '/work/data', data);
      await put(container, '/work/data.asc', await detachSign(key.privateKey, Buffer.from(data), new Date()));
      const gpg = 'GNUPGHOME=/work/gnupg gpg --batch --status-fd 1';
      expect(await run(container, `${gpg} --import /work/key.asc`)).toContain('code=0');
      const verified = await run(container, `${gpg} --verify /work/data.asc /work/data`);
      expect(verified).toContain('code=0');
      expect(verified.toLowerCase()).toContain(`${key.fingerprint}\n`);
    });

    it(
      'rpm -K puis dnf install avec gpgcheck=1 et repo_gpgcheck=1 ; repomd.xml signé par une autre clé refusé',
      async () => {
        // rpmsign signe le paquet avec la sous-clé : c'est la signature d'en-tête que gpgcheck vérifie.
        await put(container, '/work/private.asc', key.privateKey);
        const sign = [
          `cp /work/build/RPMS/noarch/${PACKAGE}-*.rpm /work/repo/`,
          'GNUPGHOME=/work/gnupg gpg --batch --quiet --import /work/private.asc',
          `GNUPGHOME=/work/gnupg rpmsign --define '_gpg_name ${key.fingerprint}' --addsign /work/repo/*.rpm`,
          'createrepo_c -q /work/repo',
        ];
        expect(await run(container, sign.join(' && '))).toContain('code=0');
        const checked = await run(container, 'rpmkeys --dbpath /work/db -Kv /work/repo/*.rpm');
        expect(checked).toMatch(/Header V4 \S+ Signature, key ID [0-9a-f]+: OK/);
        expect(checked).toContain('code=0');

        const repomd = await container.read('/work/repo/repodata/repomd.xml');
        await put(
          container,
          '/work/repo/repodata/repomd.xml.asc',
          await detachSign(key.privateKey, repomd, new Date()),
        );
        const dnf = (keyFile: string, root: string, action: string) =>
          run(
            container,
            `dnf -y --setopt=reposdir=/nonexistent --setopt=cachedir=${root}/cache --installroot=${root} ` +
              '--releasever=9 --repofrompath=lkm,file:///work/repo --repo=lkm --setopt=lkm.gpgcheck=1 ' +
              `--setopt=lkm.repo_gpgcheck=1 --setopt=lkm.gpgkey=file://${keyFile} ${action}`,
          );
        const refused = await dnf('/work/other.asc', `/work/root-other-${type}`, 'makecache');
        expect(refused).toMatch(/GPG signature verification error/);
        expect(refused).not.toContain('code=0');
        const root = `/work/root-${type}`;
        const installed = await dnf('/work/key.asc', root, `install ${PACKAGE}`);
        expect(installed).toContain('code=0');
        expect(await container.sh(`rpm --root ${root} -q ${PACKAGE}`)).toContain(`${PACKAGE}-1.0-1`);
      },
      SETUP_TIMEOUT,
    );
  });
});

describe.each(['DEBIAN_12', 'DEBIAN_13'])('clé de dépôt et apt (%s)', (image) => {
  let container: Container;
  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh(
      'rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; mkdir -p /srv/repo; : > /srv/repo/Packages',
    );
    await put(
      container,
      '/etc/apt/sources.list.d/test.sources',
      'Types: deb\nURIs: file:/srv/repo\nSuites: ./\nSigned-By: /usr/share/keyrings/test.gpg\n',
    );
  }, SETUP_TIMEOUT);
  afterAll(async () => {
    await container?.stop();
  });

  it.each(KEY_TYPES)('%s : InRelease accepté, refusé si la signature croisée est retirée', async (type) => {
    const key = await newKey(type);
    const emptySha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const release = `Origin: test\nDate: ${new Date().toUTCString()}\nSHA256:\n ${emptySha256} 0 Packages\n`;
    await put(container, '/srv/repo/InRelease', await clearsign(key.privateKey, release, new Date()));
    const update = () => run(container, 'rm -rf /var/lib/apt/lists/*; apt-get -o APT::Update::Error-Mode=any update');

    await put(container, '/usr/share/keyrings/test.gpg', await withoutCrossSignature(key.publicKey));
    const refused = await update();
    expect(refused).toMatch(/is not signed|signatures? (were|was|couldn't be)/i);
    expect(refused).not.toContain('code=0');
    await put(container, '/usr/share/keyrings/test.gpg', await publicKeyBinary(key.publicKey));
    expect(await update()).toContain('code=0');
  });
});
