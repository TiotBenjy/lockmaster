// Mode `resign` (docs/03 §3.4) face à rpm et dnf de Rocky 9 et Rocky 10 : paquets de rpmbuild dans chaque
// compression et vrais paquets de la distribution, re-signés par le signataire de test avec une clé RSA 4096 de
// production. Dépôt lu en file://, métadonnées de createrepo_c signées par `rpm-repomd`.

import * as openpgp from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyDetached } from '#crypto/openpgp.js';
import type { PublicSigningKey } from '#domain/signer-protocol.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { readRpmLayout } from '#formats/rpm/layout.js';
import { readRepomd, writeRepomd } from '#formats/rpm/repomd.js';
import { inspectRpm, replaceRpmSignature, verifyResignedRpm } from '#formats/rpm/resign.js';
import type { RpmSignatureVerifier } from '#formats/rpm/resign.types.js';
import { productionGenerators } from '#signer/operations.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const options = { limits: DEFAULT_LIMITS };
const PAYLOADS = { gzip: 'w9.gzdio', xz: 'w6.xzdio', zstd: 'w19.zstdio', bzip2: 'w9.bzdio', none: 'w0.ufdio' };
const BUILT = Object.keys(PAYLOADS).map((name) => `acme-${name}`);
/** tzdata : sans dépendance, installable seul ; iputils : signatures IMA de fichiers sur Rocky 10. */
const REAL = ['tzdata', 'iputils', 'setup'];

const spec = (name: string) => `Name: ${name}
Version: 2.0
Release: 3
Epoch: 1
Summary: demo
License: MIT
BuildArch: noarch
%description
demo
%install
mkdir -p %{buildroot}/opt
echo ${name} > %{buildroot}/opt/${name}
%files
/opt/${name}
`;

const BUILD = Object.entries(PAYLOADS).map(
  ([name, payload]) => `cat > /work/demo.spec <<'SPEC'
${spec(`acme-${name}`)}SPEC
rpmbuild -bb --quiet --define '_topdir /work/build' --define '_binary_payload ${payload}' /work/demo.spec >/dev/null 2>&1
cp /work/build/RPMS/noarch/acme-${name}-*.rpm /work/original/acme-${name}.rpm`,
);

const SETUP = `set -e
mkdir -p /work/original /work/repo /work/build /work/download /work/db /work/empty-db
dnf -y -q install rpm-build createrepo_c dnf-plugins-core >/dev/null
${BUILD.join('\n')}
dnf -q download --destdir /work/download --arch x86_64,noarch ${REAL.join(' ')} >/dev/null
for name in ${REAL.join(' ')}; do cp /work/download/$name-[0-9]*.rpm /work/original/$name.rpm; done`;

const put = (container: Container, path: string, bytes: string | Uint8Array) => container.sh(`cat > ${path}`, bytes);
/** Sorties de la commande puis son code de retour, sur la dernière ligne. */
const run = (container: Container, command: string) => container.sh(`{ ${command}; } 2>&1; echo "code=$?"`);
const query = (container: Container, file: string, format: string) =>
  container.sh(`rpm -qp --nosignature --qf '${format}' ${file} 2>/dev/null`);

describe.each(['ROCKY_9', 'ROCKY_10'])('RPM re-signés (%s)', (image) => {
  let container: Container;
  let signer: TestSigner;
  let key: PublicSigningKey;

  const verifySignature: RpmSignatureVerifier = async (header, signature) => {
    const armored = (await openpgp.readSignature({ binarySignature: signature })).armor();
    await verifyDetached(key.publicKey, header, armored, new Date());
    return true;
  };

  /** Suit l'ordre de production : inspection, signature, écriture, vérification. */
  async function resign(name: string): Promise<Uint8Array> {
    const bytes = await container.read(`/work/original/${name}.rpm`);
    const original = new BufferSource(bytes);
    const inspected = await inspectRpm(original, options);
    const signature = await signer.client.signRpmHeader(key.id, inspected.header, { repo: 'rocky' });
    const { head, copyFrom } = replaceRpmSignature(inspected, signature);
    const resigned = Buffer.concat([head, bytes.subarray(copyFrom)]);
    const files = { original, resigned: new BufferSource(resigned) };
    await verifyResignedRpm(files, { inspected, signature, verifySignature }, options);
    return resigned;
  }

  /** Métadonnées de createrepo_c pour un dossier, repomd.xml signé par le signataire. */
  async function publish(directory: string): Promise<void> {
    await container.sh(`createrepo_c -q --no-database --general-compress-type=gz ${directory}`);
    const repomd = `${directory}/repodata/repomd.xml`;
    const text = Buffer.from(await container.read(repomd)).toString('utf8');
    const content = writeRepomd(readRepomd(text));
    expect(content).toBe(text);
    const context = { repo: 'rocky', channel: 'stable', generation: 1, arch: 'x86_64' };
    await put(container, `${repomd}.asc`, await signer.client.signRpmRepomd(key.id, content, context));
  }

  const dnfInstall = (directory: string, root: string, packages: readonly string[]) =>
    run(
      container,
      `dnf -y --setopt=reposdir=/nonexistent --setopt=cachedir=${root}/cache --installroot=${root} --releasever=9 ` +
        `--repofrompath=lkm,file://${directory} --repo=lkm --setopt=lkm.gpgcheck=1 --setopt=lkm.repo_gpgcheck=1 ` +
        `--setopt=lkm.gpgkey=file:///work/key.asc install ${packages.join(' ')}`,
    );

  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh(SETUP);
    signer = await startTestSigner({ now: () => new Date() }, productionGenerators);
    const identity = {
      repoName: 'rocky',
      repoFormat: 'rpm' as const,
      originLabel: 'lockmaster-rocky',
      allowedNames: ['*'],
    };
    key = (await signer.client.generateKey({ purpose: 'repo', kind: 'openpgp', identity })).key;
    await put(container, '/work/key.asc', key.publicKey);
    await container.sh('rpmkeys --dbpath /work/db --import /work/key.asc');
    for (const name of [...BUILT, ...REAL]) await put(container, `/work/repo/${name}.rpm`, await resign(name));
  }, SETUP_TIMEOUT);
  afterAll(async () => {
    await signer?.stop();
    await container?.stop();
  });

  it.each([...BUILT, ...REAL])('%s : accepté par rpmkeys -K, refusé sans la clé ou payload altéré', async (name) => {
    const file = `/work/repo/${name}.rpm`;
    const accepted = await run(container, `rpmkeys --dbpath /work/db -Kv ${file}`);
    expect(accepted).toMatch(/Header V4 RSA\/SHA\d+ Signature, key ID [0-9a-f]+: OK/);
    expect(accepted).not.toMatch(/BAD|NOKEY|NOTFOUND/);
    expect(accepted).toContain('code=0');

    const unknownKey = await run(container, `rpmkeys --dbpath /work/empty-db -Kv ${file}`);
    expect(unknownKey).toContain('NOKEY');
    expect(unknownKey).not.toContain('code=0');

    const altered = Buffer.from(await container.read(file));
    altered[altered.length - 1] = (altered[altered.length - 1] ?? 0) ^ 1;
    await put(container, '/work/altered.rpm', altered);
    const refused = await run(container, 'rpmkeys --dbpath /work/db -Kv /work/altered.rpm');
    expect(refused).toMatch(/Payload SHA256( ALT)? digest: BAD/);
    expect(refused).toMatch(/Header V4 RSA\/SHA\d+ Signature, key ID [0-9a-f]+: OK/);
    expect(refused).not.toContain('code=0');
  });

  it('mêmes empreintes et tailles que l en-tête de signature d origine, écrit par rpm', async () => {
    const facts = '%{SIGSIZE} %{SIGMD5} %{SHA1HEADER} %{SHA256HEADER} %{ARCHIVESIZE} %{NEVRA}';
    for (const name of [...BUILT, ...REAL]) {
      const original = await query(container, `/work/original/${name}.rpm`, facts);
      expect(original).not.toContain('(none)');
      expect([name, await query(container, `/work/repo/${name}.rpm`, facts)]).toEqual([name, original]);
    }
  });

  it('vrais paquets : il ne reste ni la signature de la distribution, ni une signature de fichier', async () => {
    const signatures = '%{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}|%{SIGPGP:pgpsig}|%{SIGGPG:pgpsig}|%{FILESIGNATURES}';
    for (const name of REAL) {
      const [before = ''] = (await query(container, `/work/original/${name}.rpm`, signatures)).split('|');
      const [ours = '', ...others] = (await query(container, `/work/repo/${name}.rpm`, signatures)).split('|');
      expect(before).toMatch(/Key ID [0-9a-f]+$/);
      expect(ours).toMatch(/^RSA\/SHA\d+, .*Key ID [0-9a-f]+$/);
      expect(ours.slice(-16)).not.toBe(before.slice(-16));
      expect([name, ...others]).toEqual([name, '(none)', '(none)', '(none)', '(none)']);
    }
    const iputils = new BufferSource(await container.read('/work/original/iputils.rpm'));
    const { signature } = await readRpmLayout(iputils, options);
    // Le cas des signatures IMA (tag 274) n'est couvert que si un vrai paquet en porte.
    expect(signature.has(274)).toBe(image === 'ROCKY_10');
  });

  it(
    'dnf install avec gpgcheck=1 et repo_gpgcheck=1 ; paquet non signé ou altéré refusé',
    async () => {
      await publish('/work/repo');
      const installed = await dnfInstall('/work/repo', '/work/root', [...BUILT, 'tzdata']);
      expect(installed).toContain('code=0');
      for (const name of BUILT) expect(await container.sh(`cat /work/root/opt/${name}`)).toBe(`${name}\n`);
      expect(await container.sh('rpm --root /work/root -V tzdata acme-zstd; echo "code=$?"')).toContain('code=0');

      await container.sh('mkdir -p /work/unsigned /work/broken && cp /work/original/acme-zstd.rpm /work/unsigned/');
      await publish('/work/unsigned');
      const unsigned = await dnfInstall('/work/unsigned', '/work/root-unsigned', ['acme-zstd']);
      expect(unsigned).toMatch(/is not signed/);
      expect(unsigned).not.toContain('code=0');

      // Dépôt dont les métadonnées décrivent le paquet altéré : seules les empreintes signées l'arrêtent.
      const broken = Buffer.from(await container.read('/work/repo/acme-none.rpm'));
      broken.write('acme-nonX', broken.lastIndexOf('acme-none\n'), 'latin1');
      await put(container, '/work/broken/acme-none.rpm', broken);
      await publish('/work/broken');
      const altered = await dnfInstall('/work/broken', '/work/root-broken', ['acme-none']);
      expect(altered).not.toContain('code=0');
      expect(await run(container, 'ls /work/root-broken/opt/acme-none')).not.toContain('code=0');
    },
    SETUP_TIMEOUT,
  );
});
