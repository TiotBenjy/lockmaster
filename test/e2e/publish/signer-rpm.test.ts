// Signatures RPM du signataire (ADR-0009, docs/03 §3.3 et §3.4) face aux outils de Rocky 9 et Rocky 10 :
// repomd.xml écrit par createrepo_c, en-tête d'un paquet de rpmbuild, clé RSA 4096 de production, gpg du
// conteneur. rpmsign sert de référence pour les octets couverts par RSAHEADER. La réécriture du RPM avec
// notre signature, `rpmkeys --import` et `rpm -K` ne sont pas testés ici : rpm 4.16 (Rocky 9) refuse encore
// d'importer la clé publique du dépôt (ADR-0009, précision du 2027-01-01).

import { createHash } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PublicSigningKey } from '#domain/signer-protocol.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { readRpmLayout } from '#formats/rpm/layout.js';
import { readRepomd, writeRepomd } from '#formats/rpm/repomd.js';
import { productionGenerators } from '#signer/operations.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const MAGIC_BYTES = 8;
const PACKAGE = '/work/repo/acme-agent.rpm';
const REFERENCE = '/work/reference.rpm';

const SPEC = `Name: acme-agent
Version: 2.0
Release: 3
Epoch: 1
Summary: demo
License: MIT
BuildArch: noarch
Provides: agent = 2.0
%description
demo
%files
`;

// La clé `reference` ne sert qu'à rpmsign : elle montre ce que rpm signe lui-même.
const SETUP = `set -e
dnf -y -q install rpm-build rpm-sign createrepo_c gnupg2 >/dev/null
mkdir -p /work/repo /work/build
cat > /work/demo.spec <<'SPEC'
${SPEC}SPEC
rpmbuild -bb --quiet --define '_topdir /work/build' /work/demo.spec >/dev/null 2>&1
cp /work/build/RPMS/noarch/acme-agent-*.rpm ${PACKAGE}
createrepo_c -q --no-database --general-compress-type=gz /work/repo
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key reference rsa4096 sign never
cp ${PACKAGE} ${REFERENCE}
rpmsign --define '_gpg_name reference' --addsign ${REFERENCE} >/dev/null`;

/** Dépose des octets dans le conteneur. */
const put = (container: Container, path: string, bytes: string | Uint8Array) => container.sh(`cat > ${path}`, bytes);

/** Vérification par gpg : code de sortie et lignes d'état (`--status-fd`), sans la traduction des messages. */
async function gpgVerify(container: Container, signature: string, data: string): Promise<string> {
  return container.sh(`gpg --batch --status-fd 1 --verify ${signature} ${data} 2>/dev/null; echo "code=$?"`);
}

/** Octets de l'en-tête principal selon createrepo_c (`rpm:header-range`), découpés dans le conteneur. */
async function headerFromTools(container: Container): Promise<Uint8Array> {
  const primary = await container.sh('zcat /work/repo/repodata/*-primary.xml.gz');
  const range = /<rpm:header-range start="(\d+)" end="(\d+)"\/>/.exec(primary);
  if (range === null) throw new Error('rpm:header-range absent de primary.xml');
  const [start, end] = [Number(range[1]), Number(range[2])];
  await container.sh(`tail -c +${start + 1} ${PACKAGE} | head -c ${end - start} > /work/header.bin`);
  return container.read('/work/header.bin');
}

describe.each(['ROCKY_9', 'ROCKY_10'])('signatures RPM du signataire (%s)', (image) => {
  let container: Container;
  let signer: TestSigner;
  let key: PublicSigningKey;

  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh(SETUP);
    signer = await startTestSigner({ now: () => new Date() }, productionGenerators);
    const identity = {
      repoName: 'rocky',
      repoFormat: 'rpm' as const,
      originLabel: 'lockmaster-rocky',
      allowedNames: ['acme-*'],
    };
    key = (await signer.client.generateKey({ purpose: 'repo', kind: 'openpgp', identity })).key;
    await put(container, '/work/key.asc', key.publicKey);
    await container.sh('gpg --batch --quiet --import /work/key.asc');
  }, SETUP_TIMEOUT);
  afterAll(async () => {
    await signer?.stop();
    await container?.stop();
  });

  it('la forme canonique de repomd.xml est celle de createrepo_c, à l octet près', async () => {
    const text = Buffer.from(await container.read('/work/repo/repodata/repomd.xml')).toString('utf8');
    expect(writeRepomd(readRepomd(text))).toBe(text);
  });

  it('repomd.xml.asc est valide pour gpg avec la clé du dépôt, et refusé si un octet change', async () => {
    const original = readRepomd(Buffer.from(await container.read('/work/repo/repodata/repomd.xml')).toString('utf8'));
    const content = writeRepomd({ ...original, revision: Math.floor(Date.now() / 1000) });
    const context = { repo: 'rocky', channel: 'stable', generation: 1, arch: 'x86_64' };
    const signature = await signer.client.signRpmRepomd(key.id, content, context);
    await put(container, '/work/repomd.xml', content);
    await put(container, '/work/repomd.xml.asc', signature);
    const valid = await gpgVerify(container, '/work/repomd.xml.asc', '/work/repomd.xml');
    expect(valid).toContain('code=0');
    expect(valid.toLowerCase()).toContain(`${key.fingerprint}\n`);
    await put(container, '/work/changed.xml', content.replace('<size>', '<size>1'));
    const changed = await gpgVerify(container, '/work/repomd.xml.asc', '/work/changed.xml');
    expect(changed).toContain('BADSIG');
    expect(changed).not.toContain('code=0');
  });

  it('référence : la signature RSAHEADER de rpmsign couvre l en-tête principal, magie comprise', async () => {
    const header = await headerFromTools(container);
    const layout = await readRpmLayout(new BufferSource(await container.read(PACKAGE)), { limits: DEFAULT_LIMITS });
    expect(Buffer.from(layout.header.bytes).equals(header)).toBe(true);
    await container.sh(
      `rpm -qp --nosignature --qf '%{RSAHEADER:base64}' ${REFERENCE} | base64 -d > /work/reference.sig`,
    );
    await put(container, '/work/header-without-magic.bin', header.subarray(MAGIC_BYTES));
    expect(await gpgVerify(container, '/work/reference.sig', '/work/header.bin')).toContain('code=0');
    expect(await gpgVerify(container, '/work/reference.sig', '/work/header-without-magic.bin')).toContain('BADSIG');
  });

  it('notre signature d en-tête couvre les mêmes octets, en SHA-256 ou plus', async () => {
    const header = await headerFromTools(container);
    const signature = await signer.client.signRpmHeader(key.id, header, { repo: 'rocky' });
    await put(container, '/work/ours.sig', signature);
    const verified = await gpgVerify(container, '/work/ours.sig', '/work/header.bin');
    expect(verified).toContain('code=0');
    expect(verified.toLowerCase()).toContain(`${key.fingerprint}\n`);
    await put(container, '/work/header-without-magic.bin', header.subarray(MAGIC_BYTES));
    expect(await gpgVerify(container, '/work/ours.sig', '/work/header-without-magic.bin')).toContain('BADSIG');

    const packets = await container.sh('gpg --batch --list-packets /work/ours.sig');
    expect(packets.match(/^:.* packet:/gm)).toEqual([':signature packet:']);
    expect(packets).toMatch(/version 4, .*sigclass 0x00/);
    expect(Number(/digest algo (\d+)/.exec(packets)?.[1])).toBeGreaterThanOrEqual(8);
    const [entry] = (await signer.client.log({ afterSeq: 0, limit: 100 })).entries.slice(-1);
    expect(entry).toMatchObject({
      kind: 'rpm-header',
      contentSha256: createHash('sha256').update(header).digest('hex'),
      request: { repo: 'rocky', name: 'acme-agent', version: '1:2.0-3', arch: 'noarch' },
    });
  });
});
