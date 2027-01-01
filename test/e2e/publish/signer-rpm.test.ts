// Signatures RPM du signataire (ADR-0009, docs/03 §3.3 et §3.4) face aux outils de Rocky 9 et Rocky 10 :
// repomd.xml écrit par createrepo_c, en-tête d'un paquet de rpmbuild, clé RSA 4096 de production, gpg du
// conteneur. rpmsign sert de référence pour les octets couverts par RSAHEADER. La chaîne va jusqu'au client :
// clé du signataire importée par rpm, paquet portant notre signature vérifié par `rpmkeys -K`.

import { createHash } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PublicSigningKey } from '#domain/signer-protocol.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { readRpmLayout } from '#formats/rpm/layout.js';
import { readRepomd, writeRepomd } from '#formats/rpm/repomd.js';
import { productionGenerators } from '#signer/operations.js';
import { buildSignatureHeader, TYPE } from '#test/fixtures/builders/rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const LEAD_BYTES = 96;
const MAGIC_BYTES = 8;
/** RPMSIGTAG_RSA (docs/03 §3.4, format_v4.md de rpm) : signature RSA de l'en-tête principal. */
const RSAHEADER = 268;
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

/**
 * Paquet d'origine dont l'en-tête de signature est remplacé : notre signature et des empreintes recalculées,
 * donc justes même si `header` a changé. Seule la signature peut alors faire refuser le paquet.
 */
function withSignature(original: Uint8Array, headerEnd: number, header: Uint8Array, signature: Uint8Array): Uint8Array {
  const payload = original.subarray(headerEnd);
  const signatureTags = [{ tag: RSAHEADER, type: TYPE.BIN, value: signature }];
  const signatureHeader = buildSignatureHeader(header, payload, { signatureTags });
  return Buffer.concat([original.subarray(0, LEAD_BYTES), signatureHeader, header, payload]);
}

/** `rpmkeys -K` avec les seules clés de `dbPath` : sorties puis code de retour. */
const rpmCheck = (container: Container, dbPath: string, file: string) =>
  container.sh(`rpmkeys --dbpath ${dbPath} -Kv ${file} 2>&1; echo "code=$?"`);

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

  it('paquet portant notre signature : accepté par rpmkeys -K avec la clé du signataire, et lu à la réception', async () => {
    const original = await container.read(PACKAGE);
    const { header, headerEnd } = await readRpmLayout(new BufferSource(original), { limits: DEFAULT_LIMITS });
    const signature = await signer.client.signRpmHeader(key.id, header.bytes, { repo: 'rocky' });
    const signed = withSignature(original, headerEnd, header.bytes, signature);
    await put(container, '/work/signed.rpm', signed);
    await container.sh('mkdir -p /work/db /work/empty-db && rpmkeys --dbpath /work/db --import /work/key.asc');

    const accepted = await rpmCheck(container, '/work/db', '/work/signed.rpm');
    expect(accepted).toMatch(/Header V4 RSA\/SHA\d+ Signature, key ID [0-9a-f]+: OK/);
    expect(accepted).toContain('code=0');
    // Sans la clé du signataire, le même paquet est refusé : c'est bien elle qui est vérifiée.
    const unknownKey = await rpmCheck(container, '/work/empty-db', '/work/signed.rpm');
    expect(unknownKey).toContain('NOKEY');
    expect(unknownKey).not.toContain('code=0');

    // Paquet sans fichier de rpmbuild : son payload est une archive cpio réduite à sa fin.
    const source = new BufferSource(signed);
    expect(await rpmFormat.parse(source, { limits: DEFAULT_LIMITS })).toMatchObject({ name: 'acme-agent' });
    let payload = '';
    for await (const stream of rpmFormat.innerStreams(source, { limits: DEFAULT_LIMITS })) {
      payload = '';
      for await (const chunk of stream.data) payload += Buffer.from(chunk).toString('latin1');
    }
    expect(payload).toMatch(/^070701.*TRAILER!!!/s);
  });

  it('en-tête modifié après la signature, empreintes recalculées : refusé par rpmkeys -K', async () => {
    const original = await container.read(PACKAGE);
    const { header, headerEnd } = await readRpmLayout(new BufferSource(original), { limits: DEFAULT_LIMITS });
    const signature = await signer.client.signRpmHeader(key.id, header.bytes, { repo: 'rocky' });
    const changed = Buffer.from(header.bytes);
    const position = changed.indexOf('acme-agent');
    expect(position).toBeGreaterThan(0);
    changed.write('acme-agenz', position, 'latin1');
    await put(container, '/work/changed.rpm', withSignature(original, headerEnd, changed, signature));
    await container.sh('mkdir -p /work/db && rpmkeys --dbpath /work/db --import /work/key.asc');

    const refused = await rpmCheck(container, '/work/db', '/work/changed.rpm');
    expect(refused).toMatch(/Header V4 RSA\/SHA\d+ Signature, key ID [0-9a-f]+: BAD/);
    expect(refused).toMatch(/Header SHA256 digest: OK/);
    expect(refused).not.toContain('code=0');
  });
});
