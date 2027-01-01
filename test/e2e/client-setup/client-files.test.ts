// Fichiers de configuration client (docs/03 §2.5, §3.5, §4.4) lus par les vrais apt, dnf et apk, sans serveur de
// dépôt : syntaxe acceptée, valeurs comprises comme prévu, commande de vérification de la clé. Pour apt et apk, un
// index local signé remplace l'URL publique, ce qui montre aussi que les préférences et l'étiquette sont
// réellement lues. L'installation depuis un dépôt servi et la clé d'un attaquant (SEC-02, SEC-03) ont leurs
// propres tests e2e.

import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { apkKeyFingerprint, generateApkRsaKey, signApk } from '#crypto/apk-rsa.js';
import { clearsign, detachSign, generateOpenPgpKey } from '#crypto/openpgp.js';
import { buildClientSetup } from '#domain/client-setup.js';
import type { ClientSetup, SetupKeySource } from '#domain/client-setup.types.js';
import type { RepositoryDefinition } from '#domain/repository.js';
import { writeCanonicalTar } from '#formats/common/tar-canonical.js';
import { repositoryOf } from '#test/helpers/client-setup.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const PUBLIC_URL = 'https://repo.example.test';
const LOCAL_ROOT = '/srv/lockmaster-e2e';
const HOUR_MS = 3_600_000;

interface OpenPgpSource {
  readonly source: SetupKeySource;
  readonly privateKey: string;
}

async function openPgpSource(): Promise<OpenPgpSource> {
  const date = new Date(Date.now() - HOUR_MS);
  const key = await generateOpenPgpKey({ name: 'Lockmaster e2e', type: 'rsa4096', date, validityDays: 7 });
  const { publicKey, fingerprint, privateKey } = key;
  return { source: { publicKey, fingerprint, createdAt: date.getTime() }, privateKey };
}

function setupFor(repository: RepositoryDefinition, key: SetupKeySource): ClientSetup {
  return buildClientSetup({ repository, channel: 'stable', key, publicUrl: PUBLIC_URL });
}

interface AptIndex {
  readonly directory: string;
  readonly origin: string;
  readonly label: string;
  /** Version de chaque paquet. */
  readonly packages: Readonly<Record<string, string>>;
}

/** Paquet d'un dépôt rpm de test : métadonnées seules, dnf n'a rien à télécharger pour lister. */
function rpmPackageXml(name: string): string {
  const pkgid = createHash('sha256').update(name).digest('hex');
  return [
    `<package type="rpm"><name>${name}</name><arch>x86_64</arch>`,
    '<version epoch="0" ver="3.99" rel="99"/>',
    `<checksum type="sha256" pkgid="YES">${pkgid}</checksum>`,
    '<summary>test</summary><description>test</description><packager/><url/>',
    '<time file="1" build="1"/><size package="1" installed="1" archive="1"/>',
    `<location href="${name}.rpm"/><format><rpm:license>MIT</rpm:license></format></package>`,
  ].join('');
}

/** Écrit les fichiers comme le demandent les instructions ; `localRoot` remplace l'URL publique dans la source. */
async function applyFiles(container: Container, setup: ClientSetup, localRoot?: string): Promise<void> {
  for (const file of setup.files) {
    let content = file.content;
    if (localRoot !== undefined && file.purpose === 'repository') content = content.replace(PUBLIC_URL, localRoot);
    await container.sh(
      `mkdir -p "$(dirname '${file.path}')" && cat > '${file.path}' && chmod ${file.mode} '${file.path}'`,
      content,
    );
  }
}

/** Sortie standard et d'erreur réunies, code de retour à part : un avertissement ne doit pas passer inaperçu. */
async function run(container: Container, command: string): Promise<{ code: number; output: string }> {
  const text = await container.sh(`LC_ALL=C; export LC_ALL; { ${command} ; } 2>&1; echo "code=$?"`);
  const match = /code=(\d+)\n$/.exec(text);
  if (match === null) throw new Error('code de retour absent');
  return { code: Number(match[1]), output: text.slice(0, match.index) };
}

describe.each(['DEBIAN_12', 'DEBIAN_13'])('apt (%s)', (image) => {
  const repository = repositoryOf('deb');
  let container: Container;
  let key: OpenPgpSource;

  beforeAll(async () => {
    key = await openPgpSource();
    container = await startContainer(pinnedImage(image));
    await container.sh('rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*');
  }, SETUP_TIMEOUT);
  afterAll(() => container?.stop());

  /** Index local signé, lu par apt sous `file:<directory>`. */
  async function writeSignedIndex(index: AptIndex): Promise<void> {
    const packages = Object.entries(index.packages)
      .map(([name, version]) =>
        [
          `Package: ${name}`,
          `Version: ${version}`,
          'Architecture: all',
          'Maintainer: Equipe Test <test@example.org>',
          `Filename: pool/${name}.deb`,
          'Size: 1',
          `SHA256: ${'0'.repeat(64)}`,
          'Description: paquet de test',
          '',
        ].join('\n'),
      )
      .join('\n');
    const hash = createHash('sha256').update(packages).digest('hex');
    const paths = repository.archs.map((arch) => `main/binary-${arch}/Packages`);
    const release = [
      `Origin: ${index.origin}`,
      `Label: ${index.label}`,
      'Suite: stable',
      'Codename: bookworm',
      `Date: ${new Date().toUTCString()}`,
      `Architectures: ${repository.archs.join(' ')}`,
      'Components: main',
      'SHA256:',
      ...paths.map((path) => ` ${hash} ${packages.length} ${path}`),
      '',
    ].join('\n');
    const dist = `${index.directory}/dists/stable`;
    for (const path of paths) {
      await container.sh(`mkdir -p "$(dirname '${dist}/${path}')" && cat > '${dist}/${path}'`, packages);
    }
    await container.sh(`cat > '${dist}/InRelease'`, await clearsign(key.privateKey, release, new Date()));
  }

  const repositoryDirectory = `${LOCAL_ROOT}/apt/${repository.name}`;
  const ownPackages = { 'acme-outil': '1.0-1', 'autre-outil': '99.0-1' };

  async function updateWithoutMessage(): Promise<void> {
    // Chaque cas change l'Origin ou le Label du même dépôt : apt exige alors un accord explicite, hors du sujet ici.
    const update = await run(container, 'apt-get update --allow-releaseinfo-change');
    expect(update.output).not.toMatch(/^[EW]: /m);
    expect(update.code).toBe(0);
  }

  const policyOf = async (name: string) => (await run(container, `apt-cache policy ${name}`)).output;

  it('lit la source, les préférences et les identifiants sans message', async () => {
    await applyFiles(container, setupFor({ ...repository, public: false }, key.source));
    const uris = await run(container, 'apt-get update --print-uris');
    expect(uris.code).toBe(0);
    expect(uris.output).toContain(`'${PUBLIC_URL}/apt/${repository.name}/dists/stable/InRelease'`);
    for (const command of ['apt-cache policy', 'apt-config dump', 'apt-get indextargets']) {
      const result = await run(container, command);
      expect(result.code).toBe(0);
      expect(result.output).not.toMatch(/^[EWN]: /m);
    }
  });

  // Le canal du Label ne change rien : un Release signé d'un autre canal reste épinglé.
  it.each(['stable', 'testing'])('applique les deux priorités (Label du canal %s)', async (channel) => {
    const { originLabel: origin } = repository;
    const label = `${origin} ${channel}`;
    await writeSignedIndex({ directory: repositoryDirectory, origin, label, packages: ownPackages });
    await applyFiles(container, setupFor(repository, key.source), `file:${LOCAL_ROOT}`);
    await updateWithoutMessage();
    expect(await policyOf('acme-outil')).toMatch(/^ +1\.0-1 500$/m);
    expect(await policyOf('autre-outil')).toMatch(/^ +99\.0-1 100$/m);
  });

  it("n'abaisse pas une distribution de même Origin", async () => {
    // buildClientSetup refuse cette Origin : elle est mise à la main dans le fichier rendu, pour éprouver le Label.
    const origin = 'Debian';
    const setup = setupFor(repository, key.source);
    const files = setup.files.map((file) => {
      if (file.purpose !== 'pinning') return file;
      return { ...file, content: file.content.replaceAll(repository.originLabel, origin) };
    });
    await writeSignedIndex({
      directory: repositoryDirectory,
      origin,
      label: `${origin} stable`,
      packages: ownPackages,
    });
    await applyFiles(container, { ...setup, files }, `file:${LOCAL_ROOT}`);
    const directory = `${LOCAL_ROOT}/distribution`;
    await writeSignedIndex({ directory, origin, label: origin, packages: { 'autre-outil': '3.0-1' } });
    await container.sh(
      'cat > /etc/apt/sources.list.d/distribution.sources',
      `Types: deb\nURIs: file:${directory}\nSuites: stable\nComponents: main\nSigned-By: ${setup.key.path}\n`,
    );
    await updateWithoutMessage();
    const policy = await policyOf('autre-outil');
    expect(policy).toMatch(/^ +3\.0-1 500$/m);
    expect(policy).toMatch(/^ +99\.0-1 100$/m);
    expect(policy).toContain('Candidate: 3.0-1');
  });
});

describe.each(['ROCKY_9', 'ROCKY_10'])('dnf (%s)', (image) => {
  const repository = repositoryOf('rpm');
  let container: Container;
  let key: OpenPgpSource;

  beforeAll(async () => {
    key = await openPgpSource();
    container = await startContainer(pinnedImage(image));
    await container.sh('rm -f /etc/yum.repos.d/*');
  }, SETUP_TIMEOUT);
  afterAll(() => container?.stop());

  // `dnf config-manager` est un greffon absent de l'image : l'API Python de dnf rend les mêmes valeurs lues.
  const DUMP = `import dnf, json
base = dnf.Base()
base.read_all_repos()
print(json.dumps([{"id": r.id, "baseurl": list(r.baseurl), "gpgcheck": r.gpgcheck, "repo_gpgcheck": r.repo_gpgcheck,
  "gpgkey": list(r.gpgkey), "includepkgs": list(r.includepkgs),
  "excludepkgs": list(r.excludepkgs), "username": r.username} for r in base.repos.iter_enabled()]))
`;

  it('lit le fichier .repo et comprend chaque option', async () => {
    const setup = setupFor({ ...repository, public: false }, key.source);
    await applyFiles(container, setup);
    const list = await run(container, 'dnf repolist --all');
    expect(list.code).toBe(0);
    expect(list.output).not.toMatch(/warning|error|invalid/i);
    expect(list.output).toMatch(/^lockmaster-rocky-9_stable\s.*enabled$/m);
    expect(JSON.parse(await container.sh('python3 -', DUMP))).toEqual([
      {
        id: 'lockmaster-rocky-9_stable',
        baseurl: [`${PUBLIC_URL}/rpm/rocky-9/stable/x86_64`],
        gpgcheck: true,
        repo_gpgcheck: true,
        gpgkey: [`file://${setup.key.path}`],
        includepkgs: ['acme-*', 'libacme1'],
        excludepkgs: ['acme'],
        username: 'REMPLACER_IDENTIFIANT',
      },
    ]);
  });

  /** Dépôt local au repomd signé : `repo_gpgcheck=1` reste actif. */
  async function writeSignedRepodata(directory: string, names: readonly string[]): Promise<void> {
    const primary = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm"',
      ` packages="${names.length}">${names.map(rpmPackageXml).join('')}</metadata>`,
    ].join('');
    const checksum = createHash('sha256').update(primary).digest('hex');
    const repomd = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision><data type="primary">`,
      `<checksum type="sha256">${checksum}</checksum><location href="repodata/primary.xml"/>`,
      '<timestamp>1</timestamp></data></repomd>',
    ].join('');
    const signature = await detachSign(key.privateKey, Buffer.from(repomd), new Date());
    await container.sh(`mkdir -p '${directory}/repodata'`);
    await container.sh(`cat > '${directory}/repodata/primary.xml'`, primary);
    await container.sh(`cat > '${directory}/repodata/repomd.xml'`, repomd);
    await container.sh(`cat > '${directory}/repodata/repomd.xml.asc'`, signature);
  }

  // dnf compare includepkgs à nom-version-release.arch si aucun nom ne convient : le cas le plus exposé est un
  // dépôt sans aucun paquet du motif. Tous les paquets sont en version 3.99-99, x86_64.
  const OUTSIDERS = ['acme', 'openssl', 'python3', 'autre-outil'];
  it.each([
    ['acme-*', ['acme-outil']],
    ['openssl-3*', ['openssl-3x']],
    ['acme-3.99-99', []],
    ['openssl.x*', []],
  ])('ne montre aucun paquet hors du motif %s', async (pattern, insiders) => {
    const pinned = { ...repository, allowedNames: [pattern] };
    const directory = `${LOCAL_ROOT}/rpm/${repository.name}/stable/x86_64`;
    await applyFiles(container, setupFor(pinned, key.source), `file://${LOCAL_ROOT}`);
    for (const present of [[], insiders]) {
      await writeSignedRepodata(directory, [...OUTSIDERS, ...present]);
      const listed = await container.sh("dnf -q -y --refresh repoquery --available --qf '%{name}\\n'");
      expect(listed.split(/\s+/).filter((name) => name !== '')).toEqual(present);
      // Contre-épreuve : sans les filtres, le même dépôt montre tout.
      const all = await container.sh("dnf -q -y --disableexcludes=all repoquery --available --qf '%{name}\\n'");
      expect(new Set(all.split(/\s+/).filter((name) => name !== ''))).toEqual(new Set([...OUTSIDERS, ...present]));
    }
  });

  /** Commande `rpm --import` des instructions, après dépôt des fichiers. */
  async function importKey() {
    const setup = setupFor(repository, key.source);
    await applyFiles(container, setup);
    const command = setup.commands.find((entry) => entry.purpose === 'import-key')?.command ?? 'false';
    return run(container, command);
  }

  it.runIf(image === 'ROCKY_10')('rpm importe la clé', async () => {
    expect(await importKey()).toEqual({ code: 0, output: '' });
    // Version d'un paquet gpg-pubkey : fin de l'empreinte de la clé importée (l'image a déjà celle de Rocky).
    const imported = await run(container, 'rpm -q gpg-pubkey --qf "%{version}\\n"');
    const suffixes = imported.output.trim().split('\n');
    expect(suffixes.some((suffix) => key.source.fingerprint.endsWith(suffix))).toBe(true);
  });

  // Écart connu (docs/03 §3.5) : rpm 4.16 refuse les clés du signataire à cause de leur sous-clé de signature.
  // Ce test deviendra rouge quand la forme de la clé sera corrigée : le supprimer alors, et faire passer le
  // test d'import réussi ci-dessus sur les deux versions (retirer son runIf).
  it.runIf(image === 'ROCKY_9')('écart connu : rpm 4.16 refuse la clé générée', async () => {
    const result = await importKey();
    expect(result.code).toBe(1);
    expect(result.output).toContain('key 1 import failed');
  });

  // gnupg2 n'est pas dans l'image Rocky 10 : la commande est vérifiée sur Rocky 9.
  it.runIf(image === 'ROCKY_9')("gpg affiche l'empreinte attendue", async () => {
    const setup = setupFor(repository, key.source);
    await applyFiles(container, setup);
    const shown = await run(container, setup.key.verifyCommand);
    expect(shown.code).toBe(0);
    expect(shown.output).toContain(setup.key.displayedFingerprint);
  });
});

describe.each(['ALPINE_3_20', 'ALPINE_3_22'])('apk (%s)', (image) => {
  // Nom de dépôt le plus long : le nom de la clé doit encore tenir dans l'index et être retrouvé par apk.
  const repository = repositoryOf('apk', { name: `alpine-3.20-${'x'.repeat(52)}` });
  let container: Container;
  let key: SetupKeySource;
  let setup: ClientSetup;

  beforeAll(async () => {
    const pair = await generateApkRsaKey();
    key = { publicKey: pair.publicKeyPem, fingerprint: apkKeyFingerprint(pair.publicKeyPem), createdAt: Date.now() };
    setup = setupFor(repository, key);
    container = await startContainer(pinnedImage(image));
    await container.sh(': > /etc/apk/repositories');

    const arch = (await container.sh('apk --print-arch')).trim();
    const keyName = setup.key.path.split('/').at(-1);
    const entry = [
      `C:Q1${Buffer.alloc(20, 1).toString('base64')}`,
      'P:acme-outil',
      'V:1.0-r0',
      `A:${arch}`,
      'S:1',
      'I:1',
      'T:paquet de test',
      'U:https://example.org',
      'L:MIT',
    ];
    const file = (path: string, data: Uint8Array | string) => ({ path, mode: 0o644, data: Buffer.from(data) });
    const content = gzipSync(
      writeCanonicalTar([file('DESCRIPTION', 'e2e'), file('APKINDEX', `${entry.join('\n')}\n\n`)], { endMarker: true }),
    );
    const signature = gzipSync(
      writeCanonicalTar([file(`.SIGN.RSA256.${keyName}`, signApk(pair.privateKeyPem, content))], { endMarker: false }),
    );
    const directory = `${LOCAL_ROOT}/apk/${repository.name}/stable/${arch}`;
    await container.sh(
      `mkdir -p '${directory}' && cat > '${directory}/APKINDEX.tar.gz'`,
      Buffer.concat([signature, content]),
    );
  }, SETUP_TIMEOUT);
  afterAll(() => container?.stop());

  it('lit la ligne du dépôt privé avec ses identifiants', async () => {
    await applyFiles(container, setupFor({ ...repository, public: false }, key));
    // Sans réseau utile, seul compte ce qu'apk a compris : l'URL complète du dépôt, secret masqué.
    const update = await run(container, 'timeout 60 apk update');
    expect(update.output).toContain(`https://REMPLACER_IDENTIFIANT:*@repo.example.test/apk/${repository.name}/stable/`);
  });

  it("accepte l'index signé par la clé au nom exact", async () => {
    await applyFiles(container, setup, LOCAL_ROOT);
    const update = await run(container, 'apk update');
    expect(update.code).toBe(0);
    expect(update.output).not.toMatch(/UNTRUSTED|WARNING|ERROR/);
  });

  it("ne propose le paquet qu'avec l'étiquette du dépôt", async () => {
    await applyFiles(container, setup, LOCAL_ROOT);
    const policy = await run(container, 'apk policy acme-outil');
    expect(policy.output).toContain(`@${repository.name} ${LOCAL_ROOT}/apk/${repository.name}/stable`);
    expect((await run(container, 'apk add --simulate acme-outil')).code).not.toBe(0);
    const tagged = await run(container, `apk add --simulate acme-outil@${repository.name}`);
    expect(tagged).toMatchObject({ code: 0, output: expect.stringContaining('Installing acme-outil') });
  });

  it("la commande de vérification affiche l'empreinte attendue", async () => {
    await applyFiles(container, setup, LOCAL_ROOT);
    const shown = await run(container, setup.key.verifyCommand);
    expect(shown).toEqual({ code: 0, output: `${setup.key.displayedFingerprint}  -\n` });
  });

  it("refuse l'index si la clé porte un autre nom", async () => {
    await applyFiles(container, setup, LOCAL_ROOT);
    await container.sh(`mv '${setup.key.path}' /etc/apk/keys/autre.rsa.pub`);
    const update = await run(container, 'apk update');
    expect(update.output).toContain('UNTRUSTED signature');
  });
});
