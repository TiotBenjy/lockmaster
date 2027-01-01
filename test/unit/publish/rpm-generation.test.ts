import { createHash } from 'node:crypto';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { gunzipSync } from 'node:zlib';
import { beforeAll, describe, expect, it } from 'vitest';
import { readRepomd } from '#formats/rpm/repomd.js';
import type { RepomdDataType } from '#formats/rpm/repomd.types.js';
import type { ContentRequest, GenerationPackageEntry } from '#publish/publisher.types.js';
import { buildRpmGeneration } from '#publish/rpm/generation.js';
import { type PublishableRpm, parseTestRpm, publishableRpm } from '#test/helpers/publishable-rpm.js';

const DATE = new Date('2027-01-01T12:00:00.700Z');
const REVISION = 1_798_804_800;
const TYPES: readonly RepomdDataType[] = ['primary', 'filelists', 'other'];
const repo = {
  name: 'rocky-9',
  codename: null,
  components: ['main'],
  archs: ['aarch64', 'x86_64'],
  originLabel: 'rocky-9',
  allowedNames: ['*'],
  signingKey: null,
};

const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
const textOf = (data: Uint8Array | undefined) => Buffer.from(data ?? []).toString('utf8');

/** Dossier sous Packages/ : 16 premiers caractères du sha256 du fichier publié. */
const directoryOf = ({ pkg }: PublishableRpm) => pkg.sha256.slice(0, 16);

const byArtifactThenPath = (a: GenerationPackageEntry, b: GenerationPackageEntry) =>
  `${a.artifact} ${a.path}` < `${b.artifact} ${b.path}` ? -1 : 1;

interface BuildOptions {
  previous?: readonly (readonly PublishableRpm[])[];
  slowIndexBytes?: number;
}

function build(packages: readonly PublishableRpm[], { previous = [], slowIndexBytes }: BuildOptions = {}) {
  const known = new Map([...packages, ...previous.flat()].map((entry) => [entry.pkg.id, entry]));
  const request: ContentRequest = {
    generation: { repo, channel: 'stable', number: 2 },
    packages: packages.map(({ pkg }) => pkg),
    previousPackages: () => previous.map((list) => list.map(({ pkg }) => pkg)),
    date: DATE,
    validUntil: DATE,
  };
  const options = {
    packageSource: (id: string) => known.get(id)?.source,
    resignedHeader: async (id: string) => known.get(id)?.resignedHeader,
  };
  return buildRpmGeneration(request, slowIndexBytes === undefined ? options : { ...options, slowIndexBytes });
}

let outil: PublishableRpm;
let doc: PublishableRpm;

beforeAll(async () => {
  const files = [{ name: './usr/bin/acme', data: 'x' }];
  outil = publishableRpm('p1', await parseTestRpm({ name: 'acme-outil', epoch: 2, arch: 'x86_64', files }));
  doc = publishableRpm('p2', await parseTestRpm({ name: 'acme-doc', arch: 'noarch' }));
});

describe('génération RPM', () => {
  it('écrit un repodata par architecture, dont repomd.xml décrit les trois fichiers', async () => {
    const { files, entries } = await build([outil, doc]);
    expect(files.size).toBe(8);
    for (const arch of repo.archs) {
      const { revision, data } = readRepomd(textOf(files.get(`${arch}/repodata/repomd.xml`)));
      expect(revision).toBe(REVISION);
      for (const type of TYPES) {
        const described = data[type];
        const compressed = files.get(`${arch}/repodata/${described.sha256}-${type}.xml.gz`) ?? new Uint8Array();
        const open = gunzipSync(compressed);
        expect(described).toEqual({
          sha256: sha256(compressed),
          size: compressed.length,
          openSha256: sha256(open),
          openSize: open.length,
          timestamp: REVISION,
        });
      }
    }
    const expected = [
      {
        path: `rpm/rocky-9/stable/aarch64/Packages/${directoryOf(doc)}/acme-doc-2.10-3.el9.noarch.rpm`,
        artifact: doc.pkg.sha256,
        size: doc.pkg.size,
      },
      {
        path: `rpm/rocky-9/stable/x86_64/Packages/${directoryOf(doc)}/acme-doc-2.10-3.el9.noarch.rpm`,
        artifact: doc.pkg.sha256,
        size: doc.pkg.size,
      },
      {
        path: `rpm/rocky-9/stable/x86_64/Packages/${directoryOf(outil)}/acme-outil-2.10-3.el9.x86_64.rpm`,
        artifact: outil.pkg.sha256,
        size: outil.pkg.size,
      },
    ];
    // Le dossier de chaque paquet dépend de son empreinte : l'ordre aussi.
    expect([...entries].sort(byArtifactThenPath)).toEqual(expected.sort(byArtifactThenPath));
    expect(entries.map(({ path }) => path)).toEqual(entries.map(({ path }) => path).sort());
  });

  const document = async (arch: string, type: RepomdDataType) => {
    const { files } = await build([outil, doc]);
    const { data } = readRepomd(textOf(files.get(`${arch}/repodata/repomd.xml`)));
    return gunzipSync(files.get(`${arch}/repodata/${data[type].sha256}-${type}.xml.gz`) ?? '').toString('utf8');
  };

  it('décrit un noarch dans chaque architecture, un autre paquet dans la sienne seulement', async () => {
    const x86 = await document('x86_64', 'primary');
    const arm = await document('aarch64', 'primary');
    expect(x86).toContain('packages="2"');
    expect(x86).toContain(`<location href="Packages/${directoryOf(outil)}/acme-outil-2.10-3.el9.x86_64.rpm"/>`);
    expect(x86).toContain('<version epoch="2" ver="2.10" rel="3.el9"/>');
    for (const text of [x86, arm])
      expect(text).toContain(`href="Packages/${directoryOf(doc)}/acme-doc-2.10-3.el9.noarch.rpm"`);
    expect(arm).toContain('packages="1"');
    expect(arm).not.toContain('acme-outil');
    expect(await document('x86_64', 'filelists')).toContain('<file>/usr/bin/acme</file>');
  });

  it("est déterministe, quel que soit l'ordre des paquets", async () => {
    const one = await build([outil, doc]);
    const two = await build([doc, outil]);
    expect([...two.files.keys()]).toEqual([...one.files.keys()]);
    for (const [path, data] of one.files)
      expect(sha256(two.files.get(path) ?? new Uint8Array()), path).toBe(sha256(data));
    expect(two.entries).toEqual(one.entries);
    expect(two.manifestSha256).toBe(one.manifestSha256);
  });

  it('publie un canal vide', async () => {
    const { files, entries } = await build([]);
    expect(files.size).toBe(8);
    expect(entries).toEqual([]);
  });

  it("ignore un paquet d'une architecture que le dépôt ne publie pas", async () => {
    const other = publishableRpm('p3', await parseTestRpm({ name: 'acme-s390', arch: 's390x' }));
    const { entries, manifestSha256 } = await build([doc, other]);
    expect(entries.some(({ artifact }) => artifact === other.pkg.sha256)).toBe(false);
    expect(manifestSha256).toBe((await build([doc])).manifestSha256);
  });
});

describe('index des générations précédentes', () => {
  it("garde les fichiers qu'un client ayant lu l'ancien repomd.xml va encore demander", async () => {
    const before = await build([outil, doc]);
    // La base rend un noarch une fois par architecture publiée.
    const after = await build([doc], { previous: [[outil, doc, doc]] });
    const names = [...before.files.keys()].filter((path) => !path.endsWith('/repomd.xml'));
    expect(names).toHaveLength(6);
    for (const path of names) expect(after.files.has(path), path).toBe(true);
    const current = readRepomd(textOf(after.files.get('x86_64/repodata/repomd.xml')));
    expect(after.files.has(`x86_64/repodata/${current.data.primary.sha256}-primary.xml.gz`)).toBe(true);
    expect(after.entries.some(({ artifact }) => artifact === outil.pkg.sha256)).toBe(false);
  });

  it("n'exige pas qu'un ancien paquet soit re-signé : il ne bloquerait que les suivants", async () => {
    const original = { ...outil, resignedHeader: undefined };
    await expect(build([doc], { previous: [[original]] })).resolves.toBeDefined();
  });
});

describe('paquet illisible dans une génération précédente', () => {
  const unreadable = () => ({ ...outil, source: { ...outil.source, metadata: '{' } });
  const indexNames = (files: ReadonlyMap<string, Uint8Array>) =>
    [...files.keys()].filter((path) => !path.endsWith('/repomd.xml'));

  it("abandonne le seul index qui le liste, le signale, et publie l'index courant", async () => {
    const other = publishableRpm('p4', await parseTestRpm({ name: 'acme-zoo', arch: 'x86_64' }));
    const healthy = await build([doc], { previous: [[doc, other]] });
    const { files, entries, abandonedIndexes } = await build([doc], {
      previous: [
        [unreadable(), doc],
        [doc, other],
      ],
    });
    expect(abandonedIndexes).toEqual([{ arch: 'x86_64', packageId: 'p1' }]);
    // L'autre génération précédente garde ses fichiers ; aucun fichier ne cite le paquet illisible.
    expect(indexNames(files).sort()).toEqual(indexNames(healthy.files).sort());
    for (const path of indexNames(files)) {
      expect(gunzipSync(files.get(path) ?? '').toString('utf8'), path).not.toContain('acme-outil');
    }
    expect(entries).toEqual(healthy.entries);
  });

  it("abandonne aussi l'index dont un paquet n'existe plus en base", async () => {
    const list = [outil, doc].map(({ pkg }) => pkg);
    const request = { generation: { repo, channel: 'stable', number: 3 }, packages: [doc.pkg], date: DATE };
    const { abandonedIndexes } = await buildRpmGeneration(
      { ...request, previousPackages: () => [list] },
      {
        packageSource: (id) => (id === 'p2' ? doc.source : undefined),
        resignedHeader: async () => doc.resignedHeader,
      },
    );
    expect(abandonedIndexes).toEqual([{ arch: 'x86_64', packageId: 'p1' }]);
  });

  it("n'abandonne jamais l'index courant, même si une génération précédente liste aussi le paquet", async () => {
    const entry = unreadable();
    for (const previous of [[[entry, doc]], [[entry]], [[doc]]]) {
      await expect(build([entry, doc], { previous })).rejects.toMatchObject({
        code: 'PUBLISH_METADATA_INVALID',
        message: expect.stringContaining('acme-outil'),
      });
    }
  });

  it('ne signale rien quand tout est lisible', async () => {
    expect((await build([doc], { previous: [[outil, doc]] })).abandonedIndexes).toEqual([]);
  });
});

describe('paquets refusés, toujours nommés', () => {
  const refusal = async (entry: PublishableRpm) => {
    try {
      await build([doc, entry]);
    } catch (error) {
      return error;
    }
    return undefined;
  };

  it('refuse un paquet qui devait être re-signé et ne l a pas été', async () => {
    const error = await refusal({ ...outil, resignedHeader: undefined });
    expect(error).toMatchObject({ code: 'PUBLISH_PACKAGE_NOT_RESIGNED' });
    expect(String(error)).toContain('acme-outil 2:2.10-3.el9');
    expect(String(error)).toContain('p1');
  });

  it("refuse un paquet dont l'en-tête n'est pas là où l'index l'annoncerait", async () => {
    const range = outil.resignedHeader ?? { start: 0, end: 0 };
    for (const resignedHeader of [
      { ...range, start: range.start + 8 },
      { ...range, end: range.end + 1 },
    ]) {
      await expect(build([{ ...outil, resignedHeader }])).rejects.toMatchObject({
        code: 'PUBLISH_METADATA_INVALID',
        message: expect.stringContaining('acme-outil'),
      });
    }
  });

  it('publie tel quel un paquet en mode preserve', async () => {
    const source = { ...outil.source, signMode: 'preserve' as const };
    expect((await build([{ ...outil, source, resignedHeader: undefined }])).entries).toHaveLength(1);
  });

  it.each<[string, () => PublishableRpm]>([
    ['métadonnées illisibles', () => ({ ...outil, source: { ...outil.source, metadata: '{' } })],
    ['liste de fichiers absente', () => ({ ...outil, source: { ...outil.source, files: null } })],
    ["données d'index absentes", () => ({ ...outil, source: { ...outil.source, metadata: '{"Name":"acme-outil"}' } })],
    [
      'fichier remplacé pendant la construction',
      () => ({ ...outil, source: { ...outil.source, artifact: 'f'.repeat(64) } }),
    ],
    ["version d'une autre ligne", () => ({ ...outil, pkg: { ...outil.pkg, version: '2:2.11-3.el9' } })],
    ["nom d'une autre ligne", () => ({ ...outil, pkg: { ...outil.pkg, name: 'acme-autre' } })],
  ])('refuse un paquet à réanalyser : %s', async (_label, make) => {
    const entry = make();
    const error = await refusal(entry);
    expect(error).toMatchObject({ code: 'PUBLISH_METADATA_INVALID' });
    expect(String(error)).toContain(`${entry.pkg.name} ${entry.pkg.version}`);
  });
});

describe('grands canaux', () => {
  it('signale un index coûteux pour les clients, et le publie quand même', async () => {
    expect((await build([outil, doc])).slowIndexes).toEqual([]);
    const { slowIndexes, files } = await build([outil, doc], { slowIndexBytes: 2000 });
    expect(slowIndexes?.map(({ arch, threshold }) => ({ arch, threshold }))).toEqual([
      { arch: 'x86_64', threshold: 2000 },
    ]);
    const { primary, filelists } = readRepomd(textOf(files.get('x86_64/repodata/repomd.xml'))).data;
    expect(slowIndexes?.[0]?.resolutionCost).toBe(primary.openSize + filelists.openSize);
  });

  it('relit chaque paquet une seule fois, et un seul à la fois, générations précédentes comprises', async () => {
    const reads: string[] = [];
    const identities = (list: readonly PublishableRpm[]) => list.map(({ pkg }) => pkg);
    const known = new Map([outil, doc].map((entry) => [entry.pkg.id, entry]));
    await buildRpmGeneration(
      {
        generation: { repo, channel: 'stable', number: 3 },
        packages: identities([outil, doc]),
        previousPackages: () => [identities([doc]), identities([outil, doc]), identities([outil])],
        date: DATE,
      },
      {
        packageSource: (id) => {
          reads.push(id);
          return known.get(id)?.source;
        },
        resignedHeader: async (id) => {
          // Paquet en cours : aucun autre n'a été lu depuis.
          expect(reads.at(-1)).toBe(id);
          return known.get(id)?.resignedHeader;
        },
      },
    );
    expect(reads).toEqual(['p2', 'p1']);
  });

  it("ne tient jamais longtemps la boucle d'événements, même sans rien écrire dans primary.xml", async () => {
    // Aucun fichier primaire : primary.xml ne reçoit presque rien pendant que tous les chemins sont parcourus.
    const files = Array.from({ length: 100_000 }, (_, index) => ({ name: `./usr/share/acme/${index}` }));
    const parsed = await parseTestRpm({ name: 'acme-gros', arch: 'noarch', files });
    const packages = Array.from({ length: 8 }, (_, index) => {
      const version = `1.${index}-1`;
      const control = { ...parsed.control, Version: `1.${index}`, Release: '1' };
      return publishableRpm(`g${index}`, { ...parsed, version, control });
    });
    let isRunning = true;
    let longest = 0;
    const watch = async () => {
      let last = performance.now();
      while (isRunning) {
        await nextTurn();
        const now = performance.now();
        longest = Math.max(longest, now - last);
        last = now;
      }
    };
    const watching = watch();
    const start = performance.now();
    await build(packages);
    const total = performance.now() - start;
    isRunning = false;
    await watching;
    // Rapporté à la durée totale, pour ne pas dépendre de la machine. Écrit d'un bloc, le primary.xml de ces huit
    // paquets en prend le dixième.
    expect(longest).toBeLessThan(total / 25);
  }, 30_000);
});
