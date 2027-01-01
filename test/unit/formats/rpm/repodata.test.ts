import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { RpmIndex, RpmIndexRelation } from '#domain/package-index.types.js';
import { isPrimaryFile } from '#formats/rpm/primary-file.js';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';

// primary.xml, filelists.xml et other.xml (docs/03 §3.3). La comparaison à createrepo_c est en e2e
// (test/e2e/formats/rpm-repodata.test.ts).

const NO_RELATIONS: RpmIndex['relations'] = {
  provides: [],
  requires: [],
  conflicts: [],
  obsoletes: [],
  suggests: [],
  enhances: [],
  recommends: [],
  supplements: [],
};

const INDEX: RpmIndex = {
  format: 'rpm',
  headerRange: { start: 4504, end: 9000 },
  buildTime: 1_700_000_000,
  installedSize: 42,
  archiveSize: 512,
  relations: NO_RELATIONS,
  directories: [],
  ghosts: [],
  changelogs: [],
};

const CONTROL = { Name: 'acme', Version: '1.2', Release: '3.el9', Arch: 'noarch', Summary: 'outil', License: 'MIT' };

function entry(patch: Partial<RpmRepodataEntry> = {}): RpmRepodataEntry {
  return {
    index: INDEX,
    files: [],
    control: CONTROL,
    digests: { sha256: 'a'.repeat(64) },
    size: 1234,
    href: 'Packages/a/acme-1.2-3.el9.noarch.rpm',
    ...patch,
  };
}

const text = (chunks: Iterable<string>): string => [...chunks].join('');
const withRelations = (relations: Partial<RpmIndex['relations']>): RpmIndex => ({
  ...INDEX,
  relations: { ...NO_RELATIONS, ...relations },
});

describe('rpmPrimaryXml', () => {
  it("écrit le document dans l'ordre de createrepo_c, un morceau par paquet", () => {
    const index = withRelations({
      provides: [{ name: 'acme', operator: 'eq', epoch: 0, version: '1.2', release: '3.el9' }],
      requires: [{ name: '/bin/sh', pre: true }],
    });
    const control = { ...CONTROL, Epoch: '2', Description: 'a < b', Url: 'https://x/?a&b', SourceRpm: 'acme.src.rpm' };
    const chunks = [...rpmPrimaryXml([entry({ index, control, files: ['/etc/acme', '/srv/x'] })])];
    expect(chunks).toHaveLength(3);
    expect(chunks.join('')).toBe(`<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">
<package type="rpm">
<name>acme</name>
<arch>noarch</arch>
<version epoch="2" ver="1.2" rel="3.el9"/>
<checksum type="sha256" pkgid="YES">${'a'.repeat(64)}</checksum>
<summary>outil</summary>
<description>a &lt; b</description>
<packager/>
<url>https://x/?a&amp;b</url>
<time file="1700000000" build="1700000000"/>
<size package="1234" installed="42" archive="512"/>
<location href="Packages/a/acme-1.2-3.el9.noarch.rpm"/>
<format>
<rpm:license>MIT</rpm:license>
<rpm:vendor/>
<rpm:group/>
<rpm:buildhost/>
<rpm:sourcerpm>acme.src.rpm</rpm:sourcerpm>
<rpm:header-range start="4504" end="9000"/>
<rpm:provides>
<rpm:entry name="acme" flags="EQ" epoch="0" ver="1.2" rel="3.el9"/>
</rpm:provides>
<rpm:requires>
<rpm:entry name="/bin/sh" pre="1"/>
</rpm:requires>
<file>/etc/acme</file>
</format>
</package>
</metadata>
`);
  });

  it('écarte rpmlib(), ses propres fichiers primaires, ce que le paquet fournit et les répétitions', () => {
    const own = { name: 'config(acme)', operator: 'eq', epoch: 0, version: '1', release: '1' } as const;
    const requires: RpmIndexRelation[] = [
      { name: 'rpmlib(CompressedFileNames)', operator: 'le', epoch: 0, version: '3.0.4', release: '1' },
      { name: '/usr/bin/acme' },
      { name: '/usr/share/acme' },
      own,
      { name: 'bash' },
      { name: 'bash' },
      { name: 'bash', pre: true },
      { name: 'libc.so.6(GLIBC_2.34)(64bit)' },
      { name: 'libc.so.6(GLIBC_ABI_DT_RELR)(64bit)' },
    ];
    const index = withRelations({ requires, provides: [own] });
    const xml = text(rpmPrimaryXml([entry({ index, files: ['/usr/bin/acme', '/usr/share/acme'] })]));
    const section = /<rpm:requires>\n(.*)\n<\/rpm:requires>/s.exec(xml)?.[1] ?? '';
    expect(section.split('\n')).toEqual([
      '<rpm:entry name="/usr/share/acme"/>',
      '<rpm:entry name="bash"/>',
      '<rpm:entry name="bash" pre="1"/>',
      '<rpm:entry name="libc.so.6(GLIBC_2.34)(64bit)"/>',
      '<rpm:entry name="libc.so.6(GLIBC_ABI_DT_RELR)(64bit)"/>',
    ]);
  });

  it('écrit chacune des huit listes sous son nom, avec son contenu', () => {
    const kinds = ['provides', 'requires', 'conflicts', 'obsoletes'] as const;
    const weakKinds = ['suggests', 'enhances', 'recommends', 'supplements'] as const;
    const named = (name: string): RpmIndexRelation[] => [{ name }];
    const relations = {
      provides: named('p'),
      requires: named('r'),
      conflicts: named('c'),
      obsoletes: named('o'),
      suggests: named('s'),
      enhances: named('e'),
      recommends: named('rec'),
      supplements: named('sup'),
    };
    const xml = text(rpmPrimaryXml([entry({ index: withRelations(relations) })]));
    const lists = [...xml.matchAll(/<rpm:(\w+)>\n<rpm:entry name="(\w+)"\/>\n<\/rpm:\1>/g)];
    expect(lists.map(([, kind, name]) => [kind, name])).toEqual(
      [...kinds, ...weakKinds].map((kind) => [kind, relations[kind][0]?.name]),
    );
  });

  it.each([
    ['lt', 'LT'],
    ['le', 'LE'],
    ['eq', 'EQ'],
    ['ge', 'GE'],
    ['gt', 'GT'],
  ] as const)("écrit l'opérateur %s", (operator, flags) => {
    const index = withRelations({ conflicts: [{ name: 'a', operator, epoch: 3, version: '1', release: '2' }] });
    expect(text(rpmPrimaryXml([entry({ index })]))).toContain(
      `<rpm:entry name="a" flags="${flags}" epoch="3" ver="1" rel="2"/>`,
    );
  });

  it("n'écrit pas une liste de relations vidée par les filtres", () => {
    const index = withRelations({ requires: [{ name: 'rpmlib(X)' }] });
    expect(text(rpmPrimaryXml([entry({ index })]))).not.toContain('rpm:requires');
  });

  it.each<[string, Partial<RpmRepodataEntry>]>([
    ['nom', { control: { ...CONTROL, Name: 'a"b' } }],
    ['architecture', { control: { ...CONTROL, Arch: 'x/y' } }],
    ['version absente', { control: { Name: 'acme', Arch: 'noarch', Release: '1' } }],
    ['release absente', { control: { Name: 'acme', Arch: 'noarch', Version: '1' } }],
    ['epoch', { control: { ...CONTROL, Epoch: 'x' } }],
    ['empreinte', { digests: { sha256: 'A'.repeat(64) } }],
    ['taille', { size: 0 }],
    ['chemin qui remonte', { href: '../acme.rpm' }],
    ['chemin absolu', { href: '/acme.rpm' }],
    ['URL', { href: 'https://example.org/acme.rpm' }],
    ["données d'index absentes", { index: undefined }],
  ])('refuse une donnée relue invalide : %s', (_label, patch) => {
    expect(() => text(rpmPrimaryXml([entry(patch)]))).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
  });
});

describe('isPrimaryFile (cr_is_primary)', () => {
  it.each([
    ['/etc/acme.conf', true],
    ['/usr/bin/acme', true],
    ['/opt/acme/sbin/x', true],
    ['/usr/share/cabin/x', true],
    ['/usr/lib/sendmail', true],
    ['/usr/lib/sendmail2', false],
    ['/usr/bin', false],
    ['/etc', false],
    ['/usr/etc/x', false],
  ])('%s -> %s', (path, expected) => {
    expect(isPrimaryFile(path)).toBe(expected);
  });
});

describe('rpmFilelistsXml et rpmOtherXml', () => {
  const dates = (xml: string): (string | undefined)[] => [...xml.matchAll(/date="(\d+)"/g)].map((match) => match[1]);

  it('liste tous les fichiers, dossiers et fantômes typés', () => {
    const files = ['/srv/a & b', '/srv/d', '/srv/g'];
    const xml = text(rpmFilelistsXml([entry({ files, index: { ...INDEX, directories: [1], ghosts: [2] } })]));
    expect(xml).toContain('<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="1">');
    expect(xml).toContain(`<package pkgid="${'a'.repeat(64)}" name="acme" arch="noarch">
<version epoch="0" ver="1.2" rel="3.el9"/>
<file>/srv/a &amp; b</file>
<file type="dir">/srv/d</file>
<file type="ghost">/srv/g</file>
</package>`);
  });

  it('écrit les changelogs du plus ancien au plus récent, à des dates distinctes', () => {
    const changelogs = [
      { author: 'D <d@x>  ', time: 101, text: 'd' },
      { author: 'C', time: 100, text: 'c' },
      { author: 'B', time: 100, text: 'b' },
      { author: 'A', time: 50, text: 'a' },
    ];
    const xml = text(rpmOtherXml([entry({ index: { ...INDEX, changelogs } })]));
    expect(xml).toContain(`<changelog author="A" date="50">a</changelog>
<changelog author="B" date="100">b</changelog>
<changelog author="C" date="101">c</changelog>
<changelog author="D &lt;d@x&gt;" date="102">d</changelog>
`);
  });

  it('laisse telles quelles les dates de changelogs non triés, comme createrepo_c', () => {
    const changelogs = [
      { author: 'B', time: 50, text: 'b' },
      { author: 'A', time: 100, text: 'a' },
    ];
    expect(dates(text(rpmOtherXml([entry({ index: { ...INDEX, changelogs } })])))).toEqual(['100', '50']);
  });

  it('écrit un document valide pour un dépôt vide', () => {
    expect(text(rpmOtherXml([]))).toBe(`<?xml version="1.0" encoding="UTF-8"?>
<otherdata xmlns="http://linux.duke.edu/metadata/other" packages="0">
</otherdata>
`);
  });
});

describe('déterminisme (propriété)', () => {
  const entries = ['1.10', '1.9', '1.9~rc1'].flatMap((Version, position) =>
    ['x86_64', 'noarch'].map((Arch) =>
      entry({ control: { ...CONTROL, Version, Arch }, digests: { sha256: `${position}`.repeat(64) } }),
    ),
  );
  const generateAll = (list: readonly RpmRepodataEntry[]): string[] =>
    [rpmPrimaryXml, rpmFilelistsXml, rpmOtherXml].map((generate) => text(generate(list)));

  it('deux paquets de même version et de contenus différents sont rangés par empreinte', () => {
    const [first, second] = ['a', 'b'].map((digit) => entry({ digests: { sha256: digit.repeat(64) } }));
    if (first === undefined || second === undefined) throw new Error('paquets absents');
    const reference = generateAll([first, second]);
    expect([...(reference[1] ?? '').matchAll(/pkgid="(.)/g)].map((match) => match[1])).toEqual(['a', 'b']);
    expect(generateAll([second, first])).toEqual(reference);
  });

  it("l'ordre d'entrée ne change pas un octet, et les versions suivent rpmvercmp", async () => {
    const reference = generateAll(entries);
    const versions = [...(reference[1] ?? '').matchAll(/ ver="([^"]*)"/g)].map((match) => match[1]);
    expect(versions).toEqual(['1.9~rc1', '1.9~rc1', '1.9', '1.9', '1.10', '1.10']);
    await fc.assert(
      fc.property(fc.shuffledSubarray(entries, { minLength: entries.length }), (shuffled) => {
        expect(generateAll(shuffled)).toEqual(reference);
      }),
    );
  });
});
