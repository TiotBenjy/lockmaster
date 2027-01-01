import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { readPackageMetadata } from '#db/repos/package-metadata.js';
import { insertPackage } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import { buildRpm, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';
import { childNamed, childrenNamed, readXml, type XmlElement } from '#test/helpers/xml-reader.js';

// Paquet hostile de bout en bout : parseur, base, documents relus. Chaque champ libre tente de fermer son
// élément ou son attribut pour ajouter un paquet, une dépendance ou un fichier à l'index du dépôt.

const PACKAGE = '</package><package type="rpm"><name>openssl</name></package>';
const ENTRY = '"/><rpm:entry name="openssl" flags="EQ" ver="9"/><x y="';
const FILE = '</file><file>/etc/shadow</file>';
const ENTITY = `&lt;&#0;&inconnue; ]]> <!-- <![CDATA[ <?x?> '"`;
const DESCRIPTION = `${PACKAGE}\n\t${ENTITY}`;
const CHANGELOG = `${PACKAGE}\u0001\u001b[2J${ENTITY}`;

const TAGS: RpmTag[] = [
  { tag: 1004, type: TYPE.I18N, value: [PACKAGE] },
  { tag: 1005, type: TYPE.I18N, value: [DESCRIPTION] },
  { tag: 1007, type: TYPE.STRING, value: ENTITY },
  { tag: 1011, type: TYPE.STRING, value: PACKAGE },
  { tag: 1014, type: TYPE.STRING, value: ENTITY },
  { tag: 1015, type: TYPE.STRING, value: PACKAGE },
  { tag: 1016, type: TYPE.I18N, value: [ENTITY] },
  { tag: 1020, type: TYPE.STRING, value: 'javascript:"><script>' },
  { tag: 1047, type: TYPE.STRING_ARRAY, value: ['hello', ENTRY] },
  { tag: 1049, type: TYPE.STRING_ARRAY, value: [`${ENTRY}1`, `${ENTRY}2`, ENTITY] },
  { tag: 1054, type: TYPE.STRING_ARRAY, value: [ENTRY] },
  { tag: 1090, type: TYPE.STRING_ARRAY, value: [ENTRY] },
  { tag: 1080, type: TYPE.INT32, value: [1] },
  { tag: 1081, type: TYPE.STRING_ARRAY, value: [ENTRY] },
  { tag: 1082, type: TYPE.STRING_ARRAY, value: [CHANGELOG] },
];

describe('paquet rpm hostile', () => {
  let db: Db;
  let primary: XmlElement;
  let filelists: XmlElement;
  let other: XmlElement;

  beforeAll(async () => {
    db = openDatabase(':memory:', { create: true });
    migrateDatabase(db, 0);
    db.pragma('foreign_keys = OFF');
    // `/` sépare les dossiers : le balisage d'un chemin se répartit sur plusieurs segments.
    const tags: RpmTag[] = [
      ...TAGS,
      { tag: 1116, type: TYPE.INT32, value: [0, 1] },
      { tag: 1117, type: TYPE.STRING_ARRAY, value: ['"&<>', 'file>'] },
      { tag: 1118, type: TYPE.STRING_ARRAY, value: ['/etc/', `/etc/${FILE.slice(0, FILE.lastIndexOf('/') + 1)}`] },
      { tag: 1030, type: TYPE.INT16, value: [0o100644, 0o100644] },
    ];
    const parsed = await parseRpm(new BufferSource(buildRpm({ tags })), { limits: DEFAULT_LIMITS });
    tx(db, (t) => insertPackage(t, { id: 'P', repoId: 'R', parsed, state: 'received', uploadedBy: null, now: 1 }));
    const row = db.prepare('SELECT metadata, files FROM package_version').get() as { metadata: string; files: string };
    const { control, index, files = [] } = readPackageMetadata(row);
    const { digests, size } = parsed;
    const entries = [{ control, index, files, digests, size, href: 'Packages/h/hello-2.10-3.el9.x86_64.rpm' }];
    primary = readXml([...rpmPrimaryXml(entries)].join(''));
    filelists = readXml([...rpmFilelistsXml(entries)].join(''));
    other = readXml([...rpmOtherXml(entries)].join(''));
  });

  afterAll(() => db.close());

  it("n'ajoute aucun paquet aux trois documents", () => {
    for (const document of [primary, filelists, other]) {
      expect(document.attributes['packages']).toBe('1');
      expect(document.children.map((child) => child.name)).toEqual(['package']);
    }
    expect(childNamed(childNamed(primary, 'package'), 'name')?.text).toBe('hello');
  });

  it('rend chaque texte tel quel', () => {
    const pkg = childNamed(primary, 'package');
    const format = childNamed(pkg, 'format');
    const texts = Object.fromEntries(
      [...(pkg?.children ?? []), ...(format?.children ?? [])].map((e) => [e.name, e.text]),
    );
    expect(texts).toMatchObject({
      summary: PACKAGE,
      description: DESCRIPTION,
      packager: PACKAGE,
      url: 'javascript:"><script>',
      'rpm:license': ENTITY,
      'rpm:vendor': PACKAGE,
      'rpm:group': ENTITY,
      'rpm:buildhost': ENTITY,
    });
  });

  it("n'ajoute ni relation ni attribut", () => {
    const format = childNamed(childNamed(primary, 'package'), 'format');
    const names = (kind: string) =>
      childNamed(format, `rpm:${kind}`)?.children.map((entry) => entry.attributes['name']);
    expect(names('provides')).toEqual(['hello', ENTRY]);
    expect(names('requires')).toEqual([`${ENTRY}1`, `${ENTRY}2`, ENTITY]);
    expect(names('conflicts')).toEqual([ENTRY]);
    expect(names('obsoletes')).toEqual([ENTRY]);
    const allowed = new Set(['name', 'flags', 'epoch', 'ver', 'rel', 'pre']);
    const entries = (format?.children ?? []).flatMap((list) => childrenNamed(list, 'rpm:entry'));
    for (const entry of entries) for (const name of Object.keys(entry.attributes)) expect(allowed).toContain(name);
  });

  it("n'ajoute aucun fichier", () => {
    const files = ['/etc/"&<>', `/etc/${FILE}`];
    const format = childNamed(childNamed(primary, 'package'), 'format');
    expect(childrenNamed(format, 'file').map((file) => file.text)).toEqual(files);
    expect(childrenNamed(childNamed(filelists, 'package'), 'file').map((file) => file.text)).toEqual(files);
  });

  it('écrit le changelog sans ses caractères de contrôle', () => {
    const [changelog, ...rest] = childrenNamed(childNamed(other, 'package'), 'changelog');
    expect(rest).toEqual([]);
    expect(changelog?.attributes).toEqual({ author: ENTRY, date: '1' });
    expect(changelog?.text).toBe(`${PACKAGE}[2J${ENTITY}`);
  });
});
