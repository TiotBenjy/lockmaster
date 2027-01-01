// primary.xml, filelists.xml et other.xml comparés à ceux de createrepo_c sur les mêmes paquets (officiels
// et construits par rpmbuild), puis lus et utilisés par dnf. Les deux documents passent par le même
// analyseur XML (expat, par Python, dans le conteneur) : la comparaison porte sur le contenu relu, pas sur
// la mise en page. Écarts admis : ceux de docs/03 §3.3, neutralisés un par un ci-dessous.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const DOCUMENTS = ['primary', 'filelists', 'other'] as const;
type DocumentName = (typeof DOCUMENTS)[number];

/** Douze entrées, dont deux du même jour : bornées à dix, et rendues distinctes. */
const CHANGELOG = ['Fri Jan 12', 'Thu Jan 11', 'Thu Jan 11', 'Wed Jan 10', 'Tue Jan 09', 'Mon Jan 08']
  .concat(['Sun Jan 07', 'Sat Jan 06', 'Fri Jan 05', 'Thu Jan 04', 'Wed Jan 03', 'Tue Jan 02'])
  .map((day, index) => `* ${day} 2024 Zoé & Cie <zoe@example.org> - ${12 - index}\n- entrée <${index}> & "suite"\n`)
  .join('\n');

const SPEC = `Name: demo-index
Version: 2.0~rc1
Release: 3
Epoch: 1
Summary: Index <démo> & "guillemets"
License: MIT
URL: https://example.org/?a=1&b=2
Vendor: Société d'essai
Packager: Zoé <zoe@example.org>
BuildArch: noarch
Requires(pre): shadow-utils
Requires(post): coreutils >= 0:1.0-1
Requires: coreutils
Requires: (bash or zsh)
Requires: demo-virtuel = 3:1.5
Provides: demo-virtuel = 3:1.5
Provides: demo(a&b) = 1
Conflicts: demo-ancien < 1:2.0-1
Obsoletes: demo-legacy <= 1.0
Recommends: (demo-langue if langpacks-core-fr)
Suggests: demo-doc > 1
Supplements: demo-hote
Enhances: demo-outil
%description
Première ligne <b> & "suite".

  Ligne indentée.
%install
mkdir -p %{buildroot}/etc/demo %{buildroot}/opt/demo/bin %{buildroot}/srv/demo %{buildroot}/var/lib/demo
echo a > %{buildroot}/etc/demo/demo.conf
echo a > "%{buildroot}/opt/demo/bin/a&b"
echo a > "%{buildroot}/srv/demo/<c> \\"d\\" 'e'.txt"
echo a > "%{buildroot}/srv/demo/é.txt"
touch %{buildroot}/var/lib/demo/etat %{buildroot}/etc/demo/fantome
%pre
exit 0
%files
%dir /etc/demo
%config(noreplace) /etc/demo/demo.conf
%ghost /etc/demo/fantome
/opt/demo
/srv/demo
%dir /var/lib/demo
%ghost /var/lib/demo/etat
%changelog
${CHANGELOG}`;

const SETUP = `set -e
dnf -y -q install dnf-plugins-core rpm-build createrepo_c >/dev/null
mkdir -p /reference /build
dnf -q download --arch x86_64,noarch --destdir /reference bash setup filesystem autofs tzdata libzstd passwd iputils >/dev/null
cat > /build/demo.spec
rpmbuild -bb --quiet --define '_topdir /build' --define '_changelog_trimage 0' --define '_changelog_trimtime 0' \\
  /build/demo.spec >&2
cp /build/RPMS/noarch/*.rpm /reference/
cp -r /reference /ours
mkdir /ours/repodata
createrepo_c -q --general-compress-type=gz /reference
for name in primary filelists other; do zcat /reference/repodata/*-$name.xml.gz > /tmp/$name.xml; done`;

/** Document relu : [nom, attributs, texte, enfants] ; le texte d'un élément à enfants n'est que mise en page. */
const READ_XML = `import json, sys
import xml.etree.ElementTree as ET
def read(element):
    children = [read(child) for child in element]
    return [element.tag, dict(element.attrib), '' if children else (element.text or ''), children]
json.dump(read(ET.parse(sys.argv[1]).getroot()), sys.stdout)`;

const WRITE_REPOMD = `import hashlib
entries = ''
for name in ('primary', 'filelists', 'other'):
    data = open('/ours/repodata/%s.xml' % name, 'rb').read()
    entries += '<data type="%s"><checksum type="sha256">%s</checksum><location href="repodata/%s.xml"/><timestamp>1</timestamp><size>%d</size></data>' % (name, hashlib.sha256(data).hexdigest(), name, len(data))
open('/ours/repodata/repomd.xml', 'w').write('<?xml version="1.0" encoding="UTF-8"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision>%s</repomd>' % entries)`;

type XmlNode = [tag: string, attributes: Record<string, string>, text: string, children: XmlNode[]];

const localName = (node: XmlNode): string => node[0].replace(/^\{.*\}/, '');
const childrenNamed = (node: XmlNode | undefined, name: string): XmlNode[] =>
  (node?.[3] ?? []).filter((child) => localName(child) === name);
const childNamed = (node: XmlNode | undefined, name: string): XmlNode | undefined => childrenNamed(node, name)[0];

/** Paquets triés par empreinte : createrepo_c les écrit dans l'ordre des fichiers, nous par nom et version. */
function packagesOf(root: XmlNode): XmlNode[] {
  const key = (node: XmlNode): string => node[1]['pkgid'] ?? childNamed(node, 'checksum')?.[2] ?? '';
  return [...root[3]].sort((a, b) => (key(a) < key(b) ? -1 : 1));
}

const isLibc = (node: XmlNode): boolean => (node[1]['name'] ?? '').startsWith('libc.so.6');

/** Dépendances d'un paquet, entrées de libc.so.6 à part. */
function requiresOf(pkg: XmlNode): { libc: string[]; others: XmlNode[] } {
  const entries = childNamed(childNamed(pkg, 'format'), 'requires')?.[3] ?? [];
  return {
    libc: entries.filter(isLibc).map((entry) => JSON.stringify(entry)),
    others: entries.filter((entry) => !isLibc(entry)),
  };
}

/** Retire ce qui diffère par choix : `time file` et la liste des dépendances, comparée à part. */
function withoutKnownDifferences(node: XmlNode): XmlNode {
  const [tag, attributes, text, children] = node;
  if (localName(node) === 'time') return [tag, { build: attributes['build'] ?? '' }, text, children];
  const kept = children.filter((child) => localName(child) !== 'requires');
  return [tag, attributes, text, kept.map(withoutKnownDifferences)];
}

/** createrepo_c 0.20 (Rocky 9) ignore %pretrans et %posttrans dans `pre` : comparaison sans cet attribut. */
function namesWithoutPre(entries: XmlNode[]): string[] {
  const names = entries.map(([tag, { pre: _pre, ...attributes }]) => JSON.stringify([tag, attributes]));
  return [...new Set(names)].sort();
}

describe.each(['ROCKY_9', 'ROCKY_10'])('repodata comparé à createrepo_c et lu par dnf (%s)', (image) => {
  let container: Container | undefined;
  const ours = new Map<DocumentName, XmlNode>();
  const reference = new Map<DocumentName, XmlNode>();

  function documents(name: DocumentName): { ours: XmlNode; reference: XmlNode } {
    const [mine, theirs] = [ours.get(name), reference.get(name)];
    if (mine === undefined || theirs === undefined) throw new Error('documents non préparés');
    return { ours: mine, reference: theirs };
  }

  async function entryFor(box: Container, href: string): Promise<RpmRepodataEntry> {
    const parsed = await parseRpm(new BufferSource(await box.read(`/reference/${href}`)), { limits: DEFAULT_LIMITS });
    const { index, files, control, digests, size } = parsed;
    if (index === undefined || files === undefined) throw new Error(`${href} : données d'index absentes`);
    return { index, files, control, digests, size, href };
  }

  beforeAll(async () => {
    const box = await startContainer(pinnedImage(image));
    container = box;
    await box.sh(SETUP, SPEC);
    await box.sh('cat > /tmp/read.py', READ_XML);
    await box.sh('cat > /tmp/repomd.py', WRITE_REPOMD);
    const names = (await box.sh('cd /reference && ls *.rpm')).trim().split('\n');
    const entries: RpmRepodataEntry[] = [];
    for (const href of names) entries.push(await entryFor(box, href));
    const generated = {
      primary: rpmPrimaryXml(entries),
      filelists: rpmFilelistsXml(entries),
      other: rpmOtherXml(entries),
    };
    for (const name of DOCUMENTS) {
      await box.sh(`cat > /ours/repodata/${name}.xml`, [...generated[name]].join(''));
      ours.set(name, JSON.parse(await box.sh(`python3 -I /tmp/read.py /ours/repodata/${name}.xml`)));
      reference.set(name, JSON.parse(await box.sh(`python3 -I /tmp/read.py /tmp/${name}.xml`)));
    }
    await box.sh('python3 -I /tmp/repomd.py');
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await container?.stop();
  });

  it.each(DOCUMENTS)('%s.xml : même racine et mêmes paquets, aux écarts documentés près', (name) => {
    const { ours: mine, reference: theirs } = documents(name);
    expect([mine[0], mine[1]]).toEqual([theirs[0], theirs[1]]);
    expect(theirs[3].length).toBeGreaterThanOrEqual(9);
    expect(packagesOf(mine).map(withoutKnownDifferences)).toEqual(packagesOf(theirs).map(withoutKnownDifferences));
  });

  it('primary.xml : mêmes dépendances, sans perdre de symbole de libc.so.6', () => {
    const { ours: mine, reference: theirs } = documents('primary');
    const pairs = packagesOf(mine).map((pkg, index) => [pkg, packagesOf(theirs)[index]] as const);
    for (const [pkg, expected] of pairs) {
      if (expected === undefined) throw new Error('paquet absent de la référence');
      const [actual, wanted] = [requiresOf(pkg), requiresOf(expected)];
      if (image === 'ROCKY_9') expect(namesWithoutPre(actual.others)).toEqual(namesWithoutPre(wanted.others));
      else expect(actual.others).toEqual(wanted.others);
      expect(actual.libc).toEqual(expect.arrayContaining(wanted.libc));
    }
  });

  it('décrit le paquet construit : pre, fantômes, fichiers primaires, dix changelogs', () => {
    const find = (name: DocumentName): XmlNode | undefined =>
      documents(name).ours[3].find((pkg) => (pkg[1]['name'] ?? childNamed(pkg, 'name')?.[2]) === 'demo-index');
    const primary = find('primary');
    if (primary === undefined) throw new Error('demo-index absent');
    expect(childNamed(primary, 'version')?.[1]).toEqual({ epoch: '1', ver: '2.0~rc1', rel: '3' });
    const requires = requiresOf(primary).others.map((entry) => entry[1]);
    expect(requires).toContainEqual({ name: 'shadow-utils', pre: '1' });
    expect(requires).toContainEqual({ name: 'coreutils', flags: 'GE', epoch: '0', ver: '1.0', rel: '1', pre: '1' });
    expect(requires).toContainEqual({ name: '(bash or zsh)' });
    expect(requires.map((entry) => entry['name'])).not.toContain('demo-virtuel');
    const files = childrenNamed(childNamed(primary, 'format'), 'file').map(([, type, text]) => [text, type['type']]);
    expect(files).toEqual([
      ['/etc/demo', 'dir'],
      ['/etc/demo/demo.conf', undefined],
      ['/etc/demo/fantome', 'ghost'],
      ['/opt/demo/bin/a&b', undefined],
    ]);
    const listed = childrenNamed(find('filelists'), 'file').map((file) => file[2]);
    expect(listed).toContain(`/srv/demo/<c> "d" 'e'.txt`);
    expect(listed).toContain('/srv/demo/é.txt');
    const dates = childrenNamed(find('other'), 'changelog').map((entry) => entry[1]['date']);
    expect(new Set(dates).size).toBe(10);
  });

  it('écrit le dossier / de filesystem comme createrepo_c : dans filelists.xml, pas dans primary.xml', () => {
    const rootIn = (root: XmlNode, name: DocumentName): XmlNode[] => {
      const pkg = root[3].find((node) => (node[1]['name'] ?? childNamed(node, 'name')?.[2]) === 'filesystem');
      if (pkg === undefined) throw new Error('filesystem absent');
      const files = childrenNamed(name === 'primary' ? childNamed(pkg, 'format') : pkg, 'file');
      return files.filter((file) => file[2] === '/');
    };
    for (const document of [documents('filelists').ours, documents('filelists').reference]) {
      expect(rootIn(document, 'filelists').map((file) => file[1])).toEqual([{ type: 'dir' }]);
    }
    for (const document of [documents('primary').ours, documents('primary').reference]) {
      expect(rootIn(document, 'primary')).toEqual([]);
    }
  });

  it('dnf lit les deux dépôts de la même façon, et installe depuis le nôtre', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    const query = (directory: string, options: string): string =>
      `dnf -q --disablerepo='*' --repofrompath=essai,file://${directory} --enablerepo=essai repoquery ${options}`;
    const fields = "--qf '%{name}|%{evr}|%{arch}|%{location}|%{summary}|%{buildtime}|%{installsize}|%{sourcerpm}\\n'";
    for (const options of [
      fields,
      '--list',
      '--provides',
      '--recommends',
      '--conflicts',
      '--obsoletes',
      '--changelogs',
    ]) {
      const mine = await container.sh(query('/ours', options));
      expect(mine.trim()).not.toBe('');
      expect(mine).toBe(await container.sh(query('/reference', options)));
    }
    await container.sh(
      'dnf -y -q --nogpgcheck --repofrompath=essai,file:///ours --setopt=install_weak_deps=0 install demo-index >&2',
    );
    expect(await container.sh("rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' demo-index")).toBe('1:2.0~rc1-3');
  });
});
