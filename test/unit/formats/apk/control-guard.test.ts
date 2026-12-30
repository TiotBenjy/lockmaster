import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PKGINFO, pkginfoText } from '#test/fixtures/builders/apk.js';
import { buildTar, paxRecords, type TarSpec } from '#test/fixtures/builders/tar.js';
import { apkFromControl, apkWith, codeOf, datahash, pkginfo } from './control-header.helpers.js';

// Membre contrôle APK relu après un décalage de lecture (ADR-0017, décision 3) : un uploader qui forge le
// membre de signature (non signé, hors de C:) fait relire à apk une tranche du membre contrôle. Le membre
// tel qu'il sera publié n'offre donc ni seconde magie tar, ni ligne de .PKGINFO ou d'APKINDEX hors de
// .PKGINFO, ni octet nul dans .PKGINFO, ni lecture tronquée de .PKGINFO sans échec d'apk, ni en-tête ou
// valeur exécutable.

const script = (data: string): TarSpec => ({ path: '.post-install', data, mode: 0o755 });
const pkginfoWith = (text: string): TarSpec => ({ path: '.PKGINFO', data: text });
const defaultText = pkginfoText(DEFAULT_PKGINFO, datahash);

describe('membre contrôle APK : lectures décalées', () => {
  it('accepte un script ordinaire et un .PKGINFO écrit par abuild', async () => {
    const body = '#!/bin/sh\nset -e\ncase "$1" in\n  a) echo "x: y" ;;\nesac\naddgroup -S demo 2>/dev/null\nexit 0\n';
    expect(await codeOf(apkWith([pkginfo, script(body)]))).toBe('aucune erreur');
  });

  it.each([
    ['une magie ustar dans un script (tar caché)', script('#!/bin/sh\n# ustar\0\n')],
    ['une ligne de .PKGINFO dans un script', script('#!/bin/sh\npkgname = evil\n')],
    ['une ligne datahash dans un script', script(`#!/bin/sh\ndatahash = ${datahash}\n`)],
    ['une ligne d APKINDEX dans un script', script('#!/bin/sh\nC:Q1aGVsbG8gd29ybGQ=\n')],
  ])('refuse %s (FORMAT_INVALID)', async (_label, entry) => {
    expect(await codeOf(apkWith([pkginfo, entry]))).toBe('FORMAT_INVALID');
  });

  it.each([
    ['un octet nul dans un commentaire', `# \0\n${defaultText}`],
    ['datahash suivi d une autre ligne', `${defaultText}arch = x86_64\n`],
    ['datahash suivi d une ligne vide', `${defaultText}\n`],
    ['datahash suivi d un commentaire', `${defaultText}# fin\n`],
    ['datahash sans saut de ligne final', defaultText.slice(0, -1)],
    ['une substitution de commande', defaultText.replace('pkgdesc = ', 'pkgdesc = $(id) ')],
    ['un accent grave', defaultText.replace('pkgdesc = ', 'pkgdesc = `id` ')],
  ])('refuse un .PKGINFO avec %s (FORMAT_INVALID)', async (_label, text) => {
    expect(await codeOf(apkWith([pkginfoWith(text)]))).toBe('FORMAT_INVALID');
  });

  it.each([
    ['un lien non vide', 157, 'x'],
    ['un uname en majuscules', 265, 'Root'],
    ['une seconde magie dans gname', 297, 'aaaaaustar'],
  ])('refuse un en-tête suivant avec %s (FORMAT_INVALID)', async (_label, offset, bytes) => {
    // Script de 10 octets : l'en-tête de .PKGINFO commence à l'octet 1024.
    const tar = Buffer.from(buildTar([script('#!/bin/sh\n'), pkginfo], { endMarker: false }));
    tar.write(bytes, 1024 + offset, 'latin1');
    tar.fill(0x20, 1024 + 148, 1024 + 156);
    const sum = tar.subarray(1024, 1536).reduce((total, byte) => total + byte, 0);
    tar.write(`${sum.toString(8).padStart(6, '0')}\0 `, 1024 + 148, 8, 'latin1');
    expect(await codeOf(apkFromControl(tar))).toBe('FORMAT_INVALID');
  });

  it('propriété : un script sans magie ni ligne lisible comme .PKGINFO ou APKINDEX est accepté', async () => {
    const line = fc
      .string({ unit: fc.constantFrom(...' abcdefxyz0189-_=:#/"$\t'.split('')), maxLength: 40 })
      .filter((text) => !/^[a-z][a-z0-9_]* = /.test(text) && !/^[A-Za-z]:/.test(text) && !text.includes('ustar'));
    await fc.assert(
      fc.asyncProperty(fc.array(line, { maxLength: 12 }), async (lines) => {
        const body = `#!/bin/sh\n${lines.join('\n')}\n`;
        expect(await codeOf(apkWith([pkginfo, script(body)]))).toBe('aucune erreur');
      }),
      { numRuns: 100 },
    );
  });

  it('propriété : une magie ustar insérée n importe où dans un script est refusée', async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 300 }), fc.nat(), async (text, position) => {
        const at = position % (text.length + 1);
        const body = `#!/bin/sh\n${text.slice(0, at)}ustar${text.slice(at)}`;
        expect(await codeOf(apkWith([pkginfo, script(body)]))).toBe('FORMAT_INVALID');
      }),
      { numRuns: 100 },
    );
  });

  it('refuse une entrée avant .PKGINFO (ordre d abuild, FORMAT_INVALID)', async () => {
    expect(await codeOf(apkWith([script('#!/bin/sh\nexit 0\n'), pkginfo]))).toBe('FORMAT_INVALID');
  });
});

/** Membre contrôle `.PKGINFO` + script, avec `text` écrit dans le bourrage qui suit l'entrée n°`index`. */
function controlWithPadding(index: 0 | 1, text: string): Buffer {
  const scriptBody = '#!/bin/sh\nexit 0\n';
  const tar = Buffer.from(buildTar([pkginfo, script(scriptBody)], { endMarker: false }));
  const pkginfoLength = Buffer.byteLength(String(pkginfo.data));
  const scriptStart = 512 + Math.ceil(pkginfoLength / 512) * 512;
  const paddingStart = index === 0 ? 512 + pkginfoLength : scriptStart + 512 + scriptBody.length;
  tar.write(text, paddingStart, 'latin1');
  return tar;
}

describe('membre contrôle APK : octets hors des fichiers', () => {
  it.each([
    ['le bourrage de .PKGINFO', controlWithPadding(0, `\ndatahash = ${'0'.repeat(64)}\n`)],
    ['le bourrage d un script', controlWithPadding(1, '\nreplaces = busybox\n')],
    ['un octet quelconque du bourrage', controlWithPadding(1, 'x')],
  ])('refuse un octet non nul dans %s (FORMAT_INVALID)', async (_label, control) => {
    expect(await codeOf(apkFromControl(control))).toBe('FORMAT_INVALID');
  });

  const withPax = (records: Readonly<Record<string, string>>) =>
    apkWith([
      pkginfo,
      { path: 'PaxHeaders/.post-install', type: 'x', data: paxRecords(records) },
      script('#!/bin/sh\n'),
    ]);

  it('accepte les en-têtes pax d abuild (atime, ctime, mtime décimaux)', async () => {
    expect(await codeOf(withPax({ atime: '0', ctime: '0', mtime: '1700000000.5' }))).toBe('aucune erreur');
  });

  it('accepte un pax path ou size identique à l en-tête', async () => {
    expect(await codeOf(withPax({ path: '.post-install', size: '10' }))).toBe('aucune erreur');
  });

  it('refuse un octet non nul dans le bourrage d un en-tête pax (FORMAT_INVALID)', async () => {
    const records = paxRecords({ atime: '0' });
    const pax: TarSpec = { path: 'PaxHeaders/.post-install', type: 'x', data: records };
    const tar = Buffer.from(buildTar([pkginfo, pax, script('#!/bin/sh\n')], { endMarker: false }));
    const paxStart = 512 + Math.ceil(Buffer.byteLength(String(pkginfo.data)) / 512) * 512;
    tar.write('x', paxStart + 512 + records.length, 'latin1');
    expect(await codeOf(apkFromControl(tar))).toBe('FORMAT_INVALID');
  });

  it.each([
    ['un commentaire', { comment: `x\ndatahash = ${'0'.repeat(64)}` }],
    ['une valeur sur plusieurs lignes', { mtime: '1\ntriggers = /usr' }],
    ['un nom d utilisateur', { uname: 'root' }],
    ['une date non décimale', { mtime: 'demain' }],
  ])('refuse un en-tête pax avec %s (FORMAT_INVALID)', async (_label, records) => {
    expect(await codeOf(withPax(records))).toBe('FORMAT_INVALID');
  });
});
