import { describe, expect, it } from 'vitest';
import { FormatError } from '#formats/common/errors.js';
import { readRepomd, repodataFileName, writeRepomd } from '#formats/rpm/repomd.js';
import type { Repomd, RepomdFile } from '#formats/rpm/repomd.types.js';

const file = (digit: string, size: number): RepomdFile => ({
  sha256: digit.repeat(64),
  size,
  openSha256: 'f'.repeat(64),
  openSize: size * 10,
  timestamp: 1_798_816_363,
});
const REPOMD: Repomd = {
  revision: 1_798_816_363,
  data: { primary: file('a', 537), filelists: file('b', 250), other: file('c', 241) },
};

/** Forme attendue écrite en clair : celle de createrepo_c 0.20 (Rocky 9) et 1.1 (Rocky 10). */
const dataBlock = (type: string, digit: string, size: number) => `  <data type="${type}">
    <checksum type="sha256">${digit.repeat(64)}</checksum>
    <open-checksum type="sha256">${'f'.repeat(64)}</open-checksum>
    <location href="repodata/${digit.repeat(64)}-${type}.xml.gz"/>
    <timestamp>1798816363</timestamp>
    <size>${size}</size>
    <open-size>${size}0</open-size>
  </data>
`;
const TEXT = `<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>1798816363</revision>
${dataBlock('primary', 'a', 537)}${dataBlock('filelists', 'b', 250)}${dataBlock('other', 'c', 241)}</repomd>
`;

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return error instanceof FormatError ? error.code : String(error);
  }
}

describe('repomd.xml : générateur', () => {
  it('écrit la révision puis primary, filelists et other, quel que soit l ordre reçu', () => {
    expect(writeRepomd(REPOMD)).toBe(TEXT);
    const { primary, filelists, other } = REPOMD.data;
    expect(writeRepomd({ ...REPOMD, data: { other, filelists, primary } })).toBe(TEXT);
  });

  it('nomme chaque fichier par son empreinte compressée', () => {
    expect(repodataFileName('primary', 'a'.repeat(64))).toBe(`${'a'.repeat(64)}-primary.xml.gz`);
  });

  it.each<[string, Partial<RepomdFile>]>([
    ['empreinte en majuscules', { sha256: 'A'.repeat(64) }],
    ['empreinte trop courte', { openSha256: 'a'.repeat(63) }],
    ['empreinte avec balise', { sha256: `${'a'.repeat(62)}"/` }],
    ['taille négative', { size: -1 }],
    ['taille non entière', { openSize: 1.5 }],
    ['horodatage non sûr', { timestamp: 2 ** 53 }],
  ])('refuse une valeur invalide : %s', (_label, change) => {
    const data = { ...REPOMD.data, filelists: { ...REPOMD.data.filelists, ...change } };
    expect(codeOf(() => writeRepomd({ ...REPOMD, data }))).toBe('FORMAT_INVALID');
  });

  it('refuse une révision invalide', () => {
    expect(codeOf(() => writeRepomd({ ...REPOMD, revision: -1 }))).toBe('FORMAT_INVALID');
    expect(codeOf(() => writeRepomd({ ...REPOMD, revision: Number.NaN }))).toBe('FORMAT_INVALID');
  });
});

describe('repomd.xml : lecteur strict', () => {
  it('relit la forme canonique', () => {
    expect(readRepomd(TEXT)).toEqual(REPOMD);
  });

  const withoutOther = TEXT.replace(dataBlock('other', 'c', 241), '');
  it.each([
    ['DOCTYPE', TEXT.replace('?>\n', '?>\n<!DOCTYPE repomd [<!ENTITY x "y">]>\n')],
    ['commentaire', TEXT.replace('</repomd>', '<!-- x --></repomd>')],
    ['entité', TEXT.replace('<size>537', '<size>&#53;37')],
    ['élément inattendu', TEXT.replace('  <data type="primary">', '  <tags/>\n  <data type="primary">')],
    ['type de data inattendu', TEXT.replace('</repomd>', `${dataBlock('updateinfo', 'd', 1)}</repomd>`)],
    ['type répété', TEXT.replace('</repomd>', `${dataBlock('primary', 'd', 1)}</repomd>`)],
    ['type manquant', withoutOther],
    [
      'ordre différent',
      withoutOther.replace('  <data type="primary">', `${dataBlock('other', 'c', 241)}  <data type="primary">`),
    ],
    ['adresse étrangère', TEXT.replace('href="repodata/a', 'href="https://example.org/a')],
    ['adresse d une autre empreinte', TEXT.replace(`repodata/${'a'.repeat(64)}`, `repodata/${'d'.repeat(64)}`)],
    ['xml:base', TEXT.replace('<location href', '<location xml:base="https://example.org/" href')],
    ['zéro de tête', TEXT.replace('<size>537', '<size>0537')],
    ['taille hors des entiers sûrs', TEXT.replace('<size>537<', '<size>9999999999999999<')],
    ['révision absente', TEXT.replace('  <revision>1798816363</revision>\n', '')],
    ['fins de ligne CRLF', TEXT.replaceAll('\n', '\r\n')],
    ['octets après la fin', `${TEXT}\n`],
    ['marque d ordre des octets', `\ufeff${TEXT}`],
    ['empreinte sha1', TEXT.replace('checksum type="sha256"', 'checksum type="sha"')],
    ['texte vide', ''],
    ['texte démesuré', TEXT + ' '.repeat(64 * 1024)],
  ])('refuse : %s', (_label, text) => {
    expect(codeOf(() => readRepomd(text))).toMatch(/^FORMAT_(INVALID|LIMIT_EXCEEDED)$/);
  });
});
