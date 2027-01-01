// repomd.xml : générateur et lecteur strict. La forme est celle de createrepo_c 0.20 (Rocky 9) et 1.1
// (Rocky 10), à l'octet près (test/e2e/publish/signer-rpm.test.ts). Le lecteur n'est pas un lecteur XML :
// il relève les valeurs, réécrit le document et exige l'égalité. DOCTYPE, entité, commentaire, attribut ou
// élément en plus n'ont donc aucune place dans un repomd.xml que le signataire accepte (ADR-0009).

import { FormatError } from '../common/errors.js';
import type { Repomd, RepomdDataType, RepomdFile } from './repomd.types.js';

/** Fichiers listés, dans l'ordre d'écriture : liste fermée, commune au générateur et au lecteur. */
const DATA_FILES: readonly { readonly type: RepomdDataType; readonly suffix: string }[] = [
  { type: 'primary', suffix: 'primary.xml.gz' },
  { type: 'filelists', suffix: 'filelists.xml.gz' },
  { type: 'other', suffix: 'other.xml.gz' },
];
/** Un repomd.xml canonique fait moins de 3 Kio. */
export const MAX_REPOMD_LENGTH = 64 * 1024;

const SHA256 = /^[0-9a-f]{64}$/;
const REVISION = /<revision>(\d{1,16})<\/revision>/;
/** Valeurs d'un élément `data`, dans l'ordre d'écriture de `dataElement`. */
const DATA_VALUES = new RegExp(
  [
    '^ {4}<checksum type="sha256">(?<sha256>[0-9a-f]{64})</checksum>',
    ' {4}<open-checksum type="sha256">(?<openSha256>[0-9a-f]{64})</open-checksum>',
    ' {4}<location href="[^"\\n]{1,200}"/>',
    ' {4}<timestamp>(?<timestamp>\\d{1,16})</timestamp>',
    ' {4}<size>(?<size>\\d{1,16})</size>',
    ' {4}<open-size>(?<openSize>\\d{1,16})</open-size>\\n',
  ].join('\\n'),
);

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `repomd.xml : ${reason}`);

function suffixOf(type: RepomdDataType): string {
  const entry = DATA_FILES.find((candidate) => candidate.type === type);
  if (entry === undefined) throw invalid('type de données inconnu');
  return entry.suffix;
}

/** Nom d'un fichier de repodata/ : `<sha256 du fichier compressé>-<type>.xml.gz`. */
export function repodataFileName(type: RepomdDataType, sha256: string): string {
  return `${checkedSha256(sha256)}-${suffixOf(type)}`;
}

function checkedSha256(value: string): string {
  if (!SHA256.test(value)) throw invalid('empreinte SHA-256 mal formée');
  return value;
}

function checkedCount(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) throw invalid('entier positif attendu');
  return value;
}

function dataElement(type: RepomdDataType, file: RepomdFile): string {
  return [
    `  <data type="${type}">`,
    `    <checksum type="sha256">${checkedSha256(file.sha256)}</checksum>`,
    `    <open-checksum type="sha256">${checkedSha256(file.openSha256)}</open-checksum>`,
    `    <location href="repodata/${repodataFileName(type, file.sha256)}"/>`,
    `    <timestamp>${checkedCount(file.timestamp)}</timestamp>`,
    `    <size>${checkedCount(file.size)}</size>`,
    `    <open-size>${checkedCount(file.openSize)}</open-size>`,
    '  </data>',
  ].join('\n');
}

export function writeRepomd(repomd: Repomd): string {
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">',
    `  <revision>${checkedCount(repomd.revision)}</revision>`,
    ...DATA_FILES.map(({ type }) => dataElement(type, repomd.data[type])),
    '</repomd>',
  ];
  return `${lines.join('\n')}\n`;
}

function readDataElement(text: string, type: RepomdDataType): RepomdFile {
  const opening = `<data type="${type}">\n`;
  const start = text.indexOf(opening);
  if (start < 0) throw invalid(`élément data ${type} absent`);
  const values = DATA_VALUES.exec(text.slice(start + opening.length))?.groups;
  if (values === undefined) throw invalid(`élément data ${type} mal formé`);
  return {
    sha256: String(values['sha256']),
    size: Number(values['size']),
    openSha256: String(values['openSha256']),
    openSize: Number(values['openSize']),
    timestamp: Number(values['timestamp']),
  };
}

/** Lit un repomd.xml canonique ; tout texte que `writeRepomd` n'aurait pas écrit tel quel est refusé. */
export function readRepomd(text: string): Repomd {
  if (text.length > MAX_REPOMD_LENGTH) throw new FormatError('FORMAT_LIMIT_EXCEEDED', 'repomd.xml trop grand');
  const revision = REVISION.exec(text)?.[1];
  if (revision === undefined) throw invalid('révision absente');
  const repomd: Repomd = {
    revision: Number(revision),
    data: {
      primary: readDataElement(text, 'primary'),
      filelists: readDataElement(text, 'filelists'),
      other: readDataElement(text, 'other'),
    },
  };
  // Seule garantie de forme : les extractions ci-dessus ne disent rien de ce qu'elles n'ont pas lu.
  if (writeRepomd(repomd) !== text) throw invalid('hors de sa forme canonique');
  return repomd;
}
