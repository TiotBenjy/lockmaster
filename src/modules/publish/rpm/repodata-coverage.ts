import { createHash } from 'node:crypto';
import { createGunzip } from 'node:zlib';
import { LockmasterError } from '#domain/errors.js';
import { readRepomd, repodataFileName } from '#formats/rpm/repomd.js';
import type { RepomdDataType } from '#formats/rpm/repomd.types.js';
import { belongsToIndex } from '../index-packages.js';
import { repodataDirectory } from './generation.js';

// La signature d'une génération RPM ne porte que sur les repomd.xml : primary, filelists et other ne sont
// authentifiés que par les empreintes qu'il liste. Ce contrôle relie les fichiers d'une architecture à son
// repomd.xml signé.

const TYPES: readonly RepomdDataType[] = ['primary', 'filelists', 'other'];
/** Fichier nommé par son contenu, courant ou d'une génération précédente (donc absent du repomd.xml). */
const NAMED_BY_CONTENT = /^([0-9a-f]{64})-(?:primary|filelists|other)\.xml\.gz$/;
/** Ligne écrite par src/formats/rpm/repodata.ts ; `<` est échappé dans tout autre texte. */
const ARCH_LINE = /^<arch>(.*)<\/arch>$/gm;

export const REPOMD_FILE = 'repomd.xml';
export const REPOMD_SIGNATURE_FILE = 'repomd.xml.asc';

export const stagingInvalid = (reason: string) => new LockmasterError('PUBLISH_STAGING_INVALID', reason);

/** Fichiers du dossier repodata/ de chaque architecture, par nom ; lève pour tout fichier placé ailleurs. */
export function repodataByArchitecture(
  files: ReadonlyMap<string, Uint8Array>,
  archs: readonly string[],
): Map<string, Map<string, Uint8Array>> {
  const byArch = new Map<string, Map<string, Uint8Array>>();
  for (const arch of archs) byArch.set(arch, new Map());
  for (const [path, data] of files) {
    const [arch = '', ...rest] = path.split('/');
    const name = rest.at(-1) ?? '';
    const directory = byArch.get(arch);
    if (directory === undefined || path !== `${repodataDirectory(arch)}/${name}`) {
      throw stagingInvalid(`fichier inattendu ${path}`);
    }
    directory.set(name, data);
  }
  return byArch;
}

/**
 * Lève sauf si les trois fichiers listés par repomd.xml sont présents à l'identique, si tout autre fichier porte
 * l'empreinte de son contenu, et si primary.xml ne décrit que des paquets de l'architecture.
 */
export async function assertRepodataCovered(arch: string, files: ReadonlyMap<string, Uint8Array>): Promise<void> {
  for (const [name, data] of files) {
    if (name === REPOMD_FILE || name === REPOMD_SIGNATURE_FILE) continue;
    const expected = NAMED_BY_CONTENT.exec(name)?.[1];
    if (expected === undefined) throw stagingInvalid(`fichier inattendu ${repodataDirectory(arch)}/${name}`);
    const actual = createHash('sha256').update(data).digest('hex');
    if (actual !== expected) throw stagingInvalid(`index ${arch} ${name} différent de son nom`);
  }
  const { data } = readRepomd(new TextDecoder().decode(files.get(REPOMD_FILE)));
  for (const type of TYPES) {
    // Le nom porte l'empreinte vérifiée ci-dessus : même nom, même contenu.
    const listed = files.get(repodataFileName(type, data[type].sha256));
    if (listed?.length !== data[type].size) throw stagingInvalid(`index ${arch} : ${type} absent ou de taille fausse`);
  }
  const primary = files.get(repodataFileName('primary', data.primary.sha256)) ?? new Uint8Array();
  await assertPackagesOfArchitecture(primary, arch);
}

/**
 * La clé signe toutes les architectures du dépôt, et rien dans repomd.xml ne dit laquelle : seuls les `arch` des
 * paquets le montrent. Un index vide, ou venu d'un autre canal de la même architecture, n'est donc pas détecté.
 */
async function assertPackagesOfArchitecture(primary: Uint8Array, arch: string): Promise<void> {
  for await (const lines of decompressedLines(primary, arch)) {
    for (const [, listed = ''] of lines.matchAll(ARCH_LINE)) {
      if (!belongsToIndex(listed, arch)) throw stagingInvalid(`index ${arch} d'une autre architecture`);
    }
  }
}

/** Lignes entières, par morceaux : primary.xml n'est jamais tenu en entier une fois décompressé. */
async function* decompressedLines(data: Uint8Array, arch: string): AsyncGenerator<string> {
  const gunzip = createGunzip();
  gunzip.end(data);
  let partial = '';
  try {
    for await (const chunk of gunzip) {
      const text = partial + (chunk as Buffer).toString('latin1');
      const end = text.lastIndexOf('\n') + 1;
      yield text.slice(0, end);
      partial = text.slice(end);
    }
  } catch (error) {
    if (error instanceof LockmasterError) throw error;
    throw stagingInvalid(`index ${arch} : primary illisible`);
  }
  yield partial;
}
