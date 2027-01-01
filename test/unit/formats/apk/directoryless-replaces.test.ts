import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';
import type { TarSpec } from '#test/fixtures/builders/tar.js';

// apk ne vide le tampon où il écrit `replaces` qu'au premier dossier d'un paquet (docs/03 §4.3). Sans dossier, les
// `replaces` de plusieurs paquets s'additionnent et tronquent la base du client : leur borne est plus basse.
// Chaque cas ci-dessous a été mesuré avec les vrais apk 2.14.4 et 2.14.12.

const options = { limits: DEFAULT_LIMITS };
const AT_LIMIT = 'a'.repeat(64);
const OVER_LIMIT = 'a'.repeat(65);

function packageWith(replaces: readonly string[], dataFiles: readonly TarSpec[]): BufferSource {
  const base = DEFAULT_PKGINFO.filter(([name]) => name !== 'replaces');
  const lines = replaces.map((value) => ['replaces', value] as const);
  return new BufferSource(buildApk({ pkginfo: [...base, ...lines], dataFiles }));
}

async function inspect(source: BufferSource): Promise<string> {
  // La lecture du .PKGINFO seul ne sait rien des dossiers : elle accepte le paquet.
  await apkFormat.parse(source, options);
  try {
    for await (const stream of apkFormat.innerStreams(source, options)) {
      for await (const _chunk of stream.data) {
        // Lecture complète du flux, comme l'antivirus.
      }
    }
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

const directory = (path: string): TarSpec => ({ path, type: '5', mode: 0o755 });
const file = (path: string, type = '0'): TarSpec => ({ path, type, data: 'x' });

describe("replaces d'un paquet apk sans dossier", () => {
  it.each<[string, TarSpec[]]>([
    ['aucun fichier', []],
    ['fichier .dummy', [file('.dummy')]],
    ['dossier ./', [directory('./')]],
    ['dossier ./usr/', [directory('./usr/')]],
    ['dossier caché à la racine', [directory('.cache/')]],
    ['dossier avec un segment « . »', [directory('usr/./x/')]],
    ['fichier dont le dossier est absent', [file('usr/share/x')]],
    ['fichier à la racine de type nul', [file('x', '\0')]],
  ])('est borné à 64 octets : %s', async (_label, dataFiles) => {
    expect(await inspect(packageWith([AT_LIMIT], dataFiles))).toBe('aucune erreur');
    expect(await inspect(packageWith([OVER_LIMIT], dataFiles))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('additionne les lignes répétées, avec leur séparateur', async () => {
    expect(await inspect(packageWith(['a'.repeat(32), 'b'.repeat(31)], []))).toBe('aucune erreur');
    expect(await inspect(packageWith(['a'.repeat(32), 'b'.repeat(32)], []))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it.each<[string, TarSpec[]]>([
    ['dossier', [directory('usr/')]],
    ['dossier sans barre finale', [directory('usr')]],
    ['dossier après une entrée ignorée', [file('.dummy'), directory('usr/')]],
  ])('garde la borne générale avec un vrai dossier : %s', async (_label, dataFiles) => {
    expect(await inspect(packageWith([OVER_LIMIT], dataFiles))).toBe('aucune erreur');
  });
});
