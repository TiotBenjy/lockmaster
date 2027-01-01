import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { paxRecords, type TarSpec } from '#test/fixtures/builders/tar.js';

// Le chemin du premier dossier d'un paquet partage un tampon de 5120 octets avec les lignes des paquets sans
// dossier qui le précèdent dans la base du client (docs/03 §4.3) : il est borné à 1024 octets.

const options = { limits: DEFAULT_LIMITS };

/** Chemin de la longueur demandée, en segments qu'un système de fichiers accepte. */
function pathOf(length: number, character = 'd'): string {
  const segment = `${character.repeat(127)}/`;
  const path = segment.repeat(Math.ceil(length / segment.length)).slice(0, length);
  return path.endsWith('/') ? `${path.slice(0, -1)}${character}` : path;
}

/** Entrée dont le chemin, trop long pour l'en-tête ustar, est écrit en pax. */
function entry(path: string, spec: Omit<TarSpec, 'path'>): TarSpec[] {
  return [
    { path: 'PaxHeaders/x', type: 'x', data: paxRecords({ path }) },
    { ...spec, path: path.slice(0, 100) },
  ];
}
const directory = (path: string) => entry(path, { type: '5', mode: 0o755 });
const file = (path: string) => entry(path, { data: 'x', mode: 0o644 });

async function inspect(dataFiles: readonly TarSpec[]): Promise<string> {
  const source = new BufferSource(buildApk({ dataFiles }));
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

describe("chemin d'un dossier de paquet apk", () => {
  it('est borné à 1024 octets, barre finale non comprise', async () => {
    expect(await inspect(directory(pathOf(1024)))).toBe('aucune erreur');
    expect(await inspect(directory(`${pathOf(1024)}/`))).toBe('aucune erreur');
    expect(await inspect(directory(pathOf(1025)))).toBe('FORMAT_LIMIT_EXCEEDED');
    expect(await inspect(directory(`${pathOf(1025)}/`))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('se compte en octets, et tel que le paquet l écrit', async () => {
    expect(await inspect(directory(pathOf(600, '\u00e9')))).toBe('FORMAT_LIMIT_EXCEEDED');
    // apk garde les barres répétées.
    expect(await inspect(directory(`${pathOf(200)}${'/'.repeat(900)}x`))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('est contrôlé pour tous les dossiers, pas seulement le premier', async () => {
    const short: TarSpec = { path: 'usr/', type: '5', mode: 0o755 };
    expect(await inspect([short, ...directory(pathOf(1025))])).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it("ne concerne pas un fichier dont le dossier n'a pas d'entrée : apk ne l'écrit pas", async () => {
    expect(await inspect(file(`${pathOf(2000)}/fichier`))).toBe('aucune erreur');
  });
});
