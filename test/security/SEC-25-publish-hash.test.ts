import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { LocalTarget } from '#publish/targets/local.js';
import type { PackageFile, PublishTarget } from '#publish/targets/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';

// SEC-25 : les octets publiés sont ceux qui ont été analysés. Pendant l'envoi vers une cible, le sha256 et
// la taille du flux sont recalculés et comparés à ceux enregistrés à l'analyse ; à la moindre différence,
// l'envoi s'arrête (TARGET_CONTENT_MISMATCH) sans rien laisser sur la cible, pas même un fichier
// temporaire. Un flux plus long que la taille annoncée est coupé dès le dépassement. Un fichier de paquet
// déjà présent n'est jamais remplacé par d'autres octets (TARGET_FILE_CONFLICT).

const POOL = 'apt/debian/pool/main/a/acme/acme_1.0_amd64.deb';
const ANALYSED = new TextEncoder().encode('octets analysés par clamd et grype');
const SHA256 = createHash('sha256').update(ANALYSED).digest('hex');

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const targets: [string, () => PublishTarget][] = [
  [
    'cible locale',
    () => {
      const root = mkdtempSync(join(tmpdir(), 'lockmaster-sec25-'));
      roots.push(root);
      return new LocalTarget({ name: 'local', root });
    },
  ],
  ['faux en mémoire', () => new MemoryTarget()],
];

/** Fichier annoncé avec l'empreinte et la taille des octets analysés, mais qui fournit `stream`. */
function announced(stream: () => AsyncIterable<Uint8Array>): PackageFile {
  return { path: POOL, sha256: SHA256, size: ANALYSED.length, open: stream };
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

/** Aucun fichier sous le dépôt : ni le paquet, ni un fichier temporaire. */
async function nothingLeft(target: PublishTarget): Promise<void> {
  expect(await target.readPublic(POOL)).toBeNull();
  const files = (await target.inventory('apt/debian')).filter((entry) => entry.kind !== 'directory');
  expect(files).toEqual([]);
}

describe.each(targets)('SEC-25 : hash revérifié pendant l envoi (%s)', (_label, make) => {
  it('refuse des octets modifiés depuis l analyse, de même taille', async () => {
    const target = make();
    await target.prepare();
    const altered = new Uint8Array(ANALYSED);
    altered[5] = (altered[5] ?? 0) ^ 0xff;
    expect(
      await codeOf(() =>
        target.putPackage(
          announced(async function* () {
            yield altered;
          }),
        ),
      ),
    ).toBe('TARGET_CONTENT_MISMATCH');
    await nothingLeft(target);
  });

  it('refuse un flux tronqué', async () => {
    const target = make();
    await target.prepare();
    expect(
      await codeOf(() =>
        target.putPackage(
          announced(async function* () {
            yield ANALYSED.subarray(0, 10);
          }),
        ),
      ),
    ).toBe('TARGET_CONTENT_MISMATCH');
    await nothingLeft(target);
  });

  it('coupe un flux sans fin dès qu il dépasse la taille annoncée', async () => {
    const target = make();
    await target.prepare();
    let yielded = 0;
    const endless = async function* () {
      yield ANALYSED;
      for (;;) {
        yielded++;
        if (yielded > 1000) throw new Error('flux lu au-delà de la taille annoncée');
        yield new Uint8Array(64 * 1024);
      }
    };
    expect(await codeOf(() => target.putPackage(announced(endless)))).toBe('TARGET_CONTENT_MISMATCH');
    expect(yielded).toBeLessThanOrEqual(1);
    await nothingLeft(target);
  });

  it('ne remplace jamais un paquet déjà publié par d autres octets', async () => {
    const target = make();
    await target.prepare();
    expect(
      await target.putPackage(
        announced(async function* () {
          yield ANALYSED;
        }),
      ),
    ).toBe('written');
    const other = new TextEncoder().encode('autre contenu, empreinte cohérente');
    const forged: PackageFile = {
      path: POOL,
      sha256: createHash('sha256').update(other).digest('hex'),
      size: other.length,
      open: async function* () {
        yield other;
      },
    };
    expect(await codeOf(() => target.putPackage(forged))).toBe('TARGET_FILE_CONFLICT');
    expect(await target.readPublic(POOL)).toEqual(ANALYSED);
  });
});
