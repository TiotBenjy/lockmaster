// Effet réel du mode d'un dossier partagé livré par un apk : apk applique ce mode au dossier existant, sans
// script ni avertissement, et un compte autre que root ne peut plus lancer de programme ni charger sa
// bibliothèque C. C'est ce qui justifie de le relever dans l'inventaire (docs/03 §2.1).

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;
const AS_NOBODY = "su -s /bin/sh nobody -c 'echo ok' 2>&1 || true";

async function sensitivePathsOf(bytes: Uint8Array): Promise<readonly string[]> {
  let sensitivePaths: readonly string[] = [];
  for await (const stream of apkFormat.innerStreams(new BufferSource(bytes), { limits: DEFAULT_LIMITS })) {
    for await (const _chunk of stream.data) {
      // Lecture complète du flux : l'inventaire n'est disponible qu'ensuite.
    }
    if (stream.inventory !== undefined) sensitivePaths = stream.inventory().sensitivePaths;
  }
  return sensitivePaths;
}

const CASES = ['ALPINE_3_20', 'ALPINE_3_22'].flatMap((image) => ['bin', 'lib'].map((path) => [image, path] as const));

describe.each(CASES)('mode d un dossier partagé livré par un apk (%s, /%s)', (image, path) => {
  let container: Container | undefined;

  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await container?.stop();
  });

  it('apk applique le mode au dossier, et notre inventaire le relève', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    const bytes = buildApk({ dataFiles: [{ path: `${path}/`, type: '5', mode: 0o700 }] });
    await container.sh('cat > /tmp/demo.apk', bytes);
    expect(await container.sh(`stat -c %a /${path}`)).toBe('755\n');
    expect(await container.sh(AS_NOBODY)).toBe('ok\n');
    await container.sh('apk add -q --no-network --allow-untrusted /tmp/demo.apk >&2');
    expect(await container.sh(`stat -c %a /${path}`)).toBe('700\n');
    expect(await container.sh(AS_NOBODY)).not.toContain('ok');
    expect(await sensitivePathsOf(bytes)).toEqual([`/${path}`]);
  });
});
