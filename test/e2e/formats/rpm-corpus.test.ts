// Échantillon stable de vrais paquets Rocky à risque pour l'UTF-8 strict de l'en-tête (docs/03 §3.1) :
// changelogs anciens, mainteneurs aux noms accentués, polices, langues, textes traduits. Le relevé complet
// (tous les paquets de BaseOS, AppStream, CRB et extras) est consigné dans docs/03 §3.1.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { pinnedImage, startContainer } from '../support/containers.js';
import type { Container } from '../support/containers.types.js';

const SETUP_TIMEOUT = 540_000;

/** Paquets de BaseOS et AppStream, présents dans Rocky 9 et 10, de moins de 400 Kio. */
const PACKAGES = [
  // Résumé ou description en plusieurs langues (HEADERI18NTABLE à plusieurs locales).
  'autofs',
  'bind-license',
  'brltty-at-spi2',
  'crypto-policies',
  // Seul paquet de la distribution à posséder `/` (nom de base vide).
  'filesystem',
  'fonts-filesystem',
  'fonts-srpm-macros',
  'glibc-langpack-km',
  'glibc-minimal-langpack',
  'google-droid-sans-mono-fonts',
  'google-noto-sans-avestan-fonts',
  'graphite2',
  'hunspell-ak',
  'ibus-table-chinese-wu',
  'json-c',
  'langpacks-core-nb',
  'langtable',
  'libfontenc',
  'libpwquality',
  'libxcrypt',
  'lm_sensors-libs',
  'mailcap',
  'madan-fonts',
  'ncurses-base',
  'oniguruma',
  'perl-File-Slurp',
  'python3-appdirs',
  'python3-decorator',
  'python3-inotify',
  'python3-markupsafe',
  'python3-productmd',
  'samba-winbind-krb5-locator',
  'urw-base35-fonts',
];

async function readingOf(bytes: Uint8Array): Promise<string> {
  try {
    await rpmFormat.parse(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    return 'lu';
  } catch (error) {
    const { code, message } = error as { code?: string; message: string };
    return `${code ?? 'sans code'} : ${message}`;
  }
}

describe.each(['ROCKY_9', 'ROCKY_10'])('corpus rpm à risque (%s)', (image) => {
  let container: Container | undefined;

  beforeAll(async () => {
    container = await startContainer(pinnedImage(image));
    await container.sh(`set -e
dnf -y -q install dnf-plugins-core >/dev/null
mkdir /corpus
for name in ${PACKAGES.join(' ')}; do mkdir "/corpus/$name"; done
dnf -q download --arch x86_64,noarch --destdir /corpus ${PACKAGES.join(' ')} >/dev/null
cd /corpus
for file in *.rpm; do mv "$file" "$(rpm -qp --nosignature --qf '%{NAME}' "$file")/package.rpm"; done`);
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await container?.stop();
  });

  it('ne refuse aucun paquet', async () => {
    if (container === undefined) throw new Error('conteneur non préparé');
    const expected = Object.fromEntries(PACKAGES.map((name) => [name, 'lu']));
    const readings: Record<string, string> = {};
    for (const name of PACKAGES) readings[name] = await readingOf(await container.read(`/corpus/${name}/package.rpm`));
    expect(readings).toEqual(expected);
  });
});
