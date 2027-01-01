import { describe, expect, it } from 'vitest';
import {
  defaultOriginLabel,
  isRepositoryName,
  type RepositoryDefinition,
  validateRepositoryDefinition,
} from '#domain/repository.js';

const base: RepositoryDefinition = {
  name: 'debian-bookworm',
  format: 'deb',
  distro: 'debian-12',
  codename: 'bookworm',
  components: ['main'],
  archs: ['amd64', 'arm64'],
  channels: ['stable'],
  originLabel: 'lockmaster-debian-bookworm',
  allowedNames: ['acme-*'],
  public: true,
};

const withPatch = (patch: Partial<RepositoryDefinition>) => () => validateRepositoryDefinition({ ...base, ...patch });

describe('validateRepositoryDefinition', () => {
  it('accepte une définition conforme', () => {
    expect(withPatch({})).not.toThrow();
  });

  it.each([
    ['nom avec ..', { name: 'a..b' }],
    ['nom avec /', { name: 'a/b' }],
    ['nom en majuscules', { name: 'Debian' }],
    ['nom commençant par un point', { name: '.debian' }],
    ['nom de 65 caractères', { name: 'a'.repeat(65) }],
    ['canal avec point', { channels: ['sta.ble'] }],
    ['canal en double', { channels: ['stable', 'stable'] }],
    ['aucun canal', { channels: [] }],
    ['architecture all', { archs: ['all'] }],
    ['aucune architecture', { archs: [] }],
    ['architecture avec /', { archs: ['amd64/x'] }],
    ['composant avec ..', { components: ['..'] }],
    ['Origin avec espace', { originLabel: 'Lockmaster debian' }],
    ['Origin avec retour à la ligne', { originLabel: 'a\nSuite: x' }],
    ['motif avec /', { allowedNames: ['a/b'] }],
    ['distribution vide', { distro: '' }],
    ['nom de code pour un dépôt rpm', { format: 'rpm', codename: 'x', components: ['main'] }],
    ['composants multiples pour un dépôt apk', { format: 'apk', codename: null, components: ['main', 'contrib'] }],
  ] as const)('refuse : %s', (_label, patch) => {
    expect(withPatch(patch as Partial<RepositoryDefinition>)).toThrow(
      expect.objectContaining({ code: 'REPO_INVALID' }),
    );
  });

  it.each(['Debian', 'debian', 'UBUNTU', 'Rocky', 'RockyLinux', 'Alpine'])(
    'refuse l Origin d une distribution (%s)',
    (originLabel) => {
      for (const format of ['deb', 'rpm', 'apk'] as const) {
        const codename = format === 'deb' ? 'bookworm' : null;
        expect(withPatch({ format, codename, originLabel })).toThrow(
          expect.objectContaining({ code: 'REPO_ORIGIN_RESERVED' }),
        );
      }
    },
  );

  it('accepte une Origin qui contient le nom d une distribution', () => {
    expect(withPatch({ originLabel: 'acme-debian' })).not.toThrow();
  });

  it('accepte une liste de motifs vide (aucun upload avant configuration)', () => {
    expect(withPatch({ allowedNames: [] })).not.toThrow();
  });
});

describe('distribution prise en charge par l analyse CVE (docs/04 §2.4)', () => {
  const rpm = { format: 'rpm', codename: null } as const;
  const apk = { format: 'apk', codename: null } as const;

  it.each([
    ['debian-12 en deb', { distro: 'debian-12' }],
    ['ubuntu-24.04 en deb', { distro: 'ubuntu-24.04' }],
    ['rocky-9 en rpm', { ...rpm, distro: 'rocky-9' }],
    ['alpine-3.20 en apk', { ...apk, distro: 'alpine-3.20' }],
  ] as const)('accepte %s', (_label, patch) => {
    expect(withPatch(patch)).not.toThrow();
  });

  it.each([
    ['debian-sid', { distro: 'debian-sid' }],
    ['debian sans version', { distro: 'debian' }],
    ['centos-stream-9', { ...rpm, distro: 'centos-stream-9' }],
    ['opensuse-leap-15.6', { ...rpm, distro: 'opensuse-leap-15.6' }],
    ['alpine-edge', { ...apk, distro: 'alpine-edge' }],
    ['rocky-9 pour un dépôt deb', { distro: 'rocky-9' }],
    ['debian-12 pour un dépôt rpm', { ...rpm, distro: 'debian-12' }],
    ['debian-12 pour un dépôt apk', { ...apk, distro: 'debian-12' }],
  ] as const)('refuse %s (REPO_DISTRO_UNSUPPORTED)', (_label, patch) => {
    expect(withPatch(patch)).toThrow(expect.objectContaining({ code: 'REPO_DISTRO_UNSUPPORTED' }));
  });

  it('cite les distributions acceptées pour le format', () => {
    expect(withPatch({ distro: 'debian-sid' })).toThrow(/debian, ubuntu/);
  });
});

describe('noms', () => {
  it('Origin par défaut unique par dépôt et valide pour le plus long nom', () => {
    const name = `a${'b'.repeat(63)}`;
    expect(isRepositoryName(name)).toBe(true);
    expect(withPatch({ name, originLabel: defaultOriginLabel(name) })).not.toThrow();
    expect(defaultOriginLabel('x')).not.toBe(defaultOriginLabel('y'));
  });
});
