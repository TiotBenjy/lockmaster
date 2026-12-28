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

  it('accepte une liste de motifs vide (aucun upload avant configuration)', () => {
    expect(withPatch({ allowedNames: [] })).not.toThrow();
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
