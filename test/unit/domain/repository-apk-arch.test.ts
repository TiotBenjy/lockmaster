import { describe, expect, it } from 'vitest';
import { validateRepositoryDefinition } from '#domain/repository.js';
import { repositoryOf } from '#test/helpers/client-setup.js';

// Le signataire n'accepte que `[a-z0-9_]{1,32}` dans une demande apk-index : un dépôt créé avec une autre
// architecture ne pourrait jamais rien publier.

describe("architecture d'un dépôt apk", () => {
  it.each(['x86_64', 'aarch64', 'armv7', 'a'.repeat(32)])('accepte %s', (arch) => {
    expect(() => validateRepositoryDefinition(repositoryOf('apk', { archs: [arch] }))).not.toThrow();
  });

  it.each(['x86-64', 'a'.repeat(33), '', 'x86_64\n'])('refuse %j', (arch) => {
    expect(() => validateRepositoryDefinition(repositoryOf('apk', { archs: [arch] }))).toThrow(
      expect.objectContaining({ code: 'REPO_INVALID' }),
    );
  });

  it('garde la règle des autres formats', () => {
    expect(() => validateRepositoryDefinition(repositoryOf('deb', { archs: ['kfreebsd-amd64'] }))).not.toThrow();
  });
});
