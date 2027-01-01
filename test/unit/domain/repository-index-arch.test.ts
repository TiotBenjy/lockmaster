import { describe, expect, it } from 'vitest';
import { validateRepositoryDefinition } from '#domain/repository.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { repositoryOf } from '#test/helpers/client-setup.js';

// Une architecture de dépôt a son propre index : le signataire doit accepter son nom, et « toutes architectures »
// n'en est pas une (ses paquets sont listés dans l'index de chacune).

const validate = (format: RepoFormat, arch: string) => () =>
  validateRepositoryDefinition(repositoryOf(format, { archs: [arch] }));
const invalid = expect.objectContaining({ code: 'REPO_INVALID' });

describe("architecture d'un dépôt", () => {
  it.each(['x86_64', 'aarch64', 'x86_64_v2', 'ppc64le'])('accepte %s pour un dépôt rpm', (arch) => {
    expect(validate('rpm', arch)).not.toThrow();
  });

  it.each(['x86-64', 'a'.repeat(33), 'X86_64', ''])(
    'refuse %j pour un dépôt rpm : le signataire le refuserait',
    (arch) => {
      expect(validate('rpm', arch)).toThrow(invalid);
    },
  );

  it.each(['deb', 'rpm', 'apk'] as const)('refuse noarch et all pour un dépôt %s', (format) => {
    expect(validate(format, 'noarch')).toThrow(invalid);
    expect(validate(format, 'all')).toThrow(invalid);
  });
});
