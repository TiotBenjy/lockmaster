import type { Db } from '#db/connection.js';
import { listPackageVariants } from '#db/repos/packages.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { nameAllowed } from '#domain/signing-key.js';
import { FORMAT_RULES } from './format-rules/registry.js';

// Ce qu'un dépôt accepte de recevoir (docs/04 §2.2), une fois le paquet lu et valide.

/** Nom possédé (SEC-02), architecture publiée ou commune à toutes, paquet que le signataire ne refusera pas. */
export function assertAccepted(repo: RepositoryRecord, parsed: ParsedPackage): void {
  const rules = FORMAT_RULES[repo.format];
  if (!nameAllowed(parsed.name, repo.allowedNames)) {
    throw new LockmasterError('PKG_NAME_NOT_ALLOWED', 'nom de paquet non possédé par le dépôt');
  }
  const archAccepted = parsed.arch === rules.anyArch || repo.archs.includes(parsed.arch);
  if (!archAccepted) throw new LockmasterError('PKG_ARCH_NOT_ALLOWED', 'architecture non publiée par le dépôt');
  // Champ facultatif du paquet lu, que le protocole du worker ne vérifie pas.
  if (!rules.isIndexable(parsed)) {
    throw new LockmasterError('PKG_NOT_INDEXABLE', "paquet sans les données nécessaires à l'index du dépôt");
  }
  rules.assertSignable?.(repo, parsed);
}

/**
 * Deux versions dont le fichier publié porterait le même nom (epoch, absent du nom en deb et en rpm) : refusé dès
 * la réception plutôt qu'à la publication.
 */
export function assertNoPathCollision(db: Db, repo: RepositoryRecord, parsed: ParsedPackage): void {
  const rules = FORMAT_RULES[repo.format];
  const { name, arch } = parsed;
  const fileOf = (version: string, source: string) => rules.publishedFile(repo, { name, version, arch, source });
  const file = fileOf(parsed.version, parsed.sourceName ?? name);
  for (const variant of listPackageVariants(db, repo.id, name, arch)) {
    const isSameFile = fileOf(variant.version, variant.sourceName ?? name) === file;
    if (isSameFile && variant.artifact !== parsed.digests.sha256) {
      throw new LockmasterError('PKG_PATH_COLLISION', 'une autre version publierait le même fichier');
    }
  }
}
