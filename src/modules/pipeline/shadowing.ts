import type { Db } from '#db/connection.js';
import { approvedNamesAmong, otherRepositoriesOwnership, upstreamNamesAmong } from '#db/repos/policy-inputs.js';
import { LockmasterError } from '#domain/errors.js';
import { compileNamePatterns } from '#domain/name-patterns.js';
import type { FactsSubject } from './facts.types.js';
import { FORMAT_RULES } from './format-rules/registry.js';

// Noms et capacités qu'un paquet vise hors de lui-même et qui demandent une revue (règle `shadowing`, docs/04 §3,
// SEC-02).

/** Noms distincts visés par un paquet, comparés un à un dans le fil principal ; 102 au plus dans Rocky 9 et 10. */
const MAX_RELATION_TARGETS = 10_000;

/** Reconnaît, parmi `names`, un nom protégé (index amont) ou possédé par un autre dépôt. */
function foreignNameMatcher(db: Db, subject: FactsSubject, names: readonly string[]): (name: string) => boolean {
  const ownership = otherRepositoriesOwnership(db, subject.repo.id);
  const protectedNames = upstreamNamesAmong(db, subject.repo.distro, names);
  const matchesOwnedPattern = compileNamePatterns(ownership.patterns);
  return (name) => protectedNames.has(name) || ownership.names.has(name) || matchesOwnedPattern(name);
}

export function shadowedNames(db: Db, subject: FactsSubject): string[] {
  const { repo, parsed } = subject;
  const { packages, mustBeOwned, unattributed, jointConditions } = FORMAT_RULES[repo.format].relationTargets(parsed);
  const { cited, anchors } = jointConditions;
  const names = new Set([...packages, ...anchors]);
  if (new Set([...names, ...unattributed, ...cited]).size > MAX_RELATION_TARGETS) {
    throw new LockmasterError('PKG_TOO_MANY_RELATIONS', 'paquet qui vise trop de noms');
  }
  const isForeign = foreignNameMatcher(db, subject, [...names]);
  const isOwnName = compileNamePatterns(repo.allowedNames);
  const notOwned = new Set(mustBeOwned.filter((name) => !isOwnName(name)));
  const shadowed = packages.filter((name) => notOwned.has(name) || isForeign(name));

  // Être dans les motifs ne suffit pas : un motif large (`lib*`) couvre aussi des paquets de la distribution.
  const approved = approvedNamesAmong(db, repo.id, anchors);
  const isAnchored = anchors.some((name) => approved.has(name) && isOwnName(name) && !isForeign(name));
  const conditions = isAnchored ? [] : cited;

  const reported = new Set([...shadowed, ...unattributed, ...conditions]);
  reported.delete(parsed.name);
  return [...reported];
}
