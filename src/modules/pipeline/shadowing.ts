import type { Db } from '#db/connection.js';
import { approvedNamesAmong, otherRepositoriesOwnership, upstreamNamesAmong } from '#db/repos/policy-inputs.js';
import { compileNamePatterns } from '#domain/name-patterns.js';
import type { FactsSubject } from './facts.types.js';
import { FORMAT_RULES } from './format-rules/registry.js';

// Noms et capacités qu'un paquet vise hors de lui-même et qui demandent une revue (règle `shadowing`, docs/04 §3,
// SEC-02).

/** Reconnaît, parmi `names`, un nom protégé (index amont) ou possédé par un autre dépôt. */
function foreignNameMatcher(db: Db, subject: FactsSubject, names: readonly string[]): (name: string) => boolean {
  const ownership = otherRepositoriesOwnership(db, subject.repo.id);
  const protectedNames = upstreamNamesAmong(db, subject.repo.distro, names);
  const matchesOwnedPattern = compileNamePatterns(ownership.patterns);
  return (name) => protectedNames.has(name) || ownership.names.has(name) || matchesOwnedPattern(name);
}

export function shadowedNames(db: Db, subject: FactsSubject): string[] {
  const { repo, parsed } = subject;
  const targets = FORMAT_RULES[repo.format].relationTargets(parsed);
  const { packages, mustBeOwned, patternBound, unattributed } = targets;
  const { cited, anchors } = targets.jointConditions;
  const isForeign = foreignNameMatcher(db, subject, [...packages, ...anchors]);
  const isOwnName = compileNamePatterns(repo.allowedNames);
  // Être dans les motifs ne suffit pas : un motif large (`lib*`) couvre aussi des paquets de la distribution.
  const approved = approvedNamesAmong(db, repo.id, [...mustBeOwned, ...anchors]);
  const isOwned = (name: string) => approved.has(name) && isOwnName(name) && !isForeign(name);

  const notOwned = mustBeOwned.filter((name) => !isOwned(name));
  // Ici les motifs suffisent : un paquet maison remplace souvent un ancien nom que le dépôt n'a jamais reçu.
  const outsidePatterns = patternBound.filter((name) => !isOwnName(name));
  const suspicious = new Set([...notOwned, ...outsidePatterns]);
  const shadowed = packages.filter((name) => suspicious.has(name) || isForeign(name));
  const conditions = anchors.some(isOwned) ? [] : cited;

  const reported = new Set([...shadowed, ...unattributed, ...conditions]);
  reported.delete(parsed.name);
  return [...reported];
}
