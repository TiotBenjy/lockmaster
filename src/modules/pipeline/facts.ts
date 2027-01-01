import type { Db } from '#db/connection.js';
import {
  approvedVersions,
  nameKnownInRepository,
  otherRepositoriesOwnership,
  packageProvenance,
  upstreamNamesAmong,
  upstreamVersions,
} from '#db/repos/policy-inputs.js';
import { getSetting } from '#db/repos/settings.js';
import { LockmasterError } from '#domain/errors.js';
import { compileNamePatterns } from '#domain/name-patterns.js';
import type { PackageFacts } from '#domain/policy.types.js';
import { nameAllowed } from '#domain/signing-key.js';
import type { FactsSubject } from './facts.types.js';
import { FORMAT_RULES } from './format-rules/registry.js';
import type { FormatRules } from './format-rules/types.js';

// Faits du paquet pour la politique (docs/04 §3, SEC-02), calculés depuis le paquet relu à la validation,
// son inventaire, l'analyse CVE et la base. Le moteur ne lit rien lui-même : il reste pur.

/** Instance mono-utilisateur : un compte peut lever avec un waiver ce qu'il a lui-même déposé. */
const SELF_APPROVAL_SETTING = 'review.allow_self_approval';

/** Noms distincts visés par un paquet, comparés un à un dans le fil principal ; 102 au plus dans Rocky 9 et 10. */
const MAX_RELATION_TARGETS = 10_000;

function rulesOf(subject: FactsSubject): FormatRules {
  return FORMAT_RULES[subject.repo.format];
}

function highestVersion(rules: FormatRules, versions: readonly string[]): string | undefined {
  return [...versions].sort(rules.compareVersions).at(-1);
}

function epochChanged(db: Db, subject: FactsSubject): boolean {
  const rules = rulesOf(subject);
  const pkg = { id: subject.id, repoId: subject.repo.id, name: subject.parsed.name, arch: subject.parsed.arch };
  const previous = highestVersion(rules, approvedVersions(db, pkg));
  if (previous === undefined) return false;
  return rules.epochOf(previous) !== rules.epochOf(subject.parsed.version);
}

function exceedsUpstream(db: Db, subject: FactsSubject): boolean {
  const rules = rulesOf(subject);
  const latest = highestVersion(rules, upstreamVersions(db, subject.repo.distro, subject.parsed.name));
  if (latest === undefined) return false;
  return rules.compareVersions(subject.parsed.version, latest) > 0;
}

/**
 * Noms visés qui sont protégés (index amont), possédés par un autre dépôt, ou condition d'installation automatique
 * sans appartenir au dépôt ; puis ce que rien ne rattache à un paquet.
 */
function shadowedNames(db: Db, subject: FactsSubject): string[] {
  const { packages, installConditions, unattributed } = rulesOf(subject).relationTargets(subject.parsed);
  const targets = [...new Set(packages)].filter((name) => name !== subject.parsed.name);
  const foreignCapabilities = new Set(unattributed);
  if (targets.length + foreignCapabilities.size > MAX_RELATION_TARGETS) {
    throw new LockmasterError('PKG_TOO_MANY_RELATIONS', 'paquet qui vise trop de noms');
  }
  const ownership = otherRepositoriesOwnership(db, subject.repo.id);
  const protectedNames = upstreamNamesAmong(db, subject.repo.distro, targets);
  const matchesOwnedPattern = compileNamePatterns(ownership.patterns);
  const isOwnName = compileNamePatterns(subject.repo.allowedNames);
  const foreignConditions = new Set(installConditions.filter((name) => !isOwnName(name)));
  const isShadowed = (name: string) =>
    foreignConditions.has(name) || protectedNames.has(name) || ownership.names.has(name) || matchesOwnedPattern(name);
  return [...targets.filter(isShadowed), ...foreignCapabilities];
}

/** Versions, epoch et relations se lisent selon le format du dépôt (format-rules/). */
export function packageFacts(db: Db, subject: FactsSubject): PackageFacts {
  const { repo, parsed } = subject;
  const provenance = packageProvenance(db, subject.id);
  if (provenance === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const pkg = { id: subject.id, repoId: repo.id, name: parsed.name, arch: parsed.arch };
  return {
    repoId: repo.id,
    repoName: repo.name,
    name: parsed.name,
    origin: provenance.origin,
    // Relu tel quel : null pour un envoi ou un import compte comme déposant inconnu (aucun waiver, 4 yeux).
    uploadedBy: provenance.uploadedBy,
    allowSelfApproval: getSetting(db, SELF_APPROVAL_SETTING) === '1',
    distroEndOfLife: subject.distroEndOfLife,
    hasMaintainerScripts: parsed.maintainerScripts.length > 0,
    isNewName: !nameKnownInRepository(db, pkg),
    isProtectedName: upstreamNamesAmong(db, repo.distro, [parsed.name]).size > 0,
    nameAllowed: nameAllowed(parsed.name, repo.allowedNames),
    epochChanged: epochChanged(db, subject),
    shadows: shadowedNames(db, subject),
    essential: rulesOf(subject).isEssential(parsed),
    content: subject.inventory,
    exceedsUpstreamVersion: exceedsUpstream(db, subject),
  };
}
