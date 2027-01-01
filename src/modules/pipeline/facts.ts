import type { Db } from '#db/connection.js';
import {
  approvedVersions,
  nameKnownInRepository,
  packageProvenance,
  upstreamNamesAmong,
  upstreamVersions,
} from '#db/repos/policy-inputs.js';
import { getSetting } from '#db/repos/settings.js';
import { LockmasterError } from '#domain/errors.js';
import type { PackageFacts } from '#domain/policy.types.js';
import { nameAllowed } from '#domain/signing-key.js';
import type { FactsSubject } from './facts.types.js';
import { FORMAT_RULES } from './format-rules/registry.js';
import type { FormatRules } from './format-rules/types.js';
import { shadowedNames } from './shadowing.js';

// Faits du paquet pour la politique (docs/04 §3, SEC-02), calculés depuis le paquet relu à la validation,
// son inventaire, l'analyse CVE et la base. Le moteur ne lit rien lui-même : il reste pur.

/** Instance mono-utilisateur : un compte peut lever avec un waiver ce qu'il a lui-même déposé. */
const SELF_APPROVAL_SETTING = 'review.allow_self_approval';

function rulesOf(subject: FactsSubject): FormatRules {
  return FORMAT_RULES[subject.repo.format];
}

function highestVersion(rules: FormatRules, versions: readonly string[]): string | undefined {
  return [...versions].sort(rules.compareVersions).at(-1);
}

function epochChanged(db: Db, subject: FactsSubject): boolean {
  const rules = rulesOf(subject);
  const pkg = { id: subject.id, repoId: subject.repo.id, name: subject.parsed.name };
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

/** Versions, epoch et relations se lisent selon le format du dépôt (format-rules/). */
export function packageFacts(db: Db, subject: FactsSubject): PackageFacts {
  const { repo, parsed } = subject;
  const provenance = packageProvenance(db, subject.id);
  if (provenance === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const pkg = { id: subject.id, repoId: repo.id, name: parsed.name };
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
