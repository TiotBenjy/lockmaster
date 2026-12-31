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
import type { ParsedPackage } from '#domain/package.js';
import type { PackageFacts } from '#domain/policy.types.js';
import { nameAllowed } from '#domain/signing-key.js';
import { compareDebVersion, parseDebVersion } from '#formats/deb/version.js';
import type { FactsSubject } from './facts.types.js';

// Faits du paquet pour la politique (docs/04 §3, SEC-02), calculés depuis le paquet relu à la validation,
// son inventaire, l'analyse CVE et la base. Le moteur ne lit rien lui-même : il reste pur.

/** Instance mono-utilisateur : un compte peut lever avec un waiver ce qu'il a lui-même déposé. */
const SELF_APPROVAL_SETTING = 'review.allow_self_approval';
const YES = /^yes$/i;

/** Noms visés par une relation qui peut remplacer ou évincer un autre paquet (Breaks n'est lu que brut). */
function targetedNames(parsed: ParsedPackage): string[] {
  const names = [...parsed.provides, ...parsed.conflicts, ...parsed.replaces].map((relation) => relation.name);
  names.push(...relationNames(parsed.control['Breaks']));
  return [...new Set(names)].filter((name) => name !== parsed.name);
}

/** Noms d'un champ de relations Debian brut : `a (>= 1), b:amd64 | c` donne a, b et c. */
function relationNames(field: string | undefined): string[] {
  if (field === undefined) return [];
  return field
    .split(/[,|]/)
    .map((part) => part.trim().split(/[\s(:[]/)[0] ?? '')
    .filter((name) => name !== '');
}

function highestVersion(versions: readonly string[]): string | undefined {
  return [...versions].sort(compareDebVersion).at(-1);
}

function epochChanged(db: Db, subject: FactsSubject): boolean {
  const pkg = { id: subject.id, repoId: subject.repo.id, name: subject.parsed.name, arch: subject.parsed.arch };
  const previous = highestVersion(approvedVersions(db, pkg));
  if (previous === undefined) return false;
  return parseDebVersion(previous).epoch !== parseDebVersion(subject.parsed.version).epoch;
}

function exceedsUpstream(db: Db, subject: FactsSubject): boolean {
  const latest = highestVersion(upstreamVersions(db, subject.repo.distro, subject.parsed.name));
  if (latest === undefined) return false;
  return compareDebVersion(subject.parsed.version, latest) > 0;
}

/** Noms visés qui sont protégés (index amont) ou possédés par un autre dépôt. */
function shadowedNames(db: Db, subject: FactsSubject): string[] {
  const targets = targetedNames(subject.parsed);
  const ownership = otherRepositoriesOwnership(db, subject.repo.id);
  const protectedNames = upstreamNamesAmong(db, subject.repo.distro, targets);
  const isShadowed = (name: string) =>
    protectedNames.has(name) || ownership.names.has(name) || nameAllowed(name, ownership.patterns);
  return targets.filter(isShadowed);
}

/** `Essential: yes` ou `Protected: yes` : dpkg refuse ensuite de retirer le paquet (docs/09 M4). */
function isEssential(parsed: ParsedPackage): boolean {
  return YES.test(parsed.control['Essential'] ?? '') || YES.test(parsed.control['Protected'] ?? '');
}

/** Seuls les dépôts deb sont reçus en M4 : versions et relations lues selon les règles Debian. */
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
    essential: isEssential(parsed),
    content: subject.inventory,
    exceedsUpstreamVersion: exceedsUpstream(db, subject),
  };
}
