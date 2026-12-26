import type { AuditRecorder } from '../audit/types.js';
import type { PasswordHash, PasswordHashPolicy } from '../crypto/password.js';
import { createLocalAccount, findAccountByUsername } from '../db/repos/accounts.js';
import {
  addGroupMember,
  type BreakGlassMember,
  breakGlassMembers,
  countGroupMembers,
  ensureGroupRole,
  ensureLocalGroup,
  findLocalGroup,
  hasGlobalGroupRole,
} from '../db/repos/groups.js';
import type { Tx } from '../db/tx.js';
import { LockmasterError } from '../domain/errors.js';
import type { IdGenerator } from '../domain/id.js';
import type { Clock } from '../domain/ports.js';

// Premier administrateur, créé par `lockmaster init` (ADR-0010 §4, docs/02 §3.4) : compte LOCAL, membre
// du groupe local de secours `admins-secours` lié au rôle `admin` global. Idempotent : une relance ne
// remplace jamais un mot de passe et ne crée pas de second admin dès que le groupe a un membre local
// actif. init ne promeut rien d'existant (SEC-18, 4 yeux en M6) : un compte existant hors du groupe est
// refusé (BREAK_GLASS_ACCOUNT_EXISTS), et le rôle admin n'est attribué qu'à un groupe sans aucun membre
// (BREAK_GLASS_ROLE_MISSING sinon). Chaque création écrit son entrée d'audit dans la transaction `t`
// (invariant 9), sans secret dans `details` ; un refus n'écrit rien.
// MFA : aucune colonne ne la marque ; elle est imposée par le rôle admin (ADR-0010 §5) tant que
// `totp_enabled` vaut 0, donc à la première connexion (M6).
// Le hachage scrypt est asynchrone : l'appelant le calcule AVANT d'ouvrir la transaction synchrone.

export const BREAK_GLASS_GROUP = 'admins-secours';
/** Acteur par défaut ; docs/06 §4 prévoit `cli:<utilisateur système>`, que l'appelant peut fournir. */
export const INIT_ACTOR = 'cli:init';

// Nom de connexion : lettres ASCII, chiffres, `.`, `_`, `-`, au plus 64 caractères, initiale alphanumérique.
const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export interface BreakGlassDeps {
  audit: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  /** Le PasswordHasher de l'application : l'empreinte doit être à ses paramètres exacts. */
  passwords: PasswordHashPolicy;
}

export interface BreakGlassInput {
  username: string;
  /** Empreinte calculée par PasswordHasher.hash ; ignorée à la relance (installation déjà complète). */
  passwordHash: PasswordHash;
  /** `cli:<nom>` ; `cli:init` par défaut. */
  actor?: string;
}

export interface BreakGlassResult {
  /** Faux : rien n'a été écrit (relance sur une installation complète). */
  changed: boolean;
  created: { group: boolean; role: boolean; account: boolean; membership: boolean };
  groupId: string;
  /** Compte nommé, ou à la relance le premier compte de secours actif existant. */
  account: { id: string; username: string };
  /** Faux : aucun compte n'a été créé, le mot de passe fourni n'a pas été enregistré. */
  passwordSet: boolean;
  /** Membres actifs des groupes de secours après l'opération. */
  members: BreakGlassMember[];
}

interface Step {
  t: Tx;
  deps: BreakGlassDeps;
  actor: string;
  now: number;
}

const fail = (code: string, message: string) => new LockmasterError(code, message);

function audit(step: Step, action: string, target: string, details: Record<string, unknown>): void {
  step.deps.audit.record(step.t, { at: step.now, actor: step.actor, ip: null, action, target, details });
}

/** Groupe de secours existant ou créé ; un groupe de ce nom non marqué de secours est refusé. */
function ensureGroup(step: Step): { id: string; created: boolean } {
  const existing = findLocalGroup(step.t, BREAK_GLASS_GROUP);
  if (existing) {
    // Le marquer ferait de ses membres actuels des admins sans les 4 yeux (SEC-18).
    if (existing.break_glass !== 1) {
      throw fail(
        'BREAK_GLASS_GROUP_INVALID',
        `le groupe local « ${existing.name} » existe sans être un groupe de secours : refus de lui donner le rôle admin`,
      );
    }
    return { id: existing.id, created: false };
  }
  const id = ensureLocalGroup(step.t, {
    id: step.deps.newId(),
    name: BREAK_GLASS_GROUP,
    description: 'Comptes de secours (break-glass), rôle admin global',
    breakGlass: true,
    now: step.now,
  });
  audit(step, 'group.create', id, { name: BREAK_GLASS_GROUP, breakGlass: true });
  return { id, created: true };
}

/**
 * Rôle admin global du groupe : attribué seulement à un groupe sans aucun membre (actif ou non, local ou
 * d'annuaire). Le rendre à un groupe peuplé ferait de tous ses membres des admins sans les 4 yeux.
 */
function ensureAdminRole(step: Step, groupId: string): boolean {
  if (hasGlobalGroupRole(step.t, groupId, 'admin')) return false;
  if (countGroupMembers(step.t, groupId) > 0) {
    throw fail(
      'BREAK_GLASS_ROLE_MISSING',
      `le groupe « ${BREAK_GLASS_GROUP} » a des membres mais plus le rôle admin : à rétablir par l'administration (4 yeux)`,
    );
  }
  const grant = { localGroupId: groupId, role: 'admin', repoId: null, createdBy: step.actor, now: step.now } as const;
  ensureGroupRole(step.t, { ...grant, id: step.deps.newId() });
  audit(step, 'group.role_grant', groupId, { group: BREAK_GLASS_GROUP, role: 'admin', scope: 'global' });
  return true;
}

/** Nouveau compte local ; tout compte existant de ce nom (casse ignorée) est refusé, jamais promu. */
function createAccount(step: Step, input: BreakGlassInput): { id: string; username: string } {
  const existing = findAccountByUsername(step.t, input.username);
  if (existing) {
    throw fail(
      'BREAK_GLASS_ACCOUNT_EXISTS',
      `le compte « ${existing.username} » existe déjà : init ne le rend pas admin (ajout au groupe de secours par l'administration, 4 yeux)`,
    );
  }
  const id = step.deps.newId();
  createLocalAccount(step.t, { id, username: input.username, passwordHash: input.passwordHash, now: step.now });
  audit(step, 'account.create', id, { username: input.username, authSource: 'local', mfaRequired: true });
  return { id, username: input.username };
}

/** Nom du compte de secours ; exporté pour qu'init le contrôle avant tout effet. */
export function checkBreakGlassUsername(username: string): void {
  if (!USERNAME.test(username)) {
    throw fail(
      'BREAK_GLASS_USERNAME_INVALID',
      'nom de compte invalide (lettres, chiffres, « . », « _ », « - », au plus 64 caractères)',
    );
  }
}

function checkInput(input: BreakGlassInput, passwords: PasswordHashPolicy): void {
  checkBreakGlassUsername(input.username);
  // Défense en profondeur : jamais un mot de passe en clair, ni une empreinte d'un coût plus faible que
  // celui du hacheur de l'application (docs/02 §3.3), stockés comme empreinte.
  if (!passwords.isCurrent(input.passwordHash)) {
    throw fail(
      'BREAK_GLASS_PASSWORD_HASH_INVALID',
      "le mot de passe fourni n'est pas une empreinte scrypt aux paramètres courants",
    );
  }
}

/** Crée ou complète l'admin de secours dans la transaction `t` ; voir l'en-tête du module. */
export function ensureBreakGlassAdmin(t: Tx, deps: BreakGlassDeps, input: BreakGlassInput): BreakGlassResult {
  checkInput(input, deps.passwords);
  const step: Step = { t, deps, actor: input.actor ?? INIT_ACTOR, now: deps.clock.now().getTime() };
  const group = ensureGroup(step);
  // Un groupe qui a un membre et pas de rôle est refusé ici : un membre actif implique le rôle déjà là.
  const role = ensureAdminRole(step, group.id);
  const active = breakGlassMembers(t).filter((member) => member.groupId === group.id && member.authSource === 'local');
  const holder = active[0];
  if (holder) {
    return {
      changed: false,
      created: { group: false, role: false, account: false, membership: false },
      groupId: group.id,
      account: { id: holder.accountId, username: holder.username },
      passwordSet: false,
      members: breakGlassMembers(t),
    };
  }
  const account = createAccount(step, input);
  addGroupMember(t, { groupId: group.id, accountId: account.id, addedBy: step.actor, now: step.now });
  audit(step, 'group.member_add', group.id, { group: BREAK_GLASS_GROUP, accountId: account.id });
  return {
    changed: true,
    created: { group: group.created, role, account: true, membership: true },
    groupId: group.id,
    account,
    passwordSet: true,
    members: breakGlassMembers(t),
  };
}
