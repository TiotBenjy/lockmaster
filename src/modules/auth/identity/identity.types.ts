import type { AuditRecorder } from '#audit/types.js';
import type { PasswordHasher } from '#crypto/password.js';
import type { Db } from '#db/connection.js';
import type { AccessRequestRecord, AccessRequestState } from '#db/repos/access-requests.types.js';
import type { AccountController } from '#db/repos/account-controllers.types.js';
import type { AccountPage, AccountRecord } from '#db/repos/accounts.types.js';
import type { ApiTokenSummary } from '#db/repos/api-tokens.types.js';
import type { GroupMember, GroupRecord, GroupRef, GroupRoleRecord } from '#db/repos/group-admin.types.js';
import type { Role } from '#db/schema.js';
import type { Tx } from '#db/tx.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { CreateApiTokenInput, CreatedApiToken } from '../api-tokens.types.js';
import type { SessionPolicy } from '../sessions.types.js';
import type { AccessChange } from './access-change.types.js';

// Types de l'administration des comptes, des groupes et des rôles (docs/02 §3.5, SEC-08, SEC-18). Les routes de
// l'API, celles de l'interface web et la CLI passent par ce même service. Le code est dans identity-service.ts.

/** Auteur d'une action. Seule une session peut ouvrir ou approuver une demande à 4 yeux. */
export type IdentityCaller =
  | { kind: 'session'; accountId: string; sessionId: string; ip: string | null }
  | { kind: 'token'; accountId: string; tokenId: string; ip: string | null }
  /** `cli:<utilisateur système>` : qui a déjà la main sur l'hôte et la base. */
  | { kind: 'cli'; actor: string };

export type SessionCaller = Extract<IdentityCaller, { kind: 'session' }>;

export interface IdentityDeps {
  db: Db;
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  logger: Logger;
  passwords: Pick<PasswordHasher, 'hash'>;
  sessions: SessionPolicy;
  /** security.mfa_required_roles. */
  mfaRequiredRoles: readonly Role[];
}

/** Une action en cours dans sa transaction : date unique, auteur de l'audit, demande qui l'a permise. */
export interface AuditStep {
  t: Tx;
  deps: Pick<IdentityDeps, 'recorder'>;
  now: number;
  actor: string;
  ip: string | null;
  /** Demande à 4 yeux appliquée, recopiée dans l'audit du changement. */
  requestId?: string;
}

export interface IdentityStep extends AuditStep {
  deps: IdentityDeps;
}

/** Rôle effectif d'un compte et groupe d'où il vient (docs/07). */
export interface AccountRole extends Pick<GroupRoleRecord, 'role' | 'group'> {
  /** Nom du dépôt ; null : rôle global. */
  repo: string | null;
}

export interface AccountDetail extends AccountRecord {
  roles: AccountRole[];
}

export interface AccountList {
  items: AccountRecord[];
  /** Identifiant à passer comme `after` pour la suite ; null à la fin. */
  nextCursor: string | null;
}

export interface NewAccountInput extends Pick<AccountRecord, 'username' | 'displayName' | 'email'> {
  password: string;
}

export type AccountProfilePatch = Partial<Pick<AccountRecord, 'displayName' | 'email'>>;

export interface GroupDetail extends GroupRecord {
  roles: GroupRoleRecord[];
  members: GroupMember[];
  /** Porte admin ou maintainer, ou groupe de secours : tout changement passe par les 4 yeux. */
  privileged: boolean;
}

export type GroupInput = Pick<GroupRecord, 'name' | 'description'>;

/** Compte touché par une demande, avec de quoi reconnaître une identité fabriquée par le demandeur. */
export interface Beneficiary extends GroupMember, Pick<AccountRecord, 'email' | 'createdAt' | 'totpEnabled'> {
  /** Nom du compte qui l'a créé, ou `cli:<utilisateur>` ; null : inconnu. */
  createdBy: string | null;
  /** Admins qui ont choisi son mot de passe ou son adresse, non levés par l'hôte : aucun d'eux n'approuve. */
  controllers: AccountController[];
}

/** Ce que l'approbateur lit : l'état exact au moment de la demande. */
export interface AccessRequestSummary {
  group: Pick<GroupRecord, 'kind' | 'id' | 'name' | 'breakGlass'> | null;
  /** Rôles déjà portés par le groupe, ou par le compte à réactiver. */
  currentRoles: { role: Role; repo: string | null }[];
  /** Rôle lié ou retiré. */
  role: { role: Role; repo: string | null } | null;
  /** Compte ajouté, retiré ou réactivé. */
  account: Beneficiary | null;
  /** Comptes qui gagnent ou perdent le rôle : tous pour une élévation, les 200 premiers pour un retrait. */
  members: Beneficiary[];
  /** Nombre exact de comptes touchés. */
  memberCount: number;
  /** Vrai si `members` n'en montre qu'une partie. */
  membersTruncated: boolean;
}

export interface AccessRequestView extends Omit<AccessRequestRecord, 'change' | 'summary' | 'stateDigest'> {
  change: AccessChange;
  summary: AccessRequestSummary;
}

export interface AccessRequestList {
  items: AccessRequestView[];
  /**
   * Un seul admin : ses demandes s'appliquent seules après 24 heures (SEC-18, à signaler en permanence). Un admin
   * désactivé depuis l'application compte encore, tant que l'hôte ne l'a pas confirmé.
   */
  soleAdministrator: boolean;
}

export type ChangeOutcome = { status: 'applied' } | { status: 'pending'; request: AccessRequestView };

/** Liaison demandée ; `repo` est le nom du dépôt, null pour un rôle global. */
export interface RoleBindingInput {
  group: GroupRef;
  role: Role;
  repo: string | null;
}

export type OwnTokenInput = Omit<CreateApiTokenInput, 'username'>;

export interface IdentityService {
  listAccounts(page: AccountPage): AccountList;
  account(id: string): AccountDetail;
  createAccount(caller: IdentityCaller, input: NewAccountInput): Promise<AccountDetail>;
  updateProfile(caller: IdentityCaller, id: string, patch: AccountProfilePatch): AccountDetail;
  /**
   * Effet immédiat : sessions et jetons révoqués, demandes closes. Un compte privilégié ne se désactive pas par un
   * jeton. La CLI confirme aussi une désactivation déjà faite depuis l'application.
   */
  disableAccount(caller: IdentityCaller, id: string): void;
  /** Mot de passe posé par un admin ; refusé pour un compte privilégié, sauf par la CLI. */
  setPassword(caller: IdentityCaller, id: string, password: string): Promise<void>;
  /** L'hôte atteste que seul le titulaire tient le compte ; rend les contrôleurs levés. Refusé hors de la CLI. */
  releaseAccount(caller: IdentityCaller, id: string): AccountController[];
  accountTokens(id: string): ApiTokenSummary[];
  revokeAccountToken(caller: IdentityCaller, accountId: string, tokenId: string): void;

  listGroups(): GroupDetail[];
  group(id: string): GroupDetail;
  createGroup(caller: IdentityCaller, input: GroupInput): GroupDetail;
  updateGroup(caller: IdentityCaller, id: string, patch: Partial<GroupInput>): GroupDetail;
  listGroupRoles(): GroupRoleRecord[];

  /** Applique un changement de droits, ou ouvre la demande à 4 yeux qu'il exige. */
  submit(caller: IdentityCaller, change: AccessChange): ChangeOutcome;
  /** Liaison d'un rôle, dépôt désigné par son nom. */
  bindRole(caller: IdentityCaller, binding: RoleBindingInput): ChangeOutcome;
  listRequests(state: AccessRequestState): AccessRequestList;
  approve(caller: IdentityCaller, requestId: string): void;
  reject(caller: IdentityCaller, requestId: string, reason: string): void;
  cancel(caller: IdentityCaller, requestId: string): void;
  /** Clôt les demandes expirées et applique les demandes différées échues ; rend le nombre de demandes closes. */
  settle(): number;

  ownTokens(caller: IdentityCaller): ApiTokenSummary[];
  createOwnToken(caller: IdentityCaller, input: OwnTokenInput): CreatedApiToken;
  revokeOwnToken(caller: IdentityCaller, tokenId: string): void;
}
