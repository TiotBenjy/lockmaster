import type { z } from 'zod';
import type { ContentInventory } from './content-inventory.js';
import type { policyDocumentSchema } from './policy-schema.js';
import type { INTEGRITY_RULE_IDS, PACKAGE_ORIGINS, POLICY_VERDICTS, SEVERITIES } from './policy-values.js';

// Types de la politique (docs/04 §3). Un fait à `null` n'a pas pu être établi : il ne vaut jamais « non »
// (voir policy-conditions.ts et policy-integrity.ts). Les dates sont en millisecondes depuis l'époque Unix.

export type PolicyVerdict = (typeof POLICY_VERDICTS)[number];
export type Severity = (typeof SEVERITIES)[number];
export type PackageOrigin = (typeof PACKAGE_ORIGINS)[number];
export type IntegrityRuleId = (typeof INTEGRITY_RULE_IDS)[number];

export type PolicyDocument = z.infer<typeof policyDocumentSchema>;
export type PolicyRule = PolicyDocument['rules'][number];
export type PolicyConditions = PolicyRule['when'];
/** Conduite d'un dépôt quand le re-matching CVE aggrave le verdict d'un paquet publié (docs/04 §5). */
export type RematchAction = NonNullable<PolicyDocument['overrides']['repos'][string]['on_rematch']>;
/** Politique d'un dépôt donné, une fois ses particularités fusionnées sur la politique globale. */
export interface RepositoryPolicy extends Pick<PolicyDocument, 'defaults' | 'rules' | 'waivers_apply_to' | 'sla'> {
  readonly integrityExceptions: IntegrityExceptions;
}

/** Exceptions aux règles intégrées qu'un dépôt peut recevoir explicitement (SEC-18) ; aucune par défaut. */
export interface IntegrityExceptions {
  /** `overrides.repos.<dépôt>.allow_maintainer_scripts` : écarte `maintainer-scripts` pour ce dépôt. */
  readonly allowMaintainerScripts: boolean;
}

/** Vulnérabilité relevée par l'analyse CVE : le minimum dont le moteur a besoin. */
export interface PolicyFinding {
  /** CVE-..., GHSA-..., ALSA-... */
  readonly vulnId: string;
  readonly severity: Severity;
  /** Score CVSS de base le plus élevé, de 0 à 10. */
  readonly cvss: number | null;
  /** Probabilité et centile EPSS, de 0 à 1. */
  readonly epss: number | null;
  readonly epssPercentile: number | null;
  /** `null` si le catalogue KEV n'est pas chargé. */
  readonly inKev: boolean | null;
  /** `null` si l'état du correctif est inconnu. */
  readonly fixAvailable: boolean | null;
  /** Date de publication de la vulnérabilité. */
  readonly publishedAt: number | null;
}

/** Faits sur le paquet, calculés par l'appelant. */
export interface PackageFacts {
  readonly repoId: string;
  readonly repoName: string;
  readonly name: string;
  readonly origin: PackageOrigin;
  readonly hasMaintainerScripts: boolean | null;
  /** Premier paquet de ce nom dans le dépôt. */
  readonly isNewName: boolean | null;
  /** Nom présent dans l'index d'une source amont de la même distribution ; faux si aucune n'est indexée. */
  readonly isProtectedName: boolean | null;
  /** Nom conforme à `repository.allowed_names`. */
  readonly nameAllowed: boolean | null;
  /** Epoch différent de celui de la version précédente ; faux sans version précédente. */
  readonly epochChanged: boolean | null;
  /**
   * Noms protégés ou possédés par un autre dépôt que visent Obsoletes, Replaces, Provides, Conflicts,
   * Breaks, Supplements, Enhances ou install_if, et conditions d'installation automatique que rien ne rattache
   * à un paquet. L'appelant a déjà écarté les autres noms visés.
   */
  readonly shadows: readonly string[] | null;
  /** `Essential: yes` ou `Protected: yes`. */
  readonly essential: boolean | null;
  readonly content: ContentInventory | null;
  /** Version supérieure à la dernière version amont connue du même nom ; faux si le nom est inconnu en amont. */
  readonly exceedsUpstreamVersion: boolean | null;
  /**
   * Distribution du dépôt en fin de vie selon l'analyse CVE (`VulnReport.distroEndOfLife`). Absent vaut
   * `null` : la règle `distro-eol` se déclenche.
   */
  readonly distroEndOfLife?: boolean | null;
  /**
   * Compte qui a déposé le paquet ou demandé son import ; `null` si aucun compte (miroir planifié seulement,
   * sinon traité comme inconnu). Absent : déposant inconnu, aucun waiver ne s'applique (4 yeux, voir policy.ts).
   */
  readonly uploadedBy?: string | null;
  /** Réglage `review.allow_self_approval` à 1 (instance mono-utilisateur) ; absent vaut faux. */
  readonly allowSelfApproval?: boolean;
}

/** Exception datée sur une vulnérabilité (docs/05 waiver). */
export interface PolicyWaiver {
  readonly vulnId: string;
  /** Nom exact du paquet ; `null` = tous. */
  readonly packageName: string | null;
  /** Identifiant du dépôt ; `null` = tous. */
  readonly repoId: string | null;
  /** Compte qui l'a créé ; absent = auteur inconnu, le waiver ne vaut que si le paquet n'a pas de déposant. */
  readonly createdBy?: string;
  /** Premier instant où l'exception ne vaut plus. */
  readonly expiresAt: number;
  readonly revokedAt: number | null;
}

/** Réponse d'une condition ; `unknown` quand le fait manque. */
export type ConditionAnswer = 'yes' | 'no' | 'unknown';

export interface TriggeredRule {
  readonly ruleId: string;
  /** Vulnérabilités en cause, triées et sans doublon ; vide pour une règle qui ne porte que sur le paquet. */
  readonly vulnIds: readonly string[];
}

export interface PolicyEvaluation {
  readonly verdict: PolicyVerdict;
  /** De la plus sévère à la moins sévère : la première donne son verdict au paquet. */
  readonly triggered: readonly TriggeredRule[];
}

/** Règle déclenchée, avec le verdict qu'elle emporte. */
export interface RuleMatch extends TriggeredRule {
  readonly verdict: PolicyVerdict;
  /**
   * Règle du document qui ne tient qu'à des faits inconnus (flux KEV ou EPSS périmé, date de publication
   * absente) : de quoi faire relire le paquet, pas de quoi le retirer sans humain (docs/04 §5). Absent : certaine.
   */
  readonly presumed?: true;
  /** Vulnérabilités retenues par la règle sur un fait inconnu seulement (absent : aucune). */
  readonly presumedVulnIds?: readonly string[];
}
