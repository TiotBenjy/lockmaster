import { z } from 'zod';
import { LockmasterError } from './errors.js';
import {
  CHANNEL_BUDGET_RULE_ID,
  DEFAULT_RULE_ID,
  INTEGRITY_RULE_IDS,
  PACKAGE_ORIGINS,
  POLICY_VERDICTS,
  SEVERITIES,
} from './policy-values.js';
import { isRepositoryName } from './repository.js';
import { NAME_PATTERN } from './signing-key.js';

// Document de politique (docs/04 §3). Schémas stricts : une clé ou un opérateur inconnu est refusé, car une
// condition mal écrite puis ignorée changerait le sens de la règle sans que personne ne le voie. Pour la
// même raison, une règle sans condition et une liste vide sont refusées.

const MAX_RULES = 256;
const MAX_LIST = 256;
const MAX_REPO_OVERRIDES = 1024;
const MAX_AGE_DAYS = 36_500;
const MAX_REVIEW_HOURS = 8760;
const MAX_REPORTED_ISSUES = 10;
const MAX_REPORTED_PATH = 200;

const RESERVED_RULE_IDS: ReadonlySet<string> = new Set([
  ...INTEGRITY_RULE_IDS,
  DEFAULT_RULE_ID,
  CHANNEL_BUDGET_RULE_ID,
]);

const verdict = z.enum(POLICY_VERDICTS);
const probability = z.number().min(0).max(1);
const ruleId = z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);
const listOf = <T extends z.ZodType>(item: T) => z.array(item).min(1).max(MAX_LIST);

const conditionsSchema = z
  .strictObject({
    severity: listOf(z.enum(SEVERITIES)).optional(),
    cvss_gte: z.number().min(0).max(10).optional(),
    epss_gte: probability.optional(),
    epss_percentile_gte: probability.optional(),
    in_kev: z.boolean().optional(),
    fix_available: z.boolean().optional(),
    vuln_id: listOf(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/)).optional(),
    age_days_gte: z.number().int().min(0).max(MAX_AGE_DAYS).optional(),
    package_name: listOf(z.string().regex(NAME_PATTERN)).optional(),
    origin: listOf(z.enum(PACKAGE_ORIGINS)).optional(),
    has_maintainer_scripts: z.boolean().optional(),
  })
  .refine((when) => Object.values(when).some((expected) => expected !== undefined), 'au moins une condition');

const ruleSchema = z.strictObject({ id: ruleId, when: conditionsSchema, verdict });

const rulesSchema = z
  .array(ruleSchema)
  .max(MAX_RULES)
  .superRefine((rules, ctx) => {
    const seen = new Set<string>();
    for (const [index, { id }] of rules.entries()) {
      if (RESERVED_RULE_IDS.has(id)) ctx.addIssue({ code: 'custom', path: [index, 'id'], message: 'règle réservée' });
      if (seen.has(id)) ctx.addIssue({ code: 'custom', path: [index, 'id'], message: 'identifiant en double' });
      seen.add(id);
    }
  });

const defaultsSchema = z.strictObject({ verdict });
const waiversApplyToSchema = z.array(z.enum(['warn', 'review', 'block'])).max(3);
const slaSchema = z.strictObject({ review_hours: z.number().int().min(1).max(MAX_REVIEW_HOURS) });

const overrideSchema = z.strictObject({
  // Seule façon d'écarter la règle intégrée `maintainer-scripts`, et dépôt par dépôt seulement : la
  // modification de la politique qui l'accorde passe par les 4 yeux (SEC-18, couche service).
  allow_maintainer_scripts: z.boolean().optional(),
  defaults: defaultsSchema.optional(),
  disabled_rules: z.array(ruleId).max(MAX_RULES).optional(),
  rules: rulesSchema.optional(),
  waivers_apply_to: waiversApplyToSchema.optional(),
  sla: slaSchema.optional(),
  // Conduite quand le re-matching CVE aggrave le verdict d'un paquet publié (docs/04 §5) : `notify` par
  // défaut, `retire` le retire des canaux et des cibles. Dépôt par dépôt seulement ; revenir à `notify`
  // est une modification de la politique (versionnée, auditée, 4 yeux : SEC-18).
  on_rematch: z.enum(['notify', 'retire']).optional(),
});

const repoName = z.string().refine(isRepositoryName, 'nom de dépôt non conforme');

export const policyDocumentSchema = z
  .strictObject({
    version: z.literal(1),
    defaults: defaultsSchema,
    rules: rulesSchema,
    waivers_apply_to: waiversApplyToSchema,
    sla: slaSchema,
    overrides: z.strictObject({
      repos: z
        .record(repoName, overrideSchema)
        .refine((repos) => Object.keys(repos).length <= MAX_REPO_OVERRIDES, 'trop de dépôts'),
    }),
  })
  .superRefine((policy, ctx) => {
    const globalIds = new Set(policy.rules.map(({ id }) => id));
    for (const [repo, override] of Object.entries(policy.overrides.repos)) {
      const redefinedIds = new Set(override.rules?.map(({ id }) => id));
      for (const [index, id] of (override.disabled_rules ?? []).entries()) {
        const path = ['overrides', 'repos', repo, 'disabled_rules', index];
        // Une règle intégrée n'est jamais dans `globalIds` : la désactiver est refusé ici aussi.
        if (!globalIds.has(id)) ctx.addIssue({ code: 'custom', path, message: 'règle absente du document' });
        if (redefinedIds.has(id)) ctx.addIssue({ code: 'custom', path, message: 'règle désactivée et redéfinie' });
      }
    }
  });

/** Emplacement (tronqué : il contient des clés reçues) et nature de l'erreur, sans recopier la valeur reçue. */
function describeIssue(issue: z.core.$ZodIssue): string {
  const path = issue.path.length === 0 ? 'document' : issue.path.map(String).join('.');
  const location = path.slice(0, MAX_REPORTED_PATH);
  const reason = issue.code === 'custom' ? issue.message : issue.code;
  return `${location} (${reason})`;
}

/** Valide un document de politique ; lève POLICY_INVALID. Le moteur ne reçoit que des documents validés ici. */
export function parsePolicy(document: unknown): z.infer<typeof policyDocumentSchema> {
  const result = policyDocumentSchema.safeParse(document);
  if (result.success) return result.data;
  const issues = result.error.issues.slice(0, MAX_REPORTED_ISSUES).map(describeIssue);
  throw new LockmasterError('POLICY_INVALID', `politique invalide : ${issues.join(', ')}`);
}
