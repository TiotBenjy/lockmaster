// Valeurs admises par la politique (docs/04 §3), partagées par le schéma du document et par le moteur.

/** Du moins sévère au plus sévère : l'ordre fait foi quand plusieurs règles se déclenchent. */
export const POLICY_VERDICTS = ['allow', 'warn', 'review', 'block'] as const;

export const SEVERITIES = ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'] as const;

export const PACKAGE_ORIGINS = ['upload', 'import', 'mirror'] as const;

/** Règles intégrées « intégrité de la flotte » (SEC-02), dans l'ordre de docs/04 §3. */
export const INTEGRITY_RULE_IDS = [
  'new-name',
  'protected-name',
  'name-not-owned',
  'epoch-change',
  'shadowing',
  'essential',
  'sensitive-content',
  'version-jump',
  'maintainer-scripts',
  'distro-eol',
] as const;

/** Identifiant sous lequel `defaults.verdict` figure parmi les règles déclenchées. */
export const DEFAULT_RULE_ID = 'default';

/** Identifiant sous lequel figure la mise en revue d'un paquet accepté que son canal ne peut plus lister. */
export const CHANNEL_BUDGET_RULE_ID = 'channel-budget';
