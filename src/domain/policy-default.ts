import type { PolicyDocument } from './policy.types.js';

// Politique par défaut (docs/04 §3, S6). Les règles intégrées de SEC-02, dont `maintainer-scripts`, n'y
// figurent pas : elles s'appliquent quel que soit le document.

export const DEFAULT_POLICY: PolicyDocument = {
  version: 1,
  defaults: { verdict: 'allow' },
  rules: [
    { id: 'kev', when: { in_kev: true }, verdict: 'block' },
    { id: 'critical-fixable', when: { severity: ['critical'], fix_available: true }, verdict: 'block' },
    { id: 'critical', when: { severity: ['critical'] }, verdict: 'review' },
    { id: 'high-exploitable', when: { severity: ['high'], epss_percentile_gte: 0.9 }, verdict: 'review' },
    { id: 'high', when: { severity: ['high'] }, verdict: 'warn' },
  ],
  waivers_apply_to: ['warn', 'review', 'block'],
  sla: { review_hours: 72 },
  overrides: { repos: {} },
};
