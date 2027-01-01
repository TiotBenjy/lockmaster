import type { Severity } from '#domain/policy.types.js';
import { fr } from '../i18n/fr.js';
import { Badge } from './Badge.js';

interface SeverityBadgeProps {
  readonly severity: Severity;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  return (
    <Badge>
      <span class={`severity-mark severity-${severity}`} aria-hidden="true" />
      {fr.severity[severity]}
    </Badge>
  );
}
