import type { PackageState } from '#pipeline/state.types.js';
import { fr } from '../i18n/fr.js';
import type { IconName } from '../icons/list.types.js';
import { Badge } from './Badge.js';
import type { Tone } from './Badge.types.js';

/** État d'une version de paquet, ou `published` pour une version présente dans un canal. */
type BadgeState = PackageState | 'published';

interface StateBadgeProps {
  readonly state: BadgeState;
}

const APPEARANCE: Readonly<Record<BadgeState, { readonly tone: Tone; readonly icon: IconName }>> = {
  received: { tone: 'neutral', icon: 'clock' },
  validating: { tone: 'info', icon: 'spinner' },
  scanning: { tone: 'info', icon: 'spinner' },
  pending_review: { tone: 'warn', icon: 'warning' },
  approved: { tone: 'ok', icon: 'check-circle' },
  published: { tone: 'ok', icon: 'check-circle' },
  rejected: { tone: 'danger', icon: 'x-circle' },
  error: { tone: 'danger', icon: 'warning-circle' },
  deleted: { tone: 'neutral', icon: 'prohibit' },
};

export function StateBadge({ state }: StateBadgeProps) {
  const { tone, icon } = APPEARANCE[state];
  return (
    <Badge tone={tone} icon={icon}>
      {fr.packageState[state]}
    </Badge>
  );
}
