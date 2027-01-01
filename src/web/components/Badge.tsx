import type { ComponentChildren } from 'preact';
import type { IconName } from '../icons/list.types.js';
import type { Tone } from './Badge.types.js';
import { Icon } from './Icon.js';

interface BadgeProps {
  /** Libellé écrit : la couleur ne porte jamais seule l'information. */
  readonly children: ComponentChildren;
  /** Sans couleur d'état, le badge est neutre (compteur, étiquette). */
  readonly tone?: Tone;
  /** Icône de l'état ; à défaut, un état s'affiche avec une pastille. */
  readonly icon?: IconName;
}

export function Badge({ children, tone, icon }: BadgeProps) {
  return (
    <span class="badge">
      {tone !== undefined && icon !== undefined && <Icon name={icon} tone={tone} />}
      {tone !== undefined && icon === undefined && <span class={`badge-dot tone-${tone}`} aria-hidden="true" />}
      {children}
    </span>
  );
}
