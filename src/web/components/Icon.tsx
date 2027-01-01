import { ICON_PATHS } from '../icons/generated.js';
import type { IconName } from '../icons/list.types.js';
import type { Tone } from './Badge.types.js';

interface IconProps {
  readonly name: IconName;
  /** 16 px dans le texte et les tableaux, 20 px dans un bouton, 24 px dans la navigation (docs/12 §7). */
  readonly size?: 16 | 20 | 24;
  readonly tone?: Tone;
  /** Classe supplémentaire (animation). */
  readonly class?: string;
  /** Texte alternatif, seulement si l'icône porte seule le sens ; sinon elle est décorative. */
  readonly label?: string;
}

export function Icon({ name, size = 16, tone, class: extraClass, label }: IconProps) {
  const classes = ['icon'];
  if (size !== 16) classes.push(`icon-${size}`);
  if (tone !== undefined) classes.push(`tone-${tone}`);
  if (extraClass !== undefined) classes.push(extraClass);
  const path = <path d={ICON_PATHS[name]} />;
  if (label === undefined) {
    return (
      <svg class={classes.join(' ')} viewBox="0 0 256 256" aria-hidden="true">
        {path}
      </svg>
    );
  }
  return (
    <svg class={classes.join(' ')} viewBox="0 0 256 256" role="img" aria-label={label}>
      {path}
    </svg>
  );
}
