import type { ButtonHTMLAttributes } from 'preact';
import type { IconName } from '../icons/list.types.js';
import { Icon } from './Icon.js';

interface IconButtonProps extends Omit<ButtonHTMLAttributes, 'class' | 'type' | 'children' | 'aria-label'> {
  readonly icon: IconName;
  /** Nom accessible, affiché aussi en infobulle au survol et au focus. */
  readonly label: string;
  /** Classe de placement, en plus de `icon-button`. */
  readonly class?: string;
  /** Bord du bouton sur lequel s'aligne l'infobulle : `start` près du bord gauche de la page. */
  readonly tipAlign?: 'start' | 'end';
}

export function IconButton({ icon, label, class: extraClass, tipAlign = 'end', ...rest }: IconButtonProps) {
  const classes = extraClass === undefined ? 'icon-button' : `icon-button ${extraClass}`;
  const tipClasses = tipAlign === 'start' ? 'icon-button-tip icon-button-tip-start' : 'icon-button-tip';
  return (
    <button {...rest} type="button" class={classes} aria-label={label}>
      <Icon name={icon} size={20} />
      <span class={tipClasses} aria-hidden="true">
        {label}
      </span>
    </button>
  );
}
