import type { ButtonHTMLAttributes, ComponentChildren } from 'preact';
import type { ButtonVariant } from './Button.types.js';
import { Icon } from './Icon.js';

interface ButtonProps extends Omit<ButtonHTMLAttributes, 'class' | 'type' | 'children'> {
  readonly variant?: ButtonVariant;
  readonly type?: 'button' | 'submit';
  /** Requête en cours : désactivé, libellé conservé, indicateur visible. */
  readonly busy?: boolean;
  readonly children: ComponentChildren;
}

export function Button({ variant = 'secondary', type = 'button', busy = false, children, ...rest }: ButtonProps) {
  const state = busy ? { disabled: true, 'aria-busy': true } : {};
  return (
    <button {...rest} {...state} type={type} class={`button button-${variant}`}>
      <Icon name="spinner" size={20} class="button-busy spin" />
      {children}
    </button>
  );
}
