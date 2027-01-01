import { fr } from '../i18n/fr.js';
import type { IconName } from '../icons/list.types.js';
import type { Tone } from './Badge.types.js';
import type { FlashMessage } from './Flash.types.js';
import { Icon } from './Icon.js';
import { IconButton } from './IconButton.js';

interface FlashProps {
  readonly messages: readonly FlashMessage[];
}

const APPEARANCE: Readonly<Record<FlashMessage['kind'], { readonly tone: Tone; readonly icon: IconName }>> = {
  success: { tone: 'ok', icon: 'check-circle' },
  info: { tone: 'info', icon: 'info' },
  warning: { tone: 'warn', icon: 'warning' },
  error: { tone: 'danger', icon: 'warning-circle' },
};

function FlashItem({ message }: { readonly message: FlashMessage }) {
  const { kind, text, action } = message;
  const { tone, icon } = APPEARANCE[kind];
  return (
    <div
      class="flash"
      role={kind === 'error' ? 'alert' : 'status'}
      data-flash=""
      data-autodismiss={kind === 'success' ? '' : undefined}
      x-init="watchFlash"
      x-on:mouseenter="holdFlash"
      x-on:mouseleave="releaseFlash"
      x-on:focusin="holdFlash"
      x-on:focusout="releaseFlash"
    >
      <Icon name={icon} size={20} tone={tone} />
      <div class="flash-body">
        <p>{text}</p>
        {action !== undefined && <a href={action.href}>{action.label}</a>}
      </div>
      <IconButton icon="x" label={fr.flash.dismiss} x-cloak="" x-on:click="dismissFlash" />
    </div>
  );
}

/** File de messages ; htmx peut en ajouter dans `#flash` (échange hors bande), ils y sont annoncés. */
export function Flash({ messages }: FlashProps) {
  return (
    <div id="flash" class="flash-region" aria-live="polite" x-data="flashQueue">
      {messages.map((message) => (
        <FlashItem key={message.text} message={message} />
      ))}
    </div>
  );
}
