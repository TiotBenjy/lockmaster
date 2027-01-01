import type { ThemePreference } from '../contracts/theme.types.js';
import { fr } from '../i18n/fr.js';
import type { IconName } from '../icons/list.types.js';
import { Icon } from './Icon.js';

interface ThemeToggleProps {
  readonly theme: ThemePreference;
}

const OPTIONS: ReadonlyArray<{ readonly value: ThemePreference; readonly icon: IconName }> = [
  { value: 'light', icon: 'sun' },
  { value: 'dark', icon: 'moon' },
  { value: 'system', icon: 'desktop' },
];

/** Choix du thème ; masqué sans JavaScript, où la page suit le cookie ou le système. */
export function ThemeToggle({ theme }: ThemeToggleProps) {
  return (
    <fieldset class="theme-toggle" x-data="themeToggle" x-cloak="" x-on:change="chooseTheme">
      <legend class="visually-hidden">{fr.theme.legend}</legend>
      {OPTIONS.map(({ value, icon }) => (
        <label key={value} class="theme-option" title={fr.theme[value]}>
          <input type="radio" name="theme" value={value} checked={value === theme} aria-label={fr.theme[value]} />
          <Icon name={icon} size={20} />
        </label>
      ))}
    </fieldset>
  );
}
