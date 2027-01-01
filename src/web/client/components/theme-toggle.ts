import type { ThemePreference } from '../../contracts/theme.types.js';
import type { AlpineComponent } from '../alpine.types.js';

const ONE_YEAR_S = 31_536_000;

interface ThemeToggle {
  chooseTheme(event: Event): void;
}

function isThemePreference(value: string): value is ThemePreference {
  return value === 'light' || value === 'dark' || value === 'system';
}

/** Préférence d'affichage, non sensible : le serveur la relit pour rendre `data-theme` sans clignotement. */
function rememberTheme(theme: ThemePreference): void {
  const secure = window.location.protocol === 'https:' ? '; Secure' : '';
  // biome-ignore lint/suspicious/noDocumentCookie: l'API CookieStore manque encore à des navigateurs pris en charge.
  document.cookie = `lockmaster_theme=${theme}; Path=/; Max-Age=${ONE_YEAR_S}; SameSite=Lax${secure}`;
}

/** Choix du thème clair, sombre ou du système, appliqué sans rechargement. */
export function themeToggle(): AlpineComponent<ThemeToggle> {
  return {
    chooseTheme(event) {
      const { value } = event.target as HTMLInputElement;
      if (!isThemePreference(value)) return;
      document.documentElement.dataset['theme'] = value;
      rememberTheme(value);
    },
  };
}
