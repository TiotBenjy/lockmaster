import type { ComponentChildren } from 'preact';
import type { Permission } from '#auth/permissions.js';
import type { ThemePreference } from '../contracts/theme.types.js';
import { HTMX_CONFIG } from '../htmx-config.js';
import { fr } from '../i18n/fr.js';
import { Flash } from './Flash.js';
import type { FlashMessage } from './Flash.types.js';
import { Icon } from './Icon.js';
import { IconButton } from './IconButton.js';
import { Nav } from './Nav.js';
import { ThemeToggle } from './ThemeToggle.js';

interface LayoutProps {
  /** Titre de la page : `<title>` et unique `h1`. */
  readonly title: string;
  readonly instanceName: string;
  readonly theme: ThemePreference;
  readonly csrfToken: string;
  readonly currentPath: string;
  /** Compte connecté ; null sur les pages de connexion, qui n'ont pas de navigation. */
  readonly account: { readonly name: string; readonly permissions: readonly Permission[] } | null;
  readonly flashes: readonly FlashMessage[];
  readonly children: ComponentChildren;
}

const MAIN_ID = 'main';

function Head({ title, instanceName }: Pick<LayoutProps, 'title' | 'instanceName'>) {
  return (
    <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <meta name="htmx-config" content={JSON.stringify(HTMX_CONFIG)} />
      <title>{`${title} - ${instanceName}`}</title>
      <link
        rel="preload"
        href="/static/fonts/inter-latin-wght-normal.woff2"
        as="font"
        type="font/woff2"
        crossorigin="anonymous"
      />
      <link rel="stylesheet" href="/static/app.css" />
      <script src="/static/vendor/htmx.min.js" defer />
      <script src="/static/app.js" defer />
    </head>
  );
}

function Header({ instanceName, theme, account }: Pick<LayoutProps, 'instanceName' | 'theme' | 'account'>) {
  return (
    <header class="app-header">
      {account !== null && (
        <IconButton
          icon="list"
          label={fr.layout.menu}
          class="nav-toggle"
          tipAlign="start"
          aria-controls="app-nav"
          x-cloak=""
          x-ref="navToggle"
          x-bind:aria-expanded="navOpen"
          x-on:click="toggleNav"
        />
      )}
      <a class="app-name" href="/">
        {instanceName}
      </a>
      <div class="app-header-end">
        <ThemeToggle theme={theme} />
        {account !== null && (
          <a class="account-link" href="/me" title={fr.layout.account}>
            <Icon name="user-circle" size={24} />
            {account.name}
          </a>
        )}
      </div>
    </header>
  );
}

/** Document complet : en-tête, navigation selon les permissions, messages, titre et contenu. */
export function Layout(props: LayoutProps) {
  const { title, instanceName, theme, csrfToken, currentPath, account, flashes, children } = props;
  return (
    <html lang="fr" data-theme={theme}>
      <Head title={title} instanceName={instanceName} />
      <body hx-headers={JSON.stringify({ 'X-CSRF-Token': csrfToken })}>
        <a class="skip-link" href={`#${MAIN_ID}`}>
          {fr.layout.skipLink}
        </a>
        <div x-data="navDisclosure" x-on:keydown="closeNavOnEscape">
          <Header instanceName={instanceName} theme={theme} account={account} />
          <div class={account === null ? undefined : 'app-body'}>
            {account !== null && <Nav permissions={account.permissions} currentPath={currentPath} />}
            <main id={MAIN_ID} class="app-main" tabindex={-1}>
              <Flash messages={flashes} />
              <div class="page">
                <h1>{title}</h1>
                {children}
              </div>
            </main>
          </div>
        </div>
      </body>
    </html>
  );
}
