import type { Permission } from '#auth/permissions.js';
import { fr } from '../i18n/fr.js';
import type { IconName } from '../icons/list.types.js';
import { Icon } from './Icon.js';

interface NavProps {
  readonly permissions: readonly Permission[];
  /** Chemin de la page, sans la query string. */
  readonly currentPath: string;
}

interface NavEntry {
  readonly href: string;
  readonly label: string;
  readonly icon: IconName;
  /** Une seule suffit ; absente, l'entrée est montrée à tout compte connecté. */
  readonly anyOf?: readonly Permission[];
}

// Confort d'affichage : chaque route contrôle elle-même l'accès (docs/02 §3.5, docs/06 §2).
const MAIN_ENTRIES: readonly NavEntry[] = [
  { href: '/', label: fr.nav.dashboard, icon: 'gauge' },
  { href: '/review', label: fr.nav.review, icon: 'shield-check', anyOf: ['review:decide', 'system:read'] },
  { href: '/vulns', label: fr.nav.vulnerabilities, icon: 'bug', anyOf: ['repo:read'] },
  { href: '/promotions', label: fr.nav.promotions, icon: 'arrows-left-right', anyOf: ['pkg:promote', 'system:read'] },
  {
    href: '/sources',
    label: fr.nav.sources,
    icon: 'cloud-arrow-down',
    anyOf: ['source:manage', 'import:run', 'system:read'],
  },
  { href: '/stats', label: fr.nav.stats, icon: 'chart-bar', anyOf: ['repo:read'] },
];

const ADMIN_ENTRIES: readonly NavEntry[] = [
  { href: '/admin/repos', label: fr.nav.repositories, icon: 'stack', anyOf: ['repo:manage', 'system:read'] },
  { href: '/admin/users', label: fr.nav.users, icon: 'users', anyOf: ['user:manage', 'system:read'] },
  { href: '/admin/groups', label: fr.nav.groups, icon: 'users-three', anyOf: ['user:manage', 'system:read'] },
  { href: '/admin/directory', label: fr.nav.directory, icon: 'address-book', anyOf: ['user:manage', 'system:read'] },
  { href: '/audit', label: fr.nav.audit, icon: 'clipboard-text', anyOf: ['audit:read'] },
  { href: '/admin/health', label: fr.nav.health, icon: 'heartbeat', anyOf: ['system:read'] },
  {
    href: '/admin/settings',
    label: fr.nav.settings,
    icon: 'gear',
    anyOf: ['settings:manage', 'policy:manage', 'key:manage', 'system:read'],
  },
];

function isVisible(entry: NavEntry, permissions: readonly Permission[]): boolean {
  if (entry.anyOf === undefined) return true;
  return entry.anyOf.some((permission) => permissions.includes(permission));
}

/** Une sous-page (`/sources/12`) garde son entrée active ; l'accueil ne vaut que pour lui-même. */
function isActive(href: string, currentPath: string): boolean {
  if (href === currentPath) return true;
  return href !== '/' && currentPath.startsWith(`${href}/`);
}

interface NavListProps {
  readonly entries: readonly NavEntry[];
  readonly currentPath: string;
}

function NavList({ entries, currentPath }: NavListProps) {
  return (
    <ul class="nav-list">
      {entries.map(({ href, label, icon }) => (
        <li key={href}>
          <a class="nav-link" href={href} aria-current={isActive(href, currentPath) ? 'page' : undefined}>
            <Icon name={icon} size={24} />
            {label}
          </a>
        </li>
      ))}
    </ul>
  );
}

export function Nav({ permissions, currentPath }: NavProps) {
  const mainEntries = MAIN_ENTRIES.filter((entry) => isVisible(entry, permissions));
  const adminEntries = ADMIN_ENTRIES.filter((entry) => isVisible(entry, permissions));
  return (
    <nav id="app-nav" class="app-nav" aria-label={fr.nav.label} x-bind:data-state="navState">
      <div class="nav-group">
        <NavList entries={mainEntries} currentPath={currentPath} />
      </div>
      {adminEntries.length > 0 && (
        <div class="nav-group">
          <p class="nav-heading">{fr.nav.administration}</p>
          <NavList entries={adminEntries} currentPath={currentPath} />
        </div>
      )}
    </nav>
  );
}
