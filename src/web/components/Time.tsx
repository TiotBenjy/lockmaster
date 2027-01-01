import { fr } from '../i18n/fr.js';

interface TimeProps {
  /** Instants en millisecondes depuis l'époque Unix. */
  readonly at: number;
  readonly now: number;
  /** Fuseau d'affichage ; à défaut, celui du serveur. */
  readonly timeZone?: string;
}

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

const RELATIVE = new Intl.RelativeTimeFormat('fr-FR', { numeric: 'always' });

function formatRelative(differenceMs: number): string {
  const distance = Math.abs(differenceMs);
  if (distance < MINUTE_MS) return RELATIVE.format(Math.trunc(differenceMs / 1_000), 'second');
  if (distance < HOUR_MS) return RELATIVE.format(Math.trunc(differenceMs / MINUTE_MS), 'minute');
  if (distance < DAY_MS) return RELATIVE.format(Math.trunc(differenceMs / HOUR_MS), 'hour');
  return RELATIVE.format(Math.trunc(differenceMs / DAY_MS), 'day');
}

function formatAbsolute(date: Date, timeZone: string | undefined): string {
  return new Intl.DateTimeFormat('fr-FR', { dateStyle: 'medium', timeStyle: 'short', timeZone }).format(date);
}

/** Date absolue, avec la date relative en infobulle. Une date illisible n'empêche pas d'afficher la page. */
export function Time({ at, now, timeZone }: TimeProps) {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return <span>{fr.time.unknown}</span>;
  const difference = at - now;
  return (
    <time datetime={date.toISOString()} title={Number.isFinite(difference) ? formatRelative(difference) : undefined}>
      {formatAbsolute(date, timeZone)}
    </time>
  );
}
