// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { internalPath } from '#domain/internal-path.js';
import { find } from '#test/helpers/alpine.js';
import { REPO_ROOT } from '#test/helpers/run-script.js';
import { show } from '#test/helpers/web.js';
import { Badge } from '#web/components/Badge.js';
import { Button } from '#web/components/Button.js';
import { EmptyState } from '#web/components/EmptyState.js';
import { Icon } from '#web/components/Icon.js';
import { IconButton } from '#web/components/IconButton.js';
import { Pager } from '#web/components/Pager.js';
import { SeverityBadge } from '#web/components/SeverityBadge.js';
import { Skeleton } from '#web/components/Skeleton.js';
import { StateBadge } from '#web/components/StateBadge.js';
import { Table } from '#web/components/Table.js';
import type { Column } from '#web/components/Table.types.js';
import { Time } from '#web/components/Time.js';
import { ICON_PATHS } from '#web/icons/generated.js';

const text = (selector: string) => find(selector).textContent;

describe('Icon', () => {
  it('est décorative par défaut, nommée si elle porte seule le sens', async () => {
    await show(<Icon name="warning" />);
    expect(find('svg').getAttribute('aria-hidden')).toBe('true');
    expect(find('path').getAttribute('d')).toBe(ICON_PATHS.warning);
    await show(<Icon name="warning" label="Attention" size={20} />);
    expect(find('svg').getAttribute('role')).toBe('img');
    expect(find('svg').getAttribute('aria-label')).toBe('Attention');
    expect(find('svg').hasAttribute('aria-hidden')).toBe(false);
  });
});

describe('badges', () => {
  it("un badge neutre n'a ni icône ni pastille, et échappe son texte", async () => {
    await show(<Badge>{'<b>12</b>'}</Badge>);
    expect(text('.badge')).toBe('<b>12</b>');
    expect(find('.badge').children).toHaveLength(0);
  });

  it.each([
    ['approved', 'Approuvé', 'tone-ok'],
    ['published', 'Publié', 'tone-ok'],
    ['pending_review', 'En revue', 'tone-warn'],
    ['rejected', 'Rejeté', 'tone-danger'],
    ['error', 'Erreur', 'tone-danger'],
    ['scanning', 'Analyse en cours', 'tone-info'],
    ['deleted', 'Supprimé', 'tone-neutral'],
  ] as const)("état %s : libellé écrit, couleur sur l'icône seule", async (state, label, tone) => {
    await show(<StateBadge state={state} />);
    expect(text('.badge')).toBe(label);
    expect(find('.badge').className).toBe('badge');
    expect(find('.badge svg').getAttribute('class')).toContain(tone);
    expect(find('.badge svg').getAttribute('aria-hidden')).toBe('true');
  });

  it.each([
    ['critical', 'Critique'],
    ['high', 'Haute'],
    ['medium', 'Moyenne'],
    ['low', 'Basse'],
    ['negligible', 'Négligeable'],
    ['unknown', 'Inconnue'],
  ] as const)('sévérité %s : carré de couleur et libellé', async (severity, label) => {
    await show(<SeverityBadge severity={severity} />);
    expect(text('.badge')).toBe(label);
    expect(find('.badge > span').className).toBe(`severity-mark severity-${severity}`);
  });
});

describe('boutons', () => {
  it('ne soumet pas un formulaire par mégarde', async () => {
    await show(<Button>Filtrer</Button>);
    expect(find('button').getAttribute('type')).toBe('button');
    expect(find('button').className).toBe('button button-secondary');
  });

  it('occupé : désactivé, annoncé, libellé conservé', async () => {
    await show(
      <Button variant="primary" type="submit" busy>
        Approuver
      </Button>,
    );
    expect(find<HTMLButtonElement>('button').disabled).toBe(true);
    expect(find('button').getAttribute('aria-busy')).toBe('true');
    expect(text('button')).toBe('Approuver');
  });

  it('un bouton icône a un nom accessible et une infobulle', async () => {
    await show(<IconButton icon="x" label="Fermer" />);
    expect(find('button').getAttribute('aria-label')).toBe('Fermer');
    expect(text('.icon-button-tip')).toBe('Fermer');
    expect(find('.icon-button-tip').getAttribute('aria-hidden')).toBe('true');
  });
});

interface Row {
  readonly name: string;
  readonly size: number;
}

describe('Table', () => {
  const columns: readonly Column<Row>[] = [
    {
      key: 'name',
      header: 'Nom',
      sort: { href: internalPath('/packages?sort=-name'), direction: 'ascending' },
      cell: (row) => <a href={`/p/${row.name}`}>{row.name}</a>,
    },
    { key: 'size', header: 'Taille', isNumeric: true, cell: (row) => row.size },
  ];
  const table = (rows: readonly Row[]) => (
    <Table
      label="Paquets"
      columns={columns}
      rows={rows}
      rowKey={(row) => row.name}
      empty={
        <EmptyState message="Aucun paquet." action={{ href: internalPath('/setup'), label: 'Configurer la CI' }} />
      }
    />
  );

  it('défile dans une région nommée et atteignable au clavier', async () => {
    await show(table([{ name: 'bash', size: 12 }]));
    const region = find('.table-region');
    expect(region.getAttribute('aria-label')).toBe('Paquets');
    expect(region.getAttribute('tabindex')).toBe('0');
  });

  it('expose le tri et aligne les nombres', async () => {
    await show(table([{ name: 'bash', size: 12 }]));
    const [name, size] = document.querySelectorAll('th');
    expect(name?.getAttribute('scope')).toBe('col');
    expect(name?.getAttribute('aria-sort')).toBe('ascending');
    expect(name?.querySelector('a')?.getAttribute('href')).toBe('/packages?sort=-name');
    expect(size?.hasAttribute('aria-sort')).toBe(false);
    expect(size?.className).toBe('numeric');
    expect(document.querySelectorAll('td')[1]?.className).toBe('numeric');
  });

  it("vide : l'explication et l'action remplacent le tableau", async () => {
    await show(table([]));
    expect(document.querySelector('table')).toBeNull();
    expect(text('.empty-state p')).toBe('Aucun paquet.');
    expect(find('.empty-state a').getAttribute('href')).toBe('/setup');
  });
});

describe('Pager', () => {
  it('ne propose que les pages qui existent', async () => {
    await show(
      <Pager label="Pages des paquets" summary="50 paquets" nextHref={internalPath('/packages?cursor=abc')} />,
    );
    expect(find('nav').getAttribute('aria-label')).toBe('Pages des paquets');
    const links = [...document.querySelectorAll('a')].map((link) => [link.textContent, link.getAttribute('rel')]);
    expect(links).toEqual([['Suivant', 'next']]);
    await show(<Pager label="Pages" summary="50 paquets" previousHref={internalPath('/packages?before=abc')} />);
    expect(text('a')).toBe('Précédent');
  });
});

describe('Time', () => {
  const at = Date.UTC(2026, 9, 25, 12, 3);
  it.each([
    [at + 30_000, 'il y a 30 secondes'],
    [at + 180_000, 'il y a 3 minutes'],
    [at + 2 * 3_600_000, 'il y a 2 heures'],
    [at + 3 * 86_400_000, 'il y a 3 jours'],
    [at - 2 * 3_600_000, 'dans 2 heures'],
  ])('date absolue, relative en infobulle (%i)', async (now, relative) => {
    await show(<Time at={at} now={now} timeZone="Europe/Paris" />);
    expect(text('time')).toBe('25 oct. 2026, 13:03');
    expect(find('time').getAttribute('datetime')).toBe('2026-10-25T12:03:00.000Z');
    expect(find('time').getAttribute('title')).toBe(relative);
  });
});

describe('Time, valeurs invalides', () => {
  const now = Date.UTC(2026, 9, 25);
  it.each([Number.NaN, Number.POSITIVE_INFINITY, 8_640_000_000_000_001, -8_640_000_000_000_001])(
    'date hors plage (%d) : texte neutre',
    async (at) => {
      await show(<Time at={at} now={now} />);
      expect(document.body.textContent).toBe('Date inconnue');
      expect(document.querySelector('time')).toBeNull();
    },
  );

  it.each([Number.NaN, Number.NEGATIVE_INFINITY])(
    'instant de référence invalide (%d) : date sans infobulle',
    async (bad) => {
      await show(<Time at={now} now={bad} timeZone="UTC" />);
      expect(text('time')).toBe('25 oct. 2026, 00:00');
      expect(find('time').hasAttribute('title')).toBe(false);
    },
  );
});

describe('texte sur une ligne', () => {
  it('dates, nombres et badges ne se coupent pas ; une cellule de texte le peut', async () => {
    const columns: readonly Column<number>[] = [
      { key: 'at', header: 'Date', cell: (at) => <Time at={at} now={at} /> },
      { key: 'size', header: 'Taille', isNumeric: true, cell: () => '12 Mo' },
      { key: 'state', header: 'État', cell: () => <StateBadge state="scanning" /> },
      { key: 'name', header: 'Nom', cell: () => 'un nom long' },
    ];
    const row = Date.UTC(2026, 9, 25);
    await show(<Table label="Paquets" columns={columns} rows={[row]} rowKey={String} empty={<p />} />);
    const sheet = document.createElement('style');
    sheet.textContent = readFileSync(join(REPO_ROOT, 'src/web/static/app.css'), 'utf8').replace(/^@import.*$/m, '');
    document.head.append(sheet);
    try {
      const wrapping = (selector: string) => getComputedStyle(find(selector)).whiteSpace;
      for (const selector of ['td time', 'td.numeric', 'td .badge'])
        expect(wrapping(selector), selector).toBe('nowrap');
      expect(wrapping('td:last-child')).not.toBe('nowrap');
    } finally {
      sheet.remove();
    }
  });
});

describe('Skeleton', () => {
  it('annonce le chargement, réserve la place', async () => {
    await show(<Skeleton lines={3} />);
    expect(text('[role="status"]')).toBe('Chargement en cours');
    const lines = document.querySelectorAll('.skeleton-line');
    expect(lines).toHaveLength(3);
    for (const line of lines) expect(line.getAttribute('aria-hidden')).toBe('true');
  });
});
