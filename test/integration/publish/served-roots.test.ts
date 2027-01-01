import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SERVED_ROOTS } from '#publish/layout.js';
import { CHANNEL_PUBLISHERS } from '#publish/publishers.js';

// La vérification d'une cible doit parcourir tout ce que nginx sert : un lien posé par un tiers dans une
// racine oubliée exposerait private/ sans être signalé.

const NGINX_CONF = join(import.meta.dirname, '../../../deploy/nginx/lockmaster-repo.conf');

/** Premier segment des URL servies, d'après chaque bloc `location` qui ne répond pas 404. */
function rootsServedByNginx(): string[] {
  const roots: string[] = [];
  for (const [line, matcher = ''] of readFileSync(NGINX_CONF, 'utf8').matchAll(/^ *location +(.*?) *\{(?: .*)?$/gm)) {
    if (line.includes('return 404;')) continue;
    const alternatives = /^~ "\^\/\(([a-z|]+)\)\//.exec(matcher)?.[1];
    const prefix = /^\/([a-z]+)\/$/.exec(matcher)?.[1];
    const names = alternatives ?? prefix;
    // Une forme nouvelle doit être comprise ici, jamais ignorée.
    if (names === undefined) throw new Error(`location non reconnue : ${line}`);
    roots.push(...names.split('|'));
  }
  return roots;
}

describe('racines surveillées', () => {
  it('sont exactement celles que nginx sert', () => {
    expect([...SERVED_ROOTS].sort()).toEqual(rootsServedByNginx().sort());
    expect([...SERVED_ROOTS].sort()).toEqual(['apk', 'apt', 'keys', 'rpm', 'snapshots']);
  });

  it('contiennent la racine de chaque publieur', () => {
    for (const publisher of CHANNEL_PUBLISHERS.values()) expect(SERVED_ROOTS).toContain(publisher.publicRoot);
  });
});
