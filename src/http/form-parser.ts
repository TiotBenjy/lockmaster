import type { FastifyInstance } from 'fastify';
import { LockmasterError } from '#domain/errors.js';

// Corps des formulaires HTML (application/x-www-form-urlencoded). À enregistrer dans un contexte de routes de
// l'interface web : ailleurs, ce type reste refusé (415), l'API n'acceptant que du JSON (docs/06 §1).

//
// Ce code s'exécute avant le contrôle CSRF, pour n'importe qui : son coût doit rester proportionnel à la taille du
// corps (SEC-22). D'où une seule passe, et un nombre de champs vérifié avant tout découpage.

/** Plafond par défaut ; une route peut en déclarer un plus petit (`bodyLimit`). */
const MAX_FORM_BYTES = 64 * 1024;
const MAX_FIELDS = 100;

/** Lève une erreur 400 si le corps a trop de champs ; s'arrête au premier de trop. */
function assertFieldCount(body: string): void {
  let separators = 0;
  for (let at = body.indexOf('&'); at !== -1; at = body.indexOf('&', at + 1)) {
    separators += 1;
    if (separators >= MAX_FIELDS) {
      throw Object.assign(new LockmasterError('FORM_TOO_MANY_FIELDS', 'trop de champs'), { statusCode: 400 });
    }
  }
}

/** Champs d'un formulaire ; un champ répété donne une liste, qu'un schéma à valeur simple refuse. */
function parseForm(body: string): Record<string, string | string[]> {
  assertFieldCount(body);
  // Sans prototype : un champ nommé `__proto__` reste un champ ordinaire.
  const fields: Record<string, string | string[]> = Object.create(null);
  for (const [name, value] of new URLSearchParams(body)) {
    const previous = fields[name];
    if (previous === undefined) fields[name] = value;
    else if (typeof previous === 'string') fields[name] = [previous, value];
    else previous.push(value);
  }
  return fields;
}

export function registerFormParser(scope: FastifyInstance): void {
  const options = { parseAs: 'string', bodyLimit: MAX_FORM_BYTES } as const;
  scope.addContentTypeParser('application/x-www-form-urlencoded', options, async (_request: unknown, body: string) =>
    parseForm(body),
  );
}
