import type { FastifyInstance } from 'fastify';

// Corps des formulaires HTML (application/x-www-form-urlencoded). À enregistrer dans un contexte de routes de
// l'interface web : ailleurs, ce type reste refusé (415), l'API n'acceptant que du JSON (docs/06 §1).

const MAX_FORM_BYTES = 64 * 1024;

/** Champs d'un formulaire ; un champ répété donne une liste, qu'un schéma à valeur simple refuse. */
function parseForm(body: string): Record<string, string | string[]> {
  const params = new URLSearchParams(body);
  // Sans prototype : un champ nommé `__proto__` reste un champ ordinaire.
  const fields: Record<string, string | string[]> = Object.create(null);
  for (const name of new Set(params.keys())) {
    const values = params.getAll(name);
    const [only] = values;
    fields[name] = only !== undefined && values.length === 1 ? only : values;
  }
  return fields;
}

export function registerFormParser(scope: FastifyInstance): void {
  const options = { parseAs: 'string', bodyLimit: MAX_FORM_BYTES } as const;
  scope.addContentTypeParser('application/x-www-form-urlencoded', options, async (_request: unknown, body: string) =>
    parseForm(body),
  );
}
