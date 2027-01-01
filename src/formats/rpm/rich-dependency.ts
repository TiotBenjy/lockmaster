// Dépendances riches de RPM, `(a >= 1 and (b or c))` : noms cités, pour savoir quels paquets une relation vise
// (SEC-02). Un nom s'arrête à un blanc, à une virgule ou à une parenthèse fermante qu'il n'a pas ouverte, si bien
// que `libfoo.so.1()(64bit)` est un seul nom (SKIPNONWHITEX, lib/rpmds.c de rpm 4.19).

const OPERATORS = new Set(['and', 'or', 'if', 'else', 'with', 'without', 'unless']);
const COMPARISON = /^[<>=]{1,2}$/;
const SEPARATOR = /[\s,]/;

/**
 * Fin du mot qui commence à `start`. Un opérateur s'arrête aussi à une parenthèse ouvrante : collé au groupe qui
 * suit, `and(openssl)` cacherait sinon le nom openssl.
 */
function endOfWord(text: string, start: number, stopsAtGroup: boolean): number {
  let depth = 0;
  for (let position = start; position < text.length; position += 1) {
    const char = text.charAt(position);
    if (SEPARATOR.test(char)) return position;
    if (char === '(') {
      if (stopsAtGroup) return position;
      depth += 1;
    }
    if (char === ')') {
      if (depth === 0) return position;
      depth -= 1;
    }
  }
  return text.length;
}

/**
 * Noms cités, dans l'ordre, répétitions comprises. Ne lève jamais : un mot inattendu est rendu comme un nom, pour
 * qu'une écriture mal formée ne cache pas ce qu'elle vise. Rendus un à un : l'appelant arrête la lecture quand une
 * dépendance en cite trop.
 */
export function* richDependencyNames(text: string): Generator<string> {
  let expected: 'name' | 'operator' | 'version' = 'name';
  let position = 0;
  while (position < text.length) {
    const char = text.charAt(position);
    if (SEPARATOR.test(char)) {
      position += 1;
      continue;
    }
    if (char === '(' || char === ')') {
      expected = char === '(' ? 'name' : 'operator';
      position += 1;
      continue;
    }
    const end = endOfWord(text, position, expected === 'operator');
    const word = text.slice(position, end);
    position = end;
    if (expected === 'version') {
      expected = 'operator';
    } else if (expected === 'operator' && COMPARISON.test(word)) {
      expected = 'version';
    } else if (expected === 'operator' && OPERATORS.has(word)) {
      expected = 'name';
    } else {
      yield word;
      expected = 'operator';
    }
  }
}
