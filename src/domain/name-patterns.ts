// Comparaison de noms de paquets à des motifs (glob dont seul `*` est spécial, ancré, sensible à la casse).
// Les motifs d'une clé et les noms à comparer viennent d'une application peut-être compromise (ADR-0009) : le
// coût est linéaire en longueur du nom et du motif, sans retour en arrière. Entre deux `*`, la première
// occurrence de chaque segment suffit ; elle est cherchée par l'algorithme de Knuth, Morris et Pratt.

interface Segment {
  readonly text: string;
  /** borders[i] : longueur du plus long préfixe propre de `text` qui termine aussi text[0..i]. */
  readonly borders: readonly number[];
}

interface NamePattern {
  readonly prefix: string;
  readonly suffix: string;
  /** Segments entre deux `*`, dans l'ordre. */
  readonly middle: readonly Segment[];
  readonly hasStar: boolean;
}

function segment(text: string): Segment {
  const borders = [0];
  let matched = 0;
  for (let index = 1; index < text.length; index += 1) {
    while (matched > 0 && text[matched] !== text[index]) matched = borders[matched - 1] ?? 0;
    if (text[matched] === text[index]) matched += 1;
    borders.push(matched);
  }
  return { text, borders };
}

function parsePattern(pattern: string): NamePattern {
  const [prefix = '', ...rest] = pattern.split('*');
  const suffix = rest.pop() ?? '';
  const middle = rest.filter((text) => text !== '').map(segment);
  return { prefix, suffix, middle, hasStar: pattern.includes('*') };
}

/** Position qui suit la première occurrence du segment à partir de `from`, sans dépasser `end` ; -1 sinon. */
function endOfFirstMatch(name: string, { text, borders }: Segment, from: number, end: number): number {
  let matched = 0;
  for (let index = from; index < end; index += 1) {
    while (matched > 0 && text[matched] !== name[index]) matched = borders[matched - 1] ?? 0;
    if (text[matched] === name[index]) matched += 1;
    if (matched === text.length) return index + 1;
  }
  return -1;
}

function matches(name: string, pattern: NamePattern): boolean {
  const { prefix, suffix, middle, hasStar } = pattern;
  if (!hasStar) return name === prefix;
  const end = name.length - suffix.length;
  if (end < prefix.length || !name.startsWith(prefix) || !name.endsWith(suffix)) return false;
  let position = prefix.length;
  for (const part of middle) {
    position = endOfFirstMatch(name, part, position, end);
    if (position < 0) return false;
  }
  return true;
}

/** Prépare une fois des motifs à comparer à beaucoup de noms ; une liste vide n'admet aucun nom. */
export function compileNamePatterns(patterns: readonly string[]): (name: string) => boolean {
  const compiled = [...new Set(patterns)].map(parsePattern);
  return (name) => compiled.some((pattern) => matches(name, pattern));
}
