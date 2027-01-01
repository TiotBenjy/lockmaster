import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '#test/helpers/run-script.js';

// SEC-12 et invariant 10 : aucune source de src/web ne contourne l'échappement du TSX ni la CSP, et les
// attributs Alpine ne portent que des noms simples (ADR-0011).

const WEB = join(REPO_ROOT, 'src/web');
const sources = readdirSync(WEB, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile() && /\.tsx?$/.test(entry.name))
  .map((entry) => join(entry.parentPath, entry.name))
  .map((path) => ({ path: path.slice(REPO_ROOT.length + 1), code: readFileSync(path, 'utf8') }));

interface ForbiddenPattern {
  readonly name: string;
  readonly pattern: RegExp;
  readonly example: string;
}

const FORBIDDEN: readonly ForbiddenPattern[] = [
  { name: 'x-html', pattern: /x-html/, example: '<p x-html="a" />' },
  { name: 'HTML brut en JSX', pattern: /dangerouslySetInnerHTML/, example: '<p dangerouslySetInnerHTML={a} />' },
  {
    name: 'écriture de HTML dans le DOM',
    pattern: /\b(?:innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|parseFromString|srcdoc)\b/,
    example: 'element.innerHTML = a',
  },
  { name: 'document.write', pattern: /\bdocument\.write/, example: 'document.write(a)' },
  { name: 'style en ligne', pattern: /\sstyle=|<style\b/, example: '<p style="color:red" />' },
  { name: 'gestionnaire en ligne', pattern: /\son[a-zA-Z]+=/, example: '<p onclick="a()" />' },
  { name: 'évaluation htmx', pattern: /hx-on\b|hx-vars|["'`]js:/, example: '<p hx-on:click="a()" />' },
  { name: 'URL javascript:', pattern: /javascript:/i, example: '<a href="javascript:a()" />' },
  {
    name: 'filtre de hx-trigger',
    pattern: /hx-trigger["']?\s*[=:]\s*\{?\s*["'`][^"'`]*\[/,
    example: '<p hx-trigger="click[event.ctrlKey]" />',
  },
  { name: 'attribut Alpine calculé', pattern: /`x-[^`]*\$\{/, example: `{ [\`x-on:\${name}\`]: "a" }` },
  { name: 'évaluation', pattern: /\beval\(|\bFunction\(/, example: 'new Function(a)' },
  { name: 'script en ligne', pattern: /<script(?![^>]*\ssrc=)/, example: '<script>{a}</script>' },
  { name: 'ressource tierce', pattern: /(?:src|href)=["']?\{?["'`]?(?:https?:)?\/\//, example: '<a href="//a" />' },
];

// Code du navigateur : les échanges avec le serveur passent par htmx et son en-tête CSRF (ADR-0011 §4).
const NETWORK = /\bfetch\b|\bXMLHttpRequest\b|\bsendBeacon\b|\bWebSocket\b|\bEventSource\b/;

// Nom, puis valeur, en attribut (`x-on:click="toggle"`, `x-data={expression}`) ou en clé d'un objet étalé
// (`'x-on:submit.capture': 'validateForm'`), dont la valeur est alors prise quelle que soit sa forme.
const ALPINE_ATTRIBUTE = /(?<![\w-])(x-[a-z]+(?:[:.][\w.:-]+)?)["']?\]?(=|:\s+)(["'][^"']*["']|[^\s,}]+)/g;
/** Une valeur d'objet s'arrête après la chaîne : `'a' + b` commence aussi par une chaîne simple. */
const END_OF_PROPERTY = /^\s*[,}]/;
/** Noms d'icônes (`x-circle`), extraits du paquet Phosphor : ce ne sont pas des attributs. */
const markup = sources.filter(({ path }) => path !== 'src/web/icons/generated.ts');
const SIMPLE_NAME = /^["'](?:[A-Za-z]\w*)?["']$/;
const SHORTHAND = /\s(?:@[a-z]+[\w.-]*|:[a-z][\w-]*)=["'{]/;

function complexAlpineValues(code: string): string[] {
  const found: string[] = [];
  for (const match of code.matchAll(ALPINE_ATTRIBUTE)) {
    const [whole, , separator, value = ''] = match;
    const isProperty = separator !== '=';
    const isWholeValue = !isProperty || END_OF_PROPERTY.test(code.slice(match.index + whole.length));
    if (!SIMPLE_NAME.test(value) || !isWholeValue) found.push(whole);
  }
  return found;
}

describe('SEC-12 : sources de src/web', () => {
  it('le balayage lit bien les composants', () => {
    expect(sources.map(({ path }) => path)).toEqual(
      expect.arrayContaining(['src/web/components/Layout.tsx', 'src/web/client/main.ts']),
    );
  });

  it.each(FORBIDDEN)('aucune source ne contient : $name', ({ pattern, example }) => {
    expect(pattern.test(example)).toBe(true);
    expect(sources.filter(({ code }) => pattern.test(code)).map(({ path }) => path)).toEqual([]);
  });

  it("le code du navigateur n'ouvre aucune connexion", () => {
    for (const call of ['fetch(a)', "window['fetch']", 'navigator.sendBeacon(a)', 'new EventSource(a)']) {
      expect(NETWORK.test(call), call).toBe(true);
    }
    const client = sources.filter(({ path }) => path.startsWith('src/web/client/'));
    expect(client.length).toBeGreaterThan(5);
    expect(client.filter(({ code }) => NETWORK.test(code)).map(({ path }) => path)).toEqual([]);
  });

  it('les attributs Alpine ne portent que des noms simples, en syntaxe longue', () => {
    const attributes = markup.flatMap(({ code }) => [...code.matchAll(ALPINE_ATTRIBUTE)]);
    expect(attributes.length).toBeGreaterThan(20);
    expect(markup.flatMap(({ code }) => complexAlpineValues(code))).toEqual([]);
    expect(sources.filter(({ code }) => SHORTHAND.test(code)).map(({ path }) => path)).toEqual([]);
  });

  it('le contrôle des attributs reconnaît une expression', () => {
    expect(complexAlpineValues('<p x-on:click="open = !open" />')).toHaveLength(1);
    expect(complexAlpineValues('<p x-data="{ open: false }" />')).toHaveLength(1);
    expect(complexAlpineValues('<p x-text={value} />')).toHaveLength(1);
    for (const value of ['handler', '`a`', "isOpen ? 'a' : 'b'", "'open = !open'", '{ open: false }']) {
      expect(complexAlpineValues(`const SCOPE = { 'x-on:click': ${value} };`), value).toHaveLength(1);
    }
    for (const value of ["'a' + b", "'a'.concat(b)", "'a' as string", "'a'\n + b"]) {
      expect(complexAlpineValues(`const SCOPE = { 'x-text': ${value} };`), value).toHaveLength(1);
    }
    expect(complexAlpineValues("const SCOPE = {\n  'x-text': 'a',\n  'x-ref': 'b'\n};")).toEqual([]);
    expect(complexAlpineValues("const SCOPE = { 'x-on:click': 'toggle', 'x-cloak': '' };")).toEqual([]);
    expect(SHORTHAND.test('<p @click="toggle" />')).toBe(true);
  });
});
