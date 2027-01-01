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

const FORBIDDEN: ReadonlyArray<{ readonly name: string; readonly pattern: RegExp; readonly example: string }> = [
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
  { name: 'évaluation', pattern: /\beval\(|\bFunction\(/, example: 'new Function(a)' },
  { name: 'script en ligne', pattern: /<script(?![^>]*\ssrc=)/, example: '<script>{a}</script>' },
  { name: 'ressource tierce', pattern: /(?:src|href)=["']?\{?["'`]?(?:https?:)?\/\//, example: '<a href="//a" />' },
];

// Nom, puis valeur : `x-on:click="toggle"`, `'x-on:submit.capture': 'validateForm'`, `x-data={expression}`.
const ALPINE_ATTRIBUTE = /(?<![\w-])(x-[a-z]+(?:[:.][\w.:-]+)?)["']?(?:=|:\s)(\{|["'][^"']*["'])/g;
const SIMPLE_NAME = /^["'](?:[A-Za-z]\w*)?["']$/;
const SHORTHAND = /\s(?:@[a-z]+[\w.-]*|:[a-z][\w-]*)=["'{]/;

function complexAlpineValues(code: string): string[] {
  return [...code.matchAll(ALPINE_ATTRIBUTE)]
    .filter(([, , value]) => value === undefined || !SIMPLE_NAME.test(value))
    .map(([whole]) => whole);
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

  it('les attributs Alpine ne portent que des noms simples, en syntaxe longue', () => {
    const attributes = sources.flatMap(({ code }) => [...code.matchAll(ALPINE_ATTRIBUTE)]);
    expect(attributes.length).toBeGreaterThan(20);
    expect(sources.flatMap(({ code }) => complexAlpineValues(code))).toEqual([]);
    expect(sources.filter(({ code }) => SHORTHAND.test(code)).map(({ path }) => path)).toEqual([]);
  });

  it('le contrôle des attributs reconnaît une expression', () => {
    expect(complexAlpineValues('<p x-on:click="open = !open" />')).toHaveLength(1);
    expect(complexAlpineValues('<p x-data="{ open: false }" />')).toHaveLength(1);
    expect(complexAlpineValues('<p x-text={value} />')).toHaveLength(1);
    expect(SHORTHAND.test('<p @click="toggle" />')).toBe(true);
  });
});
