import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '#test/helpers/run-script.js';

// Jetons de docs/12 §2 : valeurs, contrastes WCAG 2.x dans les deux thèmes, aucune couleur littérale hors
// du bloc de jetons. Chaque jeton de couleur s'écrit `--nom: light-dark(#clair, #sombre);`.

type Theme = 'light' | 'dark';
const THEMES: readonly Theme[] = ['light', 'dark'];

const css = readFileSync(join(REPO_ROOT, 'src/web/static/app.css'), 'utf8');
const TOKEN_BLOCK = /\/\* jetons:début \*\/([\s\S]*?)\/\* jetons:fin \*\//;
const tokenBlock = TOKEN_BLOCK.exec(css)?.[1] ?? '';
const rules = css.replace(TOKEN_BLOCK, '').replace(/\/\*[\s\S]*?\*\//g, '');

const COLOR_TOKEN = /--([\w-]+):\s*light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\);/gi;
const colors = new Map(
  [...tokenBlock.toLowerCase().matchAll(COLOR_TOKEN)].map(
    ([, name, light, dark]) => [name ?? '', { light, dark }] as const,
  ),
);

function color(name: string, theme: Theme): string {
  const value = colors.get(name)?.[theme];
  if (value === undefined) throw new Error(`jeton de couleur absent : --${name}`);
  return value;
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((start) => {
    const value = Number.parseInt(hex.slice(start, start + 2), 16) / 255;
    if (value <= 0.04045) return value / 12.92;
    return ((value + 0.055) / 1.055) ** 2.4;
  });
  const [red = 0, green = 0, blue = 0] = channels;
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

function contrast(first: string, second: string): number {
  const [low = 0, high = 0] = [luminance(first), luminance(second)].sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
}

const STATES = ['ok', 'warn', 'danger', 'info', 'neutral'];
const TEXT_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ['text', 'bg'],
  ['text', 'surface'],
  ['text', 'surface-2'],
  ['text-muted', 'bg'],
  ['text-muted', 'surface'],
  ['text-muted-on-2', 'surface-2'],
  ['on-primary', 'primary'],
  ['primary', 'bg'],
  ['primary', 'surface'],
  ['primary', 'surface-2'],
  ['on-danger', 'danger'],
  ['danger', 'surface'],
  ['danger-fg', 'danger-bg'],
  ['danger-fg', 'surface'],
];
const GRAPHIC_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ['control-border', 'bg'],
  ['control-border', 'surface'],
  ['focus', 'bg'],
  ['focus', 'surface'],
  ['focus', 'surface-2'],
  ['focus', 'danger-bg'],
  ...STATES.map((state) => [`${state}-fg`, 'surface-2'] as const),
  ...STATES.map((state) => [`${state}-fg`, 'surface'] as const),
  ...['c', 'h', 'm', 'l', 'n'].map((severity) => [`sev-${severity}`, 'surface-2'] as const),
];

describe('jetons de design', () => {
  it('le calcul de contraste est celui de WCAG (noir sur blanc : 21, gris #767676 sur blanc : 4,54)', () => {
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5);
    expect(contrast('#767676', '#ffffff')).toBeCloseTo(4.54, 2);
  });

  it('les valeurs sont celles de docs/12 §2', () => {
    const doc = readFileSync(join(REPO_ROOT, 'docs/12-systeme-de-design.md'), 'utf8').toLowerCase();
    const simple = [...doc.matchAll(/^\| (?:[^|`]+\| )?`--([\w-]+)` \| `(#\w{6})` \| `(#\w{6})`/gm)];
    const pairs = [
      ...doc.matchAll(/^\| `--([\w-]+)` \/ `--([\w-]+)` \| `(#\w{6})` \/ `(#\w{6})` \| `(#\w{6})` \/ `(#\w{6})`/gm),
    ];
    const states = [...doc.matchAll(/^\| `--(\w+)-\*` \| `(#\w{6})` \/ `(#\w{6})` \| `(#\w{6})` \/ `(#\w{6})`/gm)];
    const expected = new Map<string, { light: string | undefined; dark: string | undefined }>();
    for (const [, name = '', light, dark] of simple) expected.set(name, { light, dark });
    for (const [, first = '', second = '', light1, light2, dark1, dark2] of pairs) {
      expected.set(first, { light: light1, dark: dark1 }).set(second, { light: light2, dark: dark2 });
    }
    for (const [, state, lightFg, lightBg, darkFg, darkBg] of states) {
      expected
        .set(`${state}-fg`, { light: lightFg, dark: darkFg })
        .set(`${state}-bg`, { light: lightBg, dark: darkBg });
    }
    // 9 jetons simples, 5 sévérités, 2 paires et 5 états de deux jetons.
    expect(expected.size).toBe(28);
    for (const [name, value] of expected) expect(colors.get(name), `--${name}`).toEqual(value);
  });

  it.each(THEMES)('texte : au moins 4,5:1 (%s)', (theme) => {
    for (const [front, back] of TEXT_PAIRS) {
      expect(contrast(color(front, theme), color(back, theme)), `${front} sur ${back}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it.each(THEMES)('bordures, focus, icônes, pastilles et carrés : au moins 3:1 (%s)', (theme) => {
    for (const [front, back] of GRAPHIC_PAIRS) {
      expect(contrast(color(front, theme), color(back, theme)), `${front} sur ${back}`).toBeGreaterThanOrEqual(3);
    }
  });

  it('thème du système par défaut, forcé par data-theme', () => {
    expect(tokenBlock).toMatch(/:root\s*\{[^}]*color-scheme: light dark;/);
    expect(rules).toMatch(/:root\[data-theme="light"\]\s*\{\s*color-scheme: light;\s*\}/);
    expect(rules).toMatch(/:root\[data-theme="dark"\]\s*\{\s*color-scheme: dark;\s*\}/);
  });

  it('aucune couleur littérale hors du bloc de jetons', () => {
    const values = [...rules.matchAll(/:\s*([^;{}]+);/g)].map((match) => match[1] ?? '');
    const literal = /#[0-9a-f]{3,8}\b|\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\(/i;
    const named = /(?<![\w-])(white|black|red|green|blue|gray|grey|yellow|orange|purple|silver|navy|teal)(?![\w-])/i;
    expect(values.length).toBeGreaterThan(50);
    expect(values.filter((value) => literal.test(value) || named.test(value))).toEqual([]);
  });

  it('chaque variable utilisée est définie', () => {
    const fonts = readFileSync(join(REPO_ROOT, 'src/web/static/fonts/fonts.css'), 'utf8');
    const defined = new Set([...`${css}${fonts}`.matchAll(/(--[\w-]+):/g)].map((match) => match[1]));
    const used = [...css.matchAll(/var\((--[\w-]+)/g)].map((match) => match[1]);
    expect(used.filter((name) => !defined.has(name))).toEqual([]);
  });

  it('mouvement réduit : durées à zéro', () => {
    expect(rules).toMatch(/@media \(prefers-reduced-motion: reduce\)\s*\{\s*:root\s*\{[^}]*--motion-fast: 0ms;/);
  });
});
