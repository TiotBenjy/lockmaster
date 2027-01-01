import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '#test/helpers/run-script.js';

// Polices auto-hébergées (docs/12 §3) : octets conformes à SHA256SUMS, aucun chargement distant.

const FONTS = join(REPO_ROOT, 'src/web/static/fonts');
const sha256 = (file: string) =>
  createHash('sha256')
    .update(readFileSync(join(FONTS, file)))
    .digest('hex');
const sums = new Map(
  readFileSync(join(FONTS, 'SHA256SUMS'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const [sum, file] = line.split(/\s+/, 2);
      return [file ?? '', sum ?? ''] as const;
    }),
);
const fontFiles = readdirSync(FONTS).filter((file) => file.endsWith('.woff2'));
const urls = (css: string) => [...css.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)].map((match) => match[1] ?? '');

describe('polices', () => {
  it('chaque .woff2 a son empreinte, chaque empreinte son fichier', () => {
    expect(fontFiles.length).toBeGreaterThan(0);
    expect([...sums.keys()].sort()).toEqual([...fontFiles].sort());
    for (const file of fontFiles) expect(sha256(file), file).toBe(sums.get(file));
  });

  it('fonts.css ne référence que des fichiers locaux existants, tous utilisés', () => {
    const referenced = urls(readFileSync(join(FONTS, 'fonts.css'), 'utf8'));
    for (const url of referenced) expect(url).toMatch(/^\.\/[a-z-]+\.woff2$/);
    const files = referenced.map((url) => url.slice(2));
    expect(files.filter((file) => !existsSync(join(FONTS, file)))).toEqual([]);
    expect([...new Set(files)].sort()).toEqual([...fontFiles].sort());
  });

  it('app.css importe fonts.css en tête et aucune autre ressource', () => {
    const css = readFileSync(join(REPO_ROOT, 'src/web/static/app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    expect(css.trimStart()).toMatch(/^@import "\.\/fonts\/fonts\.css";/);
    expect(css.match(/@import/g)).toHaveLength(1);
    expect(urls(css)).toEqual([]);
    expect(css).not.toMatch(/https?:|\/\//);
  });

  it('les deux licences OFL sont jointes', () => {
    for (const file of ['LICENSE-Inter.txt', 'LICENSE-JetBrainsMono.txt']) {
      expect(readFileSync(join(FONTS, file), 'utf8'), file).toContain('SIL OPEN FONT LICENSE');
    }
  });
});
