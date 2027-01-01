import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import { FORMAT_RULES } from '#pipeline/format-rules/registry.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import { apkPackage, rpmPackage } from '#test/helpers/format-repository.js';

// Coûts d'un paquet pour son canal (docs/09 §M5), calculés depuis le paquet relu et son inventaire.

const withDirectory: ContentInventory = { ...PLAIN_CONTENT, writesDirectoryLine: true };
const withoutDirectory: ContentInventory = { ...PLAIN_CONTENT, writesDirectoryLine: false };
const { apk, rpm, deb } = FORMAT_RULES;

describe('coûts d un paquet apk', () => {
  it('compte les paires depend x provides, conflits compris', async () => {
    const parsed = await apkPackage([
      ['depend', 'musl busybox !acme-old'],
      ['provides', 'cmd:acme=1 cmd:acmectl=1'],
    ]);
    expect(await apk.indexCosts(parsed, withDirectory)).toEqual({ 'apk-resolution': 6, 'apk-directoryless': 0 });
  });

  it('compte sans dossier un paquet sans ligne F:, ou que apk n extrait pas', async () => {
    const costOf = async (size: string, inventory: ContentInventory) =>
      (await apk.indexCosts(await apkPackage([], { size }), inventory))['apk-directoryless'];
    expect(await costOf('42', withDirectory)).toBe(0);
    expect(await costOf('42', withoutDirectory)).toBe(1);
    expect(await costOf('0', withDirectory)).toBe(1);
    expect(await costOf('000', withDirectory)).toBe(1);
  });

  it('compte sans dossier un paquet dont size est absent', async () => {
    const parsed = await apkPackage();
    const { size: _size, ...control } = parsed.control;
    expect((await apk.indexCosts({ ...parsed, control }, withDirectory))['apk-directoryless']).toBe(1);
  });

  it('refuse un inventaire sans ce relevé', async () => {
    await expect(apk.indexCosts(await apkPackage(), PLAIN_CONTENT)).rejects.toThrow(
      expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' }),
    );
  });
});

describe('coûts d un paquet des autres formats', () => {
  it('compte en rpm les octets ajoutés à primary.xml et filelists.xml', async () => {
    const small = (await rpm.indexCosts(await rpmPackage(), PLAIN_CONTENT))['rpm-index-bytes'] ?? 0;
    const provides = ['x'.repeat(1000)];
    const large = (await rpm.indexCosts(await rpmPackage({}, { provides }), PLAIN_CONTENT))['rpm-index-bytes'] ?? 0;
    expect(small).toBeGreaterThan(500);
    expect(large - small).toBeGreaterThan(1000);
    expect(large - small).toBeLessThan(1200);
  });

  it('accepte une version rpm avec epoch', async () => {
    const parsed = await rpmPackage({ epoch: 2, version: '1.0' });
    expect((await rpm.indexCosts(parsed, PLAIN_CONTENT))['rpm-index-bytes']).toBeGreaterThan(500);
  });

  it('refuse un paquet rpm lu sans sa liste de fichiers', async () => {
    const { files: _files, ...parsed } = await rpmPackage();
    await expect(rpm.indexCosts(parsed, PLAIN_CONTENT)).rejects.toThrow(
      expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' }),
    );
  });

  it('n en a aucun en deb', async () => {
    expect(await deb.indexCosts(await rpmPackage(), PLAIN_CONTENT)).toEqual({});
  });
});
