import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { ParsedPackage } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { packageFacts } from '#pipeline/facts.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import { addParsedPackage, apkPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';

// Paquet qui remplace, casse ou exclut un nom hors des motifs de son dépôt (règle `shadowing`, docs/04 §3, SEC-02) :
// signalé sans qu'aucun index amont ni autre dépôt ne connaisse ce nom.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => db.close());

function shadowsOf(repo: RepositoryRecord, parsed: ParsedPackage): readonly string[] | null {
  const id = addParsedPackage(db, repo, parsed);
  return packageFacts(db, { id, repo, parsed, inventory: PLAIN_CONTENT, distroEndOfLife: false }).shadows;
}

async function debPackage(relations: Record<string, string>): Promise<ParsedPackage> {
  const { Provides: _p, Conflicts: _c, Breaks: _b, Replaces: _r, ...control } = DEFAULT_CONTROL;
  const bytes = buildDeb({ control: { ...control, Package: 'acme-app', ...relations } });
  return parseDeb(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
}

describe('paquet deb', () => {
  it.each(['Replaces', 'Conflicts', 'Breaks'])('signale dans %s un nom hors des motifs, et lui seul', async (field) => {
    const repo = insertFormatRepository(db, 'deb');
    const parsed = await debPackage({ [field]: 'openssl (<< 3.0), acme-old, bash:any, acme-tools (= 1:2.0-1)' });
    expect(shadowsOf(repo, parsed)).toEqual(['openssl', 'bash']);
  });

  it.each(['Replaces', 'Conflicts', 'Breaks'])('refuse à la lecture une alternative dans %s', async (field) => {
    const invalid = expect.objectContaining({ code: 'FORMAT_INVALID' });
    await expect(debPackage({ [field]: 'acme-old | openssl' })).rejects.toThrow(invalid);
  });

  it('ne signale rien pour son propre nom, même hors des motifs', async () => {
    const repo = insertFormatRepository(db, 'deb', ['autre-*']);
    const self = 'acme-app (<< 2.0)';
    expect(shadowsOf(repo, await debPackage({ Replaces: self, Conflicts: self, Breaks: self }))).toEqual([]);
  });

  it('signale le nom virtuel que le paquet fournit et exclut à la fois', async () => {
    const repo = insertFormatRepository(db, 'deb');
    const virtual = 'mail-transport-agent';
    const parsed = await debPackage({ Provides: virtual, Conflicts: virtual, Replaces: virtual });
    expect(shadowsOf(repo, parsed)).toEqual([virtual]);
  });

  it('ne signale pas Provides seul : limite documentée, trop fréquent dans les paquets officiels', async () => {
    const repo = insertFormatRepository(db, 'deb');
    expect(shadowsOf(repo, await debPackage({ Provides: 'openssl' }))).toEqual([]);
  });
});

describe('paquets rpm et apk', () => {
  it.each(['conflicts', 'obsoletes'] as const)('rpm : signale dans %s un nom hors des motifs', async (kind) => {
    const repo = insertFormatRepository(db, 'rpm');
    const cited = ['openssl(x86-64)', 'acme-old', '(bash and acme-tools)', 'acme-app'];
    expect(shadowsOf(repo, await rpmPackage({}, { [kind]: cited }))).toEqual(['openssl', 'bash']);
  });

  it('rpm : ne signale ni Provides ni Enhances sur un nom hors des motifs', async () => {
    const repo = insertFormatRepository(db, 'rpm');
    const parsed = await rpmPackage({}, { provides: ['openssl'], enhances: ['bash'] });
    expect(shadowsOf(repo, parsed)).toEqual([]);
  });

  it('apk : signale un conflit avec un nom hors des motifs, versionné ou non', async () => {
    const repo = insertFormatRepository(db, 'apk');
    const parsed = await apkPackage([['depend', '!openssl !busybox<1.37 !acme-old !acme-app musl']]);
    expect(shadowsOf(repo, parsed)).toEqual(['openssl', 'busybox']);
  });
});
